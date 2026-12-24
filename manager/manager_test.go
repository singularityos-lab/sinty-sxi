package manager

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/singularityos-lab/sinty-sxi/bundle"
	"github.com/singularityos-lab/sinty-sxi/cose"
	"github.com/singularityos-lab/sinty-sxi/image"
	"github.com/singularityos-lab/sinty-sxi/index"
	"github.com/singularityos-lab/sinty-sxi/trust"
	"github.com/singularityos-lab/sinty-sxi/wire"
)

var now = time.Unix(1_800_000_000, 0)

type publisher struct {
	root     ed25519.PublicKey
	rootKey  ed25519.PrivateKey
	leaf     ed25519.PrivateKey
	certs    []byte
	files    map[string][]byte
	sequence uint64
}

func newPublisher(t *testing.T) *publisher {
	rootPub, rootPriv, _ := ed25519.GenerateKey(rand.Reader)
	leafPub, leafPriv, _ := ed25519.GenerateKey(rand.Reader)
	certs := cose.Sign(rootPriv, cose.DelegationType, trust.EncodeDelegation(&trust.Delegation{
		Key: leafPub, Epoch: 1, NotBefore: 0, NotAfter: 1 << 40, Purposes: []string{trust.PurposeIndex, trust.PurposeRelease},
	}), false)
	return &publisher{root: rootPub, rootKey: rootPriv, leaf: leafPriv, certs: certs, files: map[string][]byte{}}
}

func (p *publisher) release(t *testing.T, sequence uint64, text string) index.Release {
	t.Helper()
	return p.releaseOf(t, "dev.sinty.hello", sequence, text)
}

func (p *publisher) releaseOf(t *testing.T, id string, sequence uint64, text string, requires ...string) index.Release {
	t.Helper()
	payload := t.TempDir()
	if len(requires) > 0 {
		os.MkdirAll(filepath.Join(payload, "share/sxi"), 0o755)
		os.WriteFile(filepath.Join(payload, requiresPath), []byte(strings.Join(requires, "\n")+"\n"), 0o644)
	}
	os.MkdirAll(filepath.Join(payload, "Images/amd64"), 0o755)
	os.MkdirAll(filepath.Join(payload, "Resources"), 0o755)
	os.MkdirAll(filepath.Join(payload, "Icons"), 0o755)
	os.WriteFile(filepath.Join(payload, "Images/amd64/main"), []byte("#!/bin/sh\necho "+text+"\n"), 0o755)
	os.WriteFile(filepath.Join(payload, "Resources/hello.desktop"), []byte("[Desktop Entry]\nType=Application\nName=Hello\nExec=main %U\nIcon=hello\nTryExec=main\n\n[Desktop Action new]\nName=New\nExec=main --new\n"), 0o644)
	os.WriteFile(filepath.Join(payload, "Icons/hello.svg"), []byte("<svg/>"), 0o644)
	os.WriteFile(filepath.Join(payload, "Resources/dev.sinty.hello.gschema.xml"), []byte(`<schemalist><schema id="dev.sinty.hello" path="/dev/sinty/hello/"><key name="greeting" type="s"><default>'`+text+`'</default></key></schema></schemalist>`), 0o644)
	for path, content := range map[string]string{
		"share/dbus-1/services/dev.sinty.hello.service":                  "[D-BUS Service]\nName=dev.sinty.hello\nExec=/x\n",
		"share/dbus-1/services/org.freedesktop.Notifications.service":    "[D-BUS Service]\nName=org.freedesktop.Notifications\nExec=/x\n",
		"share/singularity/search-providers/dev.sinty.hello.ini":         "[Search Provider]\n",
		"share/icons/hicolor/scalable/apps/dev.sinty.hello-symbolic.svg": "<svg/>",
		"lib/singularity/plugins/hello/hello.plugin":                     "[Plugin]\n",
	} {
		os.MkdirAll(filepath.Join(payload, filepath.Dir(path)), 0o755)
		os.WriteFile(filepath.Join(payload, path), []byte(content), 0o644)
	}
	os.WriteFile(filepath.Join(payload, "Resources/evil.gschema.xml"), []byte(`<schemalist><schema id="dev.sinty.desktop" path="/dev/sinty/desktop/"/></schemalist>`), 0o644)
	dir := filepath.Join(t.TempDir(), "Hello.sxi")
	t.Cleanup(func() { bundle.Unseal(dir) })
	v, err := bundle.Build(payload, dir, bundle.Spec{
		ApplicationID: id, DisplayName: "Hello", ReleaseVersion: fmt.Sprint(sequence), ReleaseSequence: sequence,
		EntryPoints: []wire.EntryPoint{{Architecture: wire.AMD64, ImagePath: "Images/amd64/main", Personality: wire.Linux}},
		Resources:   []string{"Resources/dev.sinty.hello.gschema.xml", "Resources/evil.gschema.xml", "Resources/hello.desktop"},
		Icons:       []string{"Icons/hello.svg"},
		State:       wire.StatePolicy{Current: 1, MinimumReadable: 1, MaximumReadable: 1},
	}, bundle.Signing{Root: p.root, Leaf: p.leaf, Certs: p.certs}, now)
	if err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(t.TempDir(), "hello.sxi")
	packed, err := image.Pack(dir, out, v.SlotID)
	if err != nil {
		t.Fatal(err)
	}
	data, _ := os.ReadFile(out)
	name := fmt.Sprintf("%s-%d.sxi", id[strings.LastIndex(id, ".")+1:], sequence)
	p.files[name] = data
	return index.Release{
		Version: fmt.Sprint(sequence), Sequence: sequence, URL: "/" + name, Size: packed.Size,
		SHA256: hex.EncodeToString(packed.SHA256[:]), Verity: hex.EncodeToString(packed.Verity.RootHash[:]),
		Slot: hex.EncodeToString(v.SlotID[:]), Arch: "amd64",
	}
}

func (p *publisher) publish(t *testing.T, base string, sequence uint64, releases ...index.Release) {
	t.Helper()
	p.publishApps(t, base, sequence, index.App{ID: "dev.sinty.hello", Name: "Hello", Releases: releases})
}

func (p *publisher) publishApps(t *testing.T, base string, sequence uint64, apps ...index.App) {
	t.Helper()
	id := cose.KeyIDOf(p.root)
	for _, app := range apps {
		for i := range app.Releases {
			if !strings.HasPrefix(app.Releases[i].URL, "http") {
				app.Releases[i].URL = base + app.Releases[i].URL
			}
		}
	}
	ix := &index.Index{
		Schema: index.Schema, Root: hex.EncodeToString(id[:]), Name: "Test", Sequence: sequence, Generated: "2027-01-01T00:00:00Z",
		Apps: apps,
	}
	delete(p.files, "index2.json")
	if ix.NeedsNewerClients() {
		p.put(t, "index2.json", ix)
		ix = ix.Legacy()
	}
	p.put(t, "index.json", ix)
	p.files["index.certs"] = p.certs
}

func (p *publisher) put(t *testing.T, name string, ix *index.Index) {
	t.Helper()
	data, err := index.Encode(ix)
	if err != nil {
		t.Fatal(err)
	}
	p.files[name] = data
	p.files[name+".cose"] = cose.Sign(p.leaf, cose.IndexType, data, true)
}

func setup(t *testing.T) (*Manager, *publisher, *httptest.Server, string) {
	t.Helper()
	if _, err := exec.LookPath("mkfs.erofs"); err != nil {
		t.Skip("erofs-utils is not installed")
	}
	p := newPublisher(t)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		data, ok := p.files[strings.TrimPrefix(r.URL.Path, "/")]
		if !ok {
			http.NotFound(w, r)
			return
		}
		w.Write(data)
	}))
	t.Cleanup(server.Close)
	base := t.TempDir()
	roots := filepath.Join(base, "roots")
	os.MkdirAll(roots, 0o755)
	os.WriteFile(filepath.Join(roots, "test.pub"), p.root, 0o644)
	run := filepath.Join(base, "run")
	t.Cleanup(func() { bundle.Unseal(run) })
	m, err := New(Config{
		Roots: roots, State: filepath.Join(base, "state"), Run: run,
		Sources: []Source{{Name: "test", URL: server.URL}}, Arch: "amd64",
		Mounter: &ExtractMounter{}, Now: func() time.Time { return now },
	})
	if err != nil {
		t.Fatal(err)
	}
	return m, p, server, base
}

func TestInstallUpdateRollbackRemove(t *testing.T) {
	m, p, server, base := setup(t)
	ctx := context.Background()
	first := p.release(t, 1, "one")
	p.publish(t, server.URL, 1, first)
	if err := m.Refresh(ctx); err != nil {
		t.Fatal(err)
	}
	if apps := m.Available(); len(apps) != 1 || apps[0].ID != "dev.sinty.hello" || apps[0].Installed != nil {
		t.Fatalf("available = %+v", apps)
	}
	var stages []string
	if err := m.Install(ctx, "dev.sinty.hello", func(stage string, done, total int64) { stages = append(stages, stage) }); err != nil {
		t.Fatal(err)
	}
	if len(stages) == 0 || stages[len(stages)-1] != "activate" {
		t.Fatalf("progress = %v", stages)
	}
	mount := filepath.Join(base, "run", "apps", "dev.sinty.hello")
	script, err := os.ReadFile(filepath.Join(mount, "Images/amd64/main"))
	if err != nil || !strings.Contains(string(script), "one") {
		t.Fatalf("mounted entry = %q, %v", script, err)
	}
	desktop, err := os.ReadFile(filepath.Join(base, "run", "share", "applications", "dev.sinty.hello.desktop"))
	if err != nil {
		t.Fatal(err)
	}
	want := []string{
		"Exec=" + filepath.Join(mount, "Images/amd64/main") + " %U\n",
		"Exec=" + filepath.Join(mount, "Images/amd64/main") + " --new\n",
		"Icon=" + filepath.Join(mount, "Icons/hello.svg") + "\n",
		"X-SXI-Application=dev.sinty.hello\n",
	}
	for _, w := range want {
		if !strings.Contains(string(desktop), w) {
			t.Errorf("desktop file lacks %q:\n%s", w, desktop)
		}
	}
	if target, err := os.Readlink(filepath.Join(base, "run", "share", "icons", "hicolor", "scalable", "apps", "dev.sinty.hello.svg")); err != nil || target != filepath.Join(mount, "Icons/hello.svg") {
		t.Errorf("themed icon = %q, %v", target, err)
	}
	if strings.Contains(string(desktop), "TryExec") || strings.Contains(string(desktop), "Icon=hello\n") {
		t.Errorf("desktop file kept publisher paths:\n%s", desktop)
	}
	if err := m.Install(ctx, "dev.sinty.hello", nil); !errors.Is(err, ErrUpToDate) {
		t.Fatalf("reinstall: %v", err)
	}
	if updates := m.Updates(); len(updates) != 0 {
		t.Fatalf("updates before a new release = %v", updates)
	}
	schemas, _ := filepath.Glob(filepath.Join(base, "run", "share", "glib-2.0", "schemas", "*"))
	if _, err := exec.LookPath("glib-compile-schemas"); err == nil {
		if len(schemas) != 2 || filepath.Base(schemas[1]) != "gschemas.compiled" {
			t.Fatalf("exported schemas = %v", schemas)
		}
		out, err := exec.Command("gsettings", "--schemadir", filepath.Dir(schemas[0]), "get", "dev.sinty.hello", "greeting").CombinedOutput()
		if err != nil || strings.TrimSpace(string(out)) != "'one'" {
			t.Fatalf("gsettings = %s, %v", out, err)
		}
		share := filepath.Join(base, "run", "share")
		for _, rel := range []string{
			"dbus-1/services/dev.sinty.hello.service",
			"singularity/search-providers/dev.sinty.hello.ini",
			"icons/hicolor/scalable/apps/dev.sinty.hello-symbolic.svg",
			"singularity/plugins/hello",
		} {
			if target, err := os.Readlink(filepath.Join(share, rel)); err != nil || !strings.HasPrefix(target, mount+"/") {
				t.Errorf("%s exported as %q, %v", rel, target, err)
			}
		}
		if _, err := os.Lstat(filepath.Join(share, "dbus-1/services/org.freedesktop.Notifications.service")); err == nil {
			t.Error("a service outside the application was exported")
		}
		exported, _ := os.ReadFile(schemas[0])
		if strings.Contains(string(exported), "dev.sinty.desktop") {
			t.Fatal("the foreign schema was exported")
		}
	}

	second := p.release(t, 2, "two")
	p.publish(t, server.URL, 2, first, second)
	if err := m.Refresh(ctx); err != nil {
		t.Fatal(err)
	}
	if updates := m.Updates(); len(updates) != 1 || updates[0] != "dev.sinty.hello" {
		t.Fatalf("updates after a new release = %v", updates)
	}
	if err := m.Install(ctx, "dev.sinty.hello", nil); err != nil {
		t.Fatal(err)
	}
	script, _ = os.ReadFile(filepath.Join(mount, "Images/amd64/main"))
	if !strings.Contains(string(script), "two") {
		t.Fatalf("after update the entry is %q", script)
	}
	installed := m.Installed()
	if len(installed) != 1 || installed[0].Active.Sequence != 2 || installed[0].Previous == nil || installed[0].Previous.Sequence != 1 {
		t.Fatalf("installed = %+v", installed)
	}
	if err := m.Rollback("dev.sinty.hello"); err != nil {
		t.Fatal(err)
	}
	script, _ = os.ReadFile(filepath.Join(mount, "Images/amd64/main"))
	if !strings.Contains(string(script), "one") {
		t.Fatalf("after rollback the entry is %q", script)
	}
	if updates := m.Updates(); len(updates) != 0 {
		t.Fatalf("a rolled back release is offered again: %v", updates)
	}

	restarted, err := New(m.cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := restarted.Start(); err != nil {
		t.Fatal(err)
	}
	if apps := restarted.Available(); len(apps) != 1 {
		t.Fatalf("cached index not reloaded: %+v", apps)
	}
	if err := restarted.Remove("dev.sinty.hello"); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(mount); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("mount left behind: %v", err)
	}
	if _, err := os.Lstat(filepath.Join(base, "run", "share", "singularity/search-providers/dev.sinty.hello.ini")); err == nil {
		t.Fatal("exported files left behind")
	}
	images, _ := filepath.Glob(filepath.Join(base, "state", "images", "*"))
	if len(images) != 0 {
		t.Fatalf("images left behind: %v", images)
	}
}

func TestRejectsBadDownloadsAndOldIndexes(t *testing.T) {
	m, p, server, _ := setup(t)
	ctx := context.Background()
	r := p.release(t, 1, "one")
	good := p.files["hello-1.sxi"]
	p.publish(t, server.URL, 5, r)
	if err := m.Refresh(ctx); err != nil {
		t.Fatal(err)
	}
	bad := append([]byte(nil), good...)
	bad[len(bad)/2] ^= 0xff
	p.files["hello-1.sxi"] = bad
	if err := m.Install(ctx, "dev.sinty.hello", nil); !errors.Is(err, ErrMismatch) {
		t.Fatalf("corrupt image: %v", err)
	}
	p.files["hello-1.sxi"] = good
	p.publish(t, server.URL, 4, r)
	if err := m.Refresh(ctx); !errors.Is(err, index.ErrRollback) {
		t.Fatalf("older index: %v", err)
	}
	other := newPublisher(t)
	foreign := other.release(t, 7, "foreign")
	p.files["hello-7.sxi"] = other.files["hello-7.sxi"]
	p.publish(t, server.URL, 6, r, foreign)
	if err := m.Refresh(ctx); err != nil {
		t.Fatal(err)
	}
	if err := m.Install(ctx, "dev.sinty.hello", nil); !errors.Is(err, trust.ErrUnknownPublisher) {
		t.Fatalf("image from another publisher: %v", err)
	}
	if len(m.Installed()) != 0 {
		t.Fatal("a rejected image was installed")
	}
}

type failingMounter struct {
	Mounter
	fail bool
}

func (f *failingMounter) Mount(imagePath, hashPath string, rootHash [32]byte, name, target string, exec bool) error {
	if f.fail && exec {
		f.fail = false
		return errors.New("mount refused")
	}
	return f.Mounter.Mount(imagePath, hashPath, rootHash, name, target, exec)
}

func TestFailedUpdateKeepsThePreviousRelease(t *testing.T) {
	m, p, server, base := setup(t)
	ctx := context.Background()
	mounter := &failingMounter{Mounter: m.cfg.Mounter}
	m.cfg.Mounter = mounter
	first := p.release(t, 1, "one")
	p.publish(t, server.URL, 1, first)
	if err := m.Refresh(ctx); err != nil {
		t.Fatal(err)
	}
	if err := m.Install(ctx, "dev.sinty.hello", nil); err != nil {
		t.Fatal(err)
	}
	second := p.release(t, 2, "two")
	p.publish(t, server.URL, 2, first, second)
	if err := m.Refresh(ctx); err != nil {
		t.Fatal(err)
	}
	mounter.fail = true
	if err := m.Install(ctx, "dev.sinty.hello", nil); err == nil {
		t.Fatal("the update reported success with a refused mount")
	}
	installed := m.Installed()
	if len(installed) != 1 || installed[0].Active.Sequence != 1 {
		t.Fatalf("installed after a failed update = %+v", installed)
	}
	script, err := os.ReadFile(filepath.Join(base, "run", "apps", "dev.sinty.hello", "Images/amd64/main"))
	if err != nil || !strings.Contains(string(script), "one") {
		t.Fatalf("entry after a failed update = %q, %v", script, err)
	}
	if updates := m.Updates(); len(updates) != 1 {
		t.Fatalf("the failed release is not offered again: %v", updates)
	}
}

func TestUpdateWhileTheApplicationRuns(t *testing.T) {
	m, p, server, base := setup(t)
	ctx := context.Background()
	busy := filepath.Join(base, "busy")
	admit := filepath.Join(base, "admit")
	table := filepath.Join(base, "mounts")
	os.WriteFile(table, nil, 0o644)
	os.WriteFile(admit, []byte("#!/bin/sh\ncase $1 in\nmount) chmod -R u+w \"$3\"; rm -rf \"$3\"/* && cp -a \"$2\"/. \"$3\"/ && echo \"$2 $3\" >> "+table+" ;;\nunmount) [ ! -e "+busy+" ] || exit 1; chmod -R u+w \"$2\"; rm -rf \"$2\"/*; grep -v \" $2\\$\" "+table+" > "+table+".new; mv "+table+".new "+table+" ;;\nesac\n"), 0o755)
	m.cfg.Mounter = &ExtractMounter{Admit: admit, MountTable: table}
	first := p.release(t, 1, "one")
	p.publish(t, server.URL, 1, first)
	if err := m.Refresh(ctx); err != nil {
		t.Fatal(err)
	}
	if err := m.Install(ctx, "dev.sinty.hello", nil); err != nil {
		t.Fatal(err)
	}
	mount := filepath.Join(base, "run", "apps", "dev.sinty.hello")
	os.WriteFile(busy, nil, 0o644)
	second := p.release(t, 2, "two")
	p.publish(t, server.URL, 2, first, second)
	if err := m.Refresh(ctx); err != nil {
		t.Fatal(err)
	}
	if err := m.Install(ctx, "dev.sinty.hello", nil); err != nil {
		t.Fatal(err)
	}
	script, err := os.ReadFile(filepath.Join(mount, "Images/amd64/main"))
	if err != nil || !strings.Contains(string(script), "two") {
		t.Fatalf("entry after an update over a running copy = %q, %v", script, err)
	}
	trees, _ := filepath.Glob(filepath.Join(base, "run", "apps", ".dev.sinty.hello@*"))
	if len(trees) != 2 {
		t.Fatalf("release trees while the old copy runs = %v", trees)
	}
	os.Remove(busy)
	os.WriteFile(table, nil, 0o644)
	m.cfg.Mounter = &ExtractMounter{Admit: admit, MountTable: table}
	if err := m.Start(); err != nil {
		t.Fatal(err)
	}
	trees, _ = filepath.Glob(filepath.Join(base, "run", "apps", ".dev.sinty.hello@*"))
	if len(trees) != 1 {
		t.Fatalf("release trees after a restart = %v", trees)
	}
	if err := m.Remove("dev.sinty.hello"); err != nil {
		t.Fatal(err)
	}
	trees, _ = filepath.Glob(filepath.Join(base, "run", "apps", ".dev.sinty.hello@*"))
	if _, err := os.Stat(mount); !errors.Is(err, os.ErrNotExist) || len(trees) > 1 {
		t.Fatalf("after remove: mount %v, trees %v", err, trees)
	}
}

func TestInstallsAnImageServedInPieces(t *testing.T) {
	m, p, server, base := setup(t)
	ctx := context.Background()
	r := p.release(t, 1, "pieces")
	whole := p.files["hello-1.sxi"]
	third := len(whole) / 3
	p.files["hello-1.part0"] = whole[:third]
	p.files["hello-1.part1"] = whole[third : 2*third]
	p.files["hello-1.part2"] = whole[2*third:]
	r.URL = "/hello-1.part0"
	r.Parts = []string{server.URL + "/hello-1.part2", server.URL + "/hello-1.part1"}
	p.publish(t, server.URL, 1, r)
	if err := m.Refresh(ctx); err != nil {
		t.Fatal(err)
	}
	if err := m.Install(ctx, "dev.sinty.hello", nil); !errors.Is(err, ErrMismatch) {
		t.Fatalf("pieces out of order: %v", err)
	}
	r.URL = "/hello-1.part0"
	r.Parts = []string{server.URL + "/hello-1.part1", server.URL + "/hello-1.part2"}
	p.publish(t, server.URL, 2, r)
	if err := m.Refresh(ctx); err != nil {
		t.Fatal(err)
	}
	if err := m.Install(ctx, "dev.sinty.hello", nil); err != nil {
		t.Fatal(err)
	}
	script, err := os.ReadFile(filepath.Join(base, "run", "apps", "dev.sinty.hello", "Images/amd64/main"))
	if err != nil || !strings.Contains(string(script), "pieces") {
		t.Fatalf("mounted entry = %q, %v", script, err)
	}
}

func TestReleaseForANewerSystemIsHeldBack(t *testing.T) {
	m, p, server, _ := setup(t)
	m.cfg.OSBuild = "26A030"
	ctx := context.Background()
	first := p.release(t, 1, "one")
	second := p.release(t, 2, "two")
	second.MinOS = "26A040"
	p.publish(t, server.URL, 1, first, second)
	if err := m.Refresh(ctx); err != nil {
		t.Fatal(err)
	}
	if err := m.Install(ctx, "dev.sinty.hello", nil); err != nil {
		t.Fatal(err)
	}
	if inst := m.reg.Apps["dev.sinty.hello"]; inst == nil || inst.Active.Sequence != 1 {
		t.Fatalf("installed = %+v", inst)
	}
	if apps := m.Available(); len(apps) != 1 || apps[0].NeedsOS != "26A040" {
		t.Fatalf("available = %+v", apps)
	}
	if updates := m.Updates(); len(updates) != 0 {
		t.Fatalf("updates on the old system = %v", updates)
	}
	if err := m.Install(ctx, "dev.sinty.hello", nil); !errors.Is(err, ErrUpToDate) {
		t.Fatalf("reinstall: %v", err)
	}
	if bytes.Contains(p.files["index.json"], []byte("min_os")) || !bytes.Contains(p.files["index2.json"], []byte("min_os")) {
		t.Fatalf("older systems would read min_os:\n%s", p.files["index.json"])
	}
	m.cfg.OSBuild = "26A041"
	if apps := m.Available(); apps[0].NeedsOS != "" {
		t.Fatalf("needs after the system update = %q", apps[0].NeedsOS)
	}
	if updates := m.Updates(); len(updates) != 1 {
		t.Fatalf("updates on the new system = %v", updates)
	}
}
