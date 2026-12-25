package manager

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash"
	"io"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/singularityos-lab/sinty-sxi/bundle"
	"github.com/singularityos-lab/sinty-sxi/image"
	"github.com/singularityos-lab/sinty-sxi/index"
	"github.com/singularityos-lab/sinty-sxi/trust"
	"github.com/singularityos-lab/sinty-sxi/wire"
)

var (
	ErrUnknownApp   = errors.New("manager: the application is not in any collection")
	ErrNoRelease    = errors.New("manager: no release for this architecture")
	ErrUpToDate     = errors.New("manager: the newest release is already installed")
	ErrNotInstalled = errors.New("manager: the application is not installed")
	ErrNoPrevious   = errors.New("manager: there is no previous release to go back to")
	ErrMismatch     = errors.New("manager: the download does not match the collection")
	ErrNeedsNewerOS = errors.New("manager: the newest release needs a newer system")
	errNotFound     = errors.New("manager: not found")
)

type Source struct {
	Name     string `json:"name"`
	URL      string `json:"url"`
	Official bool   `json:"official,omitempty"`
}

type Mounter interface {
	Mount(imagePath, hashPath string, rootHash [32]byte, name, target string, exec bool) error
	Release(name, target string, backing ...string) error
}

type kernel struct{}

func (kernel) Mount(imagePath, hashPath string, rootHash [32]byte, name, target string, exec bool) error {
	_, err := image.Mount(imagePath, hashPath, rootHash, name, target, exec)
	return err
}

func (kernel) Release(name, target string, backing ...string) error {
	return image.Release(name, target, backing...)
}

type Config struct {
	Roots   string
	State   string
	Run     string
	Sources []Source
	Arch    string
	OSBuild string
	Client  *http.Client
	Mounter Mounter
	Now     func() time.Time
}

type Progress func(stage string, done, total int64)

type Available struct {
	index.App
	Source    string `json:"source"`
	Official  bool   `json:"official"`
	Installed *Slot  `json:"installed,omitempty"`
	NeedsOS   string `json:"needs_os,omitempty"`
}

type Manager struct {
	cfg     Config
	mu      sync.Mutex
	store   *trust.Store
	reg     *registry
	indexes map[string]*index.Signed
}

func New(cfg Config) (*Manager, error) {
	if cfg.Arch == "" {
		cfg.Arch = runtime.GOARCH
	}
	if cfg.OSBuild == "" {
		cfg.OSBuild = systemBuild("/etc/os-release")
	}
	if cfg.Client == nil {
		cfg.Client = &http.Client{Timeout: 10 * time.Minute}
	}
	if cfg.Mounter == nil {
		cfg.Mounter = kernel{}
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	roots, err := trust.LoadRoots(cfg.Roots)
	if err != nil {
		return nil, err
	}
	store, err := trust.Open(roots, filepath.Join(cfg.State, "trust.json"))
	if err != nil {
		return nil, err
	}
	reg, err := loadRegistry(filepath.Join(cfg.State, "registry.json"))
	if err != nil {
		return nil, err
	}
	m := &Manager{cfg: cfg, store: store, reg: reg, indexes: map[string]*index.Signed{}}
	for _, src := range cfg.Sources {
		if signed, err := m.loadCached(src); err == nil {
			m.indexes[src.Name] = signed
		}
	}
	return m, nil
}

func (m *Manager) imagePath(slot string) string {
	return filepath.Join(m.cfg.State, "images", slot+".sxi")
}

func (m *Manager) hashPath(slot string) string {
	return filepath.Join(m.cfg.State, "images", slot+".verity")
}

func (m *Manager) appMount(id string) string {
	return filepath.Join(m.cfg.Run, "apps", id)
}

func mapName(slot string) string {
	return "sxi-" + slot[:32]
}

func (m *Manager) Start() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if err := os.MkdirAll(m.applicationsDir(), 0o755); err != nil {
		return err
	}
	var errs []error
	for _, app := range m.reg.list() {
		if err := m.activate(&app); err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", app.ID, err))
		}
	}
	if err := m.exportSchemas(); err != nil {
		errs = append(errs, err)
	}
	return errors.Join(errs...)
}

func (m *Manager) activate(app *Installed) error {
	slot := app.Active.Slot
	m.cfg.Mounter.Release(mapName(slot), m.appMount(app.ID), m.imagePath(slot), m.hashPath(slot))
	if err := m.cfg.Mounter.Mount(m.imagePath(slot), m.hashPath(slot), index.Decode32(app.Active.Verity), mapName(slot), m.appMount(app.ID), true); err != nil {
		return err
	}
	// Only the applications that require a framework use it: the desktop has nothing to open.
	if app.Framework {
		return nil
	}
	return m.export(app)
}

func (m *Manager) deactivate(app *Installed) {
	m.unexport(app.ID)
	slot := app.Active.Slot
	m.cfg.Mounter.Release(mapName(slot), m.appMount(app.ID), m.imagePath(slot), m.hashPath(slot))
	os.Remove(m.appMount(app.ID))
}

func (m *Manager) cacheDir(src Source) string {
	return filepath.Join(m.cfg.State, "indexes", src.Name)
}

func (m *Manager) loadCached(src Source) (*index.Signed, error) {
	dir := m.cacheDir(src)
	data, err := os.ReadFile(filepath.Join(dir, "index.json"))
	if err != nil {
		return nil, err
	}
	signature, err := os.ReadFile(filepath.Join(dir, "index.json.cose"))
	if err != nil {
		return nil, err
	}
	certs, err := os.ReadFile(filepath.Join(dir, "index.certs"))
	if err != nil {
		return nil, err
	}
	return index.Verify(data, signature, certs, m.store, m.cfg.Now(), 0)
}

func (m *Manager) get(ctx context.Context, url string, limit int64) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	resp, err := m.cfg.Client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound {
		return nil, fmt.Errorf("%w: %s", errNotFound, url)
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("manager: %s: %s", url, resp.Status)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		return nil, fmt.Errorf("manager: %s is larger than %d bytes", url, limit)
	}
	return data, nil
}

func (m *Manager) Refresh(ctx context.Context) error {
	var errs []error
	for _, src := range m.cfg.Sources {
		if err := m.refresh(ctx, src); err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", src.Name, err))
		}
	}
	return errors.Join(errs...)
}

func (m *Manager) fetchIndex(ctx context.Context, src Source) ([]byte, []byte, error) {
	for _, name := range []string{"index2.json", "index.json"} {
		data, err := m.get(ctx, src.URL+"/"+name, index.MaxBytes)
		if errors.Is(err, errNotFound) && name != "index.json" {
			continue
		}
		if err != nil {
			return nil, nil, err
		}
		signature, err := m.get(ctx, src.URL+"/"+name+".cose", 65536)
		if err != nil {
			return nil, nil, err
		}
		return data, signature, nil
	}
	return nil, nil, errNotFound
}

func (m *Manager) refresh(ctx context.Context, src Source) error {
	data, signature, err := m.fetchIndex(ctx, src)
	if err != nil {
		return err
	}
	certs, err := m.get(ctx, src.URL+"/index.certs", 65536)
	if err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	signed, err := index.Verify(data, signature, certs, m.store, m.cfg.Now(), m.reg.Seen[src.Name])
	if err != nil {
		return err
	}
	dir := m.cacheDir(src)
	for name, content := range map[string][]byte{"index.json": data, "index.json.cose": signature, "index.certs": certs} {
		if err := writeAtomic(filepath.Join(dir, name), content, 0o644); err != nil {
			return err
		}
	}
	m.indexes[src.Name] = signed
	if signed.Index.Sequence > m.reg.Seen[src.Name] {
		m.reg.Seen[src.Name] = signed.Index.Sequence
		return m.reg.save()
	}
	return nil
}

func (m *Manager) Available() []Available {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []Available
	names := make([]string, 0, len(m.indexes))
	for name := range m.indexes {
		names = append(names, name)
	}
	sort.Strings(names)
	official := map[string]bool{}
	for _, src := range m.cfg.Sources {
		official[src.Name] = src.Official
	}
	for _, name := range names {
		for _, app := range m.indexes[name].Index.Apps {
			if isFramework(&app) {
				continue
			}
			a := Available{App: app, Source: name, Official: official[name]}
			var have uint64
			if inst := m.reg.Apps[app.ID]; inst != nil && inst.Source == name {
				slot := inst.Active
				a.Installed = &slot
				have = slot.Sequence
			}
			a.NeedsOS = m.needsOS(&app, have)
			out = append(out, a)
		}
	}
	return out
}

func (m *Manager) Updates() []string {
	m.mu.Lock()
	defer m.mu.Unlock()
	var ids []string
	for _, inst := range m.reg.list() {
		if inst.Framework {
			continue
		}
		signed := m.indexes[inst.Source]
		if signed == nil {
			continue
		}
		app := signed.Index.Find(inst.ID)
		if app == nil {
			continue
		}
		latest := app.LatestFor(m.cfg.Arch, m.cfg.OSBuild)
		if latest == nil || latest.Sequence <= inst.Active.Sequence {
			continue
		}
		if inst.Previous != nil && inst.Previous.Sequence >= latest.Sequence {
			continue
		}
		ids = append(ids, inst.ID)
	}
	return ids
}

func (m *Manager) needsOS(app *index.App, installed uint64) string {
	newest := app.Latest(m.cfg.Arch)
	if newest == nil || newest.Sequence <= installed || index.OSAtLeast(m.cfg.OSBuild, newest.MinOS) {
		return ""
	}
	return newest.MinOS
}

func systemBuild(path string) string {
	data, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	for _, line := range strings.Split(string(data), "\n") {
		value, ok := strings.CutPrefix(line, "BUILD_ID=")
		if !ok {
			continue
		}
		value = strings.Trim(strings.TrimSpace(value), "\"'")
		if index.ValidOSBuild(value) {
			return value
		}
	}
	return ""
}

func (m *Manager) Installed() []Installed {
	m.mu.Lock()
	defer m.mu.Unlock()
	return slices.DeleteFunc(m.reg.list(), func(app Installed) bool { return app.Framework })
}

func (m *Manager) find(id string) (string, *index.App) {
	names := make([]string, 0, len(m.indexes))
	for name := range m.indexes {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		if app := m.indexes[name].Index.Find(id); app != nil {
			return name, app
		}
	}
	return "", nil
}

func (m *Manager) download(ctx context.Context, r *index.Release, dest string, progress Progress) error {
	f, err := os.OpenFile(dest, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
	if err != nil {
		return err
	}
	defer f.Close()
	h := sha256.New()
	var done int64
	buf := make([]byte, 1<<20)
	for _, url := range r.URLs() {
		if err := m.fetchPiece(ctx, url, r.Size, f, h, &done, buf, progress); err != nil {
			return err
		}
	}
	if done != r.Size || hex.EncodeToString(h.Sum(nil)) != r.SHA256 {
		return fmt.Errorf("%w: size or digest", ErrMismatch)
	}
	return f.Sync()
}

func (m *Manager) fetchPiece(ctx context.Context, url string, size int64, f *os.File, h hash.Hash, done *int64, buf []byte, progress Progress) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return err
	}
	resp, err := m.cfg.Client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("manager: %s: %s", url, resp.Status)
	}
	body := io.LimitReader(resp.Body, size-*done+1)
	for {
		n, err := body.Read(buf)
		if n > 0 {
			*done += int64(n)
			if *done > size {
				return fmt.Errorf("%w: the image is larger than listed", ErrMismatch)
			}
			h.Write(buf[:n])
			if _, err := f.Write(buf[:n]); err != nil {
				return err
			}
			if progress != nil {
				progress("download", *done, size)
			}
		}
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
	}
}

func (m *Manager) Install(ctx context.Context, id string, progress Progress) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if err := m.install(ctx, id, false, progress); err != nil {
		m.dropFrameworks()
		return err
	}
	m.dropFrameworks()
	return m.exportSchemas()
}

func (m *Manager) install(ctx context.Context, id string, framework bool, progress Progress) error {
	source, app := m.find(id)
	if app == nil || isFramework(app) != framework {
		return ErrUnknownApp
	}
	release := app.LatestFor(m.cfg.Arch, m.cfg.OSBuild)
	if release == nil {
		if app.Latest(m.cfg.Arch) != nil {
			return ErrNeedsNewerOS
		}
		return ErrNoRelease
	}
	current := m.reg.Apps[id]
	if current != nil && current.Active.Sequence >= release.Sequence {
		return ErrUpToDate
	}
	staging := filepath.Join(m.cfg.State, "staging")
	if err := os.MkdirAll(staging, 0o700); err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Join(m.cfg.State, "images"), 0o755); err != nil {
		return err
	}
	stagedImage := filepath.Join(staging, release.Slot+".sxi")
	stagedHash := filepath.Join(staging, release.Slot+".verity")
	os.Remove(stagedImage)
	os.Remove(stagedHash)
	defer os.Remove(stagedImage)
	defer os.Remove(stagedHash)
	if err := m.download(ctx, release, stagedImage, progress); err != nil {
		return err
	}
	if progress != nil {
		progress("verify", 0, 1)
	}
	slot := index.Decode32(release.Slot)
	salt, uuid := image.SaltFor(slot)
	packed, err := image.Describe(stagedImage, salt, uuid)
	if err != nil {
		return err
	}
	if hex.EncodeToString(packed.Verity.RootHash[:]) != release.Verity {
		return fmt.Errorf("%w: verity root hash", ErrMismatch)
	}
	if err := writeAtomic(stagedHash, packed.Verity.Tree, 0o644); err != nil {
		return err
	}
	stageMount := filepath.Join(m.cfg.Run, "staging", release.Slot[:32])
	stageName := "sxi-stage-" + release.Slot[:24]
	if err := m.cfg.Mounter.Mount(stagedImage, stagedHash, packed.Verity.RootHash, stageName, stageMount, false); err != nil {
		return err
	}
	verified, verr := bundle.Verify(stageMount, m.store, m.cfg.Now())
	var requires []string
	if verr == nil {
		requires, verr = readRequires(stageMount)
	}
	m.cfg.Mounter.Release(stageName, stageMount, stagedImage, stagedHash)
	os.Remove(stageMount)
	if verr != nil {
		return verr
	}
	man := verified.Manifest
	if verified.SlotID != slot || man.ApplicationID != id || man.ReleaseSequence != release.Sequence {
		return fmt.Errorf("%w: the image holds another release", ErrMismatch)
	}
	if !hasEntry(man, m.cfg.Arch) {
		return ErrNoRelease
	}
	if framework && len(requires) > 0 {
		return fmt.Errorf("%w: a framework cannot require another", ErrRequires)
	}
	if err := m.installFrameworks(ctx, source, requires, progress); err != nil {
		return err
	}
	if err := os.Rename(stagedImage, m.imagePath(release.Slot)); err != nil {
		return err
	}
	if err := os.Rename(stagedHash, m.hashPath(release.Slot)); err != nil {
		return err
	}
	if err := m.store.Accept(verified.Signer, man); err != nil {
		return err
	}
	next := &Installed{
		ID:        id,
		Name:      man.DisplayName,
		Publisher: hex.EncodeToString(man.PublisherIdentity[:]),
		Source:    source,
		Active:    Slot{Version: man.ReleaseVersion, Sequence: man.ReleaseSequence, Slot: release.Slot, Verity: release.Verity, SHA256: release.SHA256, Requires: requires},
		Installed: m.cfg.Now().UTC().Format(time.RFC3339),
		Framework: framework,
	}
	if current != nil {
		previous := current.Active
		next.Previous = &previous
		m.deactivate(current)
		if current.Previous != nil && current.Previous.Slot != release.Slot {
			os.Remove(m.imagePath(current.Previous.Slot))
			os.Remove(m.hashPath(current.Previous.Slot))
		}
	}
	m.reg.Apps[id] = next
	if err := m.reg.save(); err != nil {
		return err
	}
	if progress != nil {
		progress("activate", 1, 1)
	}
	if err := m.activate(next); err != nil {
		if current != nil {
			m.reg.Apps[id] = current
			if serr := m.reg.save(); serr != nil {
				return errors.Join(err, serr)
			}
			if aerr := m.activate(current); aerr != nil {
				return errors.Join(err, aerr)
			}
		}
		return err
	}
	return nil
}

func hasEntry(man *wire.Manifest, arch string) bool {
	want := map[string]wire.Architecture{"amd64": wire.AMD64, "arm64": wire.ARM64}[arch]
	for _, e := range man.EntryPoints {
		if e.Architecture == want && e.Personality == wire.Linux {
			return true
		}
	}
	return false
}

func (m *Manager) Remove(id string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	app := m.reg.Apps[id]
	if app == nil {
		return ErrNotInstalled
	}
	if app.Framework && m.required(id) {
		return ErrRequired
	}
	m.deactivate(app)
	delete(m.reg.Apps, id)
	if err := m.reg.save(); err != nil {
		return err
	}
	if err := m.exportSchemas(); err != nil {
		log.Printf("schemas: %v", err)
	}
	for _, slot := range []*Slot{&app.Active, app.Previous} {
		if slot != nil {
			os.Remove(m.imagePath(slot.Slot))
			os.Remove(m.hashPath(slot.Slot))
		}
	}
	m.dropFrameworks()
	return nil
}

func (m *Manager) Rollback(id string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	app := m.reg.Apps[id]
	if app == nil {
		return ErrNotInstalled
	}
	if app.Previous == nil {
		return ErrNoPrevious
	}
	m.deactivate(app)
	current := app.Active
	app.Active, app.Previous = *app.Previous, &current
	if err := m.reg.save(); err != nil {
		return err
	}
	if err := m.activate(app); err != nil {
		*app.Previous, app.Active = app.Active, current
		if saveErr := m.reg.save(); saveErr != nil {
			log.Printf("rollback: %v", saveErr)
		}
		if againErr := m.activate(app); againErr != nil {
			log.Printf("rollback: %v", againErr)
		}
		return err
	}
	return m.exportSchemas()
}

func (m *Manager) MarshalState() ([]byte, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return json.Marshal(m.reg.list())
}
