package manager

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestExportShareRefreshesIconThemes(t *testing.T) {
	run := t.TempDir()
	m := &Manager{cfg: Config{Run: run}}
	for _, id := range []string{"org.example.one", "org.example.two"} {
		apps := filepath.Join(m.appMount(id), "share", "icons", "hicolor", "scalable", "apps")
		os.MkdirAll(apps, 0o755)
		os.WriteFile(filepath.Join(apps, id+".svg"), []byte("<svg/>"), 0o644)
	}
	m.exportShare("org.example.one")
	theme := filepath.Join(m.shareDir(), "icons", "hicolor")
	old := time.Now().Add(-time.Hour)
	os.Chtimes(theme, old, old)
	m.exportShare("org.example.two")
	if _, err := os.Lstat(filepath.Join(theme, "scalable", "apps", "org.example.two.svg")); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(theme)
	if err != nil {
		t.Fatal(err)
	}
	if !info.ModTime().After(old.Add(time.Minute)) {
		t.Fatalf("theme directory not refreshed after a second export: %v", info.ModTime())
	}
	os.Chtimes(theme, old, old)
	m.unexportShare("org.example.two")
	info, _ = os.Stat(theme)
	if !info.ModTime().After(old.Add(time.Minute)) {
		t.Fatalf("theme directory not refreshed after removal: %v", info.ModTime())
	}
}

func TestExportShareLinksCardsBesideTheirModules(t *testing.T) {
	run := t.TempDir()
	m := &Manager{cfg: Config{Run: run}}
	id := "org.example.notes"
	cards := filepath.Join(m.appMount(id), "share", "singularity", "cards")
	modules := filepath.Join(m.appMount(id), "lib", "singularity", "cards")
	os.MkdirAll(cards, 0o755)
	os.MkdirAll(modules, 0o755)
	os.WriteFile(filepath.Join(cards, id+".card"), []byte("[Card]\n"), 0o644)
	os.WriteFile(filepath.Join(modules, "libnotes-card.so"), []byte{0x7f}, 0o644)
	m.exportShare(id)
	for _, name := range []string{id + ".card", "libnotes-card.so"} {
		if _, err := os.Stat(filepath.Join(m.shareDir(), "singularity", "cards", name)); err != nil {
			t.Fatal(err)
		}
	}
}

func TestAutostartEntriesFollowTheApplication(t *testing.T) {
	run := t.TempDir()
	m := &Manager{cfg: Config{Run: run}}
	id := "org.example.tasks"
	dir := filepath.Join(m.appMount(id), "etc", "xdg", "autostart")
	os.MkdirAll(dir, 0o755)
	os.WriteFile(filepath.Join(dir, id+".reminders.desktop"), []byte("[Desktop Entry]\nType=Application\nName=Reminders\nExec=tasks --background\n"), 0o644)
	os.WriteFile(filepath.Join(dir, "org.other.desktop"), []byte("[Desktop Entry]\nType=Application\nName=Other\nExec=other\n"), 0o644)
	entry := filepath.Join(m.appMount(id), "bin", "tasks")
	m.exportAutostart(id, entry, "")
	data, err := os.ReadFile(filepath.Join(m.autostartDir(), id+".reminders.desktop"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), "Exec="+entry+" --background\n") || !strings.Contains(string(data), "X-SXI-Application="+id+"\n") {
		t.Fatalf("unexpected entry:\n%s", data)
	}
	if _, err := os.Stat(filepath.Join(m.autostartDir(), "org.other.desktop")); err == nil {
		t.Fatal("an entry named after another application was exported")
	}
	m.unexport(id)
	if _, err := os.Stat(filepath.Join(m.autostartDir(), id+".reminders.desktop")); err == nil {
		t.Fatal("autostart entry left behind after removal")
	}
}

func TestExportShareLinksOnlyMachineDescriptions(t *testing.T) {
	run := t.TempDir()
	m := &Manager{cfg: Config{Run: run}}
	id := "dev.sinty.android"
	machines := filepath.Join(m.appMount(id), "share", "singularity", "machines")
	os.MkdirAll(filepath.Join(machines, "android"), 0o755)
	os.WriteFile(filepath.Join(machines, "android.machine"), []byte("[Machine]\nKernel=android/kernel\n"), 0o644)
	os.WriteFile(filepath.Join(machines, "android", "kernel"), []byte{0x4d, 0x5a}, 0o644)
	os.WriteFile(filepath.Join(machines, "notes.txt"), []byte("x"), 0o644)
	m.exportShare(id)
	exported := filepath.Join(m.shareDir(), "singularity", "machines")
	target, err := os.Readlink(filepath.Join(exported, "android.machine"))
	if err != nil || target != filepath.Join(machines, "android.machine") {
		t.Fatalf("description link = %q, %v", target, err)
	}
	for _, name := range []string{"notes.txt", "android"} {
		if _, err := os.Lstat(filepath.Join(exported, name)); err == nil {
			t.Fatalf("%s was exported", name)
		}
	}
	m.unexportShare(id)
	if _, err := os.Lstat(filepath.Join(exported, "android.machine")); err == nil {
		t.Fatal("the description stayed after removal")
	}
}

func TestExportShareLinksTheGuideOfTheApplication(t *testing.T) {
	m := &Manager{cfg: Config{Run: t.TempDir()}}
	id := "org.example.guide"
	page := filepath.Join("singularity", "help", "C", id, "index.md")
	source := filepath.Join(m.appMount(id), "share", page)
	os.MkdirAll(filepath.Dir(source), 0o755)
	os.WriteFile(source, []byte("---\ntitle: Example\n---\n"), 0o644)
	m.exportShare(id)
	target, err := os.Readlink(filepath.Join(m.shareDir(), page))
	if err != nil {
		t.Fatal(err)
	}
	if target != source {
		t.Fatalf("got %s, want %s", target, source)
	}
	m.unexportShare(id)
	if _, err := os.Lstat(filepath.Join(m.shareDir(), page)); !os.IsNotExist(err) {
		t.Fatalf("the guide is still there after the application left: %v", err)
	}
}
