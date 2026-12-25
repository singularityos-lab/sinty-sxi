package manager

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/singularityos-lab/sinty-sxi/index"
)

func TestFrameworksFollowTheApplications(t *testing.T) {
	m, p, server, base := setup(t)
	ctx := context.Background()
	const hello, notes, old, fresh = "dev.sinty.hello", "dev.sinty.notes", "dev.sinty.toolkit.a1", "dev.sinty.toolkit.b2"
	framework := func(id string) index.App {
		return index.App{ID: id, Name: "Toolkit", Categories: []string{"Framework"}, Releases: []index.Release{p.releaseOf(t, id, 1, id)}}
	}
	first, second := framework(old), framework(fresh)
	helloOne := p.releaseOf(t, hello, 1, "one", old)
	helloTwo := p.releaseOf(t, hello, 2, "two", fresh)
	helloThree := p.releaseOf(t, hello, 3, "three", fresh)
	notesOne := p.releaseOf(t, notes, 1, "notes", fresh)
	publish := func(sequence uint64, releases ...index.Release) {
		t.Helper()
		p.publishApps(t, server.URL, sequence, first, second,
			index.App{ID: hello, Name: "Hello", Releases: releases},
			index.App{ID: notes, Name: "Notes", Releases: []index.Release{notesOne}})
		if err := m.Refresh(ctx); err != nil {
			t.Fatal(err)
		}
	}
	mounted := func(id string) bool {
		_, err := os.Stat(filepath.Join(base, "run", "apps", id, "Images/amd64/main"))
		return err == nil
	}
	expect := func(step string, want map[string]bool) {
		t.Helper()
		for id, there := range want {
			if mounted(id) != there {
				t.Fatalf("%s: %s mounted = %v", step, id, !there)
			}
		}
	}
	install := func(id string) {
		t.Helper()
		if err := m.Install(ctx, id, nil); err != nil {
			t.Fatal(err)
		}
	}

	publish(1, helloOne)
	if len(m.Available()) != 2 {
		t.Fatalf("frameworks are offered as applications: %+v", m.Available())
	}
	if err := m.Install(ctx, old, nil); !errors.Is(err, ErrUnknownApp) {
		t.Fatalf("installing a framework alone = %v", err)
	}
	install(hello)
	if _, err := os.Stat(m.desktopPath(old)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("a framework shows up among the applications: %v", err)
	}
	if _, err := os.Stat(m.desktopPath(hello)); err != nil {
		t.Fatal(err)
	}
	expect("install", map[string]bool{hello: true, old: true, fresh: false})
	if len(m.Installed()) != 1 {
		t.Fatalf("installed = %+v", m.Installed())
	}
	if err := m.Remove(old); !errors.Is(err, ErrRequired) {
		t.Fatalf("removing a required framework = %v", err)
	}

	publish(2, helloOne, helloTwo)
	install(hello)
	expect("update", map[string]bool{old: true, fresh: true})
	if err := m.Rollback(hello); err != nil {
		t.Fatal(err)
	}
	expect("rollback", map[string]bool{old: true, fresh: true})

	install(notes)
	publish(3, helloOne, helloTwo, helloThree)
	install(hello)
	if err := m.Remove(notes); err != nil {
		t.Fatal(err)
	}
	expect("removal of another application", map[string]bool{notes: false, old: true, fresh: true})
	if err := m.Remove(hello); err != nil {
		t.Fatal(err)
	}
	expect("removal", map[string]bool{hello: false, old: false, fresh: false})
	images, _ := os.ReadDir(filepath.Join(base, "state", "images"))
	if len(images) != 0 {
		t.Fatalf("images left behind: %v", images)
	}
}

func TestFrameworkMissingFromTheSource(t *testing.T) {
	m, p, server, _ := setup(t)
	ctx := context.Background()
	p.publishApps(t, server.URL, 1,
		index.App{ID: "dev.sinty.hello", Name: "Hello", Releases: []index.Release{p.releaseOf(t, "dev.sinty.hello", 1, "one", "dev.sinty.toolkit.a1")}},
		index.App{ID: "dev.sinty.notes", Name: "Notes", Releases: []index.Release{p.releaseOf(t, "dev.sinty.notes", 1, "notes", "dev.sinty.hello")}})
	if err := m.Refresh(ctx); err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"dev.sinty.hello", "dev.sinty.notes"} {
		if err := m.Install(ctx, id, nil); !errors.Is(err, ErrRequires) {
			t.Fatalf("%s = %v", id, err)
		}
	}
	if len(m.reg.Apps) != 0 {
		t.Fatalf("left installed: %+v", m.reg.Apps)
	}
}
