package manager

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/singularityos-lab/sinty-sxi/index"
)

const (
	frameworkCategory = "Framework"
	requiresPath      = "share/sxi/requires"
	maxRequires       = 8
)

var (
	ErrRequires = errors.New("manager: invalid framework requirement")
	ErrRequired = errors.New("manager: an installed application requires this framework")
)

func isFramework(app *index.App) bool {
	return slices.Contains(app.Categories, frameworkCategory)
}

// readRequires returns the frameworks named by a mounted bundle, one identifier per line.
func readRequires(root string) ([]string, error) {
	f, err := os.Open(filepath.Join(root, requiresPath))
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var ids []string
	lines := bufio.NewScanner(io.LimitReader(f, 4096))
	for lines.Scan() {
		id := strings.TrimSpace(lines.Text())
		if id == "" || slices.Contains(ids, id) {
			continue
		}
		if !validName(id) || len(ids) == maxRequires {
			return nil, fmt.Errorf("%w: %q", ErrRequires, id)
		}
		ids = append(ids, id)
	}
	return ids, lines.Err()
}

// installFrameworks installs what an application requires and does not have yet, from the source of the application.
func (m *Manager) installFrameworks(ctx context.Context, source string, ids []string, progress Progress) error {
	for _, id := range ids {
		if have := m.reg.Apps[id]; have != nil {
			if !have.Framework {
				return fmt.Errorf("%w: %s is an application", ErrRequires, id)
			}
			continue
		}
		from, app := m.find(id)
		if app == nil || from != source || !isFramework(app) {
			return fmt.Errorf("%w: %s is not offered as a framework", ErrRequires, id)
		}
		if err := m.install(ctx, id, true, progress); err != nil {
			return fmt.Errorf("%s: %w", id, err)
		}
	}
	return nil
}

// required reports whether an installed application, or the release it can roll back to, loads the framework.
func (m *Manager) required(id string) bool {
	for _, app := range m.reg.Apps {
		if slices.Contains(app.Active.Requires, id) || app.Previous != nil && slices.Contains(app.Previous.Requires, id) {
			return true
		}
	}
	return false
}

// dropFrameworks removes the frameworks no application requires any more.
func (m *Manager) dropFrameworks() {
	for _, app := range m.reg.list() {
		if !app.Framework || m.required(app.ID) {
			continue
		}
		m.deactivate(&app)
		delete(m.reg.Apps, app.ID)
		if err := m.reg.save(); err != nil {
			log.Printf("%s: %v", app.ID, err)
			return
		}
		os.Remove(m.imagePath(app.Active.Slot))
		os.Remove(m.hashPath(app.Active.Slot))
	}
}
