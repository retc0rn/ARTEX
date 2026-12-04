package server

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

	pgdb "github.com/Autumn-27/artex/db"
)

// =====================================================================
// WS4 task workspace paths (docs/fork/DESIGN.md §5)
// =====================================================================
//
// Task workspaces nest under the project directory —
// <dataDir>/projects/<client-slug>/<project-slug>/tasks/<id>/ — while
// unassigned tasks keep the legacy flat <dataDir>/tasks/<id>/. Every
// construction of a task-workspace path routes through these helpers so the
// layout rule lives in exactly one place. The resolved relative root is frozen
// on projects.workspace_dir at creation, so a rename never moves data
// underneath a running engagement.

// taskWorkBase returns the base under which a task's workspace tree lives:
// dataDir itself for unassigned tasks, or dataDir/<workspace_dir> for project
// tasks. Workspace paths derive from it as <base>/tasks/<id>/..., so callers
// that used to join dataDir directly keep their shape. Resolution failures
// fall back to the flat layout — a task whose project row briefly cannot be
// read must not strand its workspace.
func taskWorkBase(pg *pgdb.DB, dataDir string, taskID int64) string {
	if pg == nil || taskID <= 0 {
		return dataDir
	}
	dir, err := pg.Projects().TaskWorkspaceDir(taskID)
	if err != nil || dir == "" {
		return dataDir
	}
	return filepath.Join(dataDir, filepath.FromSlash(dir))
}

// taskDataDir returns the absolute workspace directory of a task.
func taskDataDir(pg *pgdb.DB, dataDir string, taskID int64) string {
	return filepath.Join(taskWorkBase(pg, dataDir, taskID), "tasks", strconv.FormatInt(taskID, 10))
}

// taskWorkspaceRel returns the task's workspace path relative to the data dir
// (tasks/<id> or projects/<client-slug>/<slug>/tasks/<id>).
func taskWorkspaceRel(pg *pgdb.DB, taskID int64) string {
	id := strconv.FormatInt(taskID, 10)
	if pg != nil && taskID > 0 {
		if dir, err := pg.Projects().TaskWorkspaceDir(taskID); err == nil && dir != "" {
			return filepath.Join(filepath.FromSlash(dir), "tasks", id)
		}
	}
	return filepath.Join("tasks", id)
}

// workspaceSlugPart matches one path segment of a project workspace_dir: the
// migration 0035 slug shape or the _no-client fallback level.
var workspaceSlugPart = regexp.MustCompile(`^(_no-client|[a-z0-9][a-z0-9-]{0,62})$`)

// projectTaskParents enumerates the existing projects/<client>/<slug>/tasks
// directories under the data dir, so crash recovery finds delete-staging dirs
// of project tasks too. Unknown or malformed levels are ignored.
func projectTaskParents(dataDir string) []string {
	var out []string
	clients, err := os.ReadDir(filepath.Join(dataDir, "projects"))
	if err != nil {
		return nil
	}
	for _, client := range clients {
		if !client.IsDir() || !workspaceSlugPart.MatchString(client.Name()) {
			continue
		}
		projects, err := os.ReadDir(filepath.Join(dataDir, "projects", client.Name()))
		if err != nil {
			continue
		}
		for _, project := range projects {
			if !project.IsDir() || !workspaceSlugPart.MatchString(project.Name()) {
				continue
			}
			out = append(out, filepath.Join(dataDir, "projects", client.Name(), project.Name(), "tasks"))
		}
	}
	return out
}

// validTaskWorkspaceRel reports whether rel (relative to the data dir) is a
// server-derived task workspace path: tasks/<id> for unassigned tasks or
// projects/<client-slug>/<project-slug>/tasks/<id> for project tasks. The
// archive journal validators use this to recognize project-nested sources
// without a database.
func validTaskWorkspaceRel(rel, taskID string) bool {
	parts := strings.Split(filepath.ToSlash(filepath.Clean(rel)), "/")
	if len(parts) == 2 {
		return parts[0] == "tasks" && parts[1] == taskID
	}
	if len(parts) == 5 {
		return parts[0] == "projects" &&
			workspaceSlugPart.MatchString(parts[1]) &&
			workspaceSlugPart.MatchString(parts[2]) &&
			parts[3] == "tasks" && parts[4] == taskID
	}
	return false
}

// validTaskWorkspacePath reports whether cleanPath is the dataDir-joined form
// of a valid task workspace rel for taskID. Both paths must already be clean.
func validTaskWorkspacePath(cleanDataDir, cleanPath, taskID string) bool {
	rel, err := filepath.Rel(cleanDataDir, cleanPath)
	if err != nil || rel == "." || strings.HasPrefix(rel, "..") {
		return false
	}
	return validTaskWorkspaceRel(rel, taskID)
}

// moveTaskWorkspace moves a task's workspace directory between layout roots
// (project assign/move/unassign). A missing source is not an error: a task
// that never ran has no workspace yet. Returns whether a directory was moved.
// The rename is tried first; a cross-device failure falls back to copy+remove
// so a data dir spanning mounts still moves.
func moveTaskWorkspace(srcDir, dstDir string) (bool, error) {
	if srcDir == dstDir {
		return false, nil
	}
	if _, err := os.Lstat(srcDir); os.IsNotExist(err) {
		return false, nil
	} else if err != nil {
		return false, err
	}
	if _, err := os.Lstat(dstDir); err == nil {
		return false, fmt.Errorf("destination workspace already exists: %s", dstDir)
	} else if !os.IsNotExist(err) {
		return false, err
	}
	if err := os.MkdirAll(filepath.Dir(dstDir), 0o755); err != nil {
		return false, err
	}
	if err := os.Rename(srcDir, dstDir); err == nil {
		return true, nil
	} else if !isCrossDeviceError(err) {
		return false, fmt.Errorf("move workspace %s -> %s: %w", srcDir, dstDir, err)
	}
	if err := copyDirTree(srcDir, dstDir); err != nil {
		_ = os.RemoveAll(dstDir)
		return false, fmt.Errorf("copy workspace %s -> %s: %w", srcDir, dstDir, err)
	}
	if err := os.RemoveAll(srcDir); err != nil {
		return true, fmt.Errorf("workspace copied but the old tree remains at %s: %w", srcDir, err)
	}
	return true, nil
}

// isCrossDeviceError recognizes the rename-across-filesystems failure without
// importing platform-specific errno values.
func isCrossDeviceError(err error) bool {
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "cross-device") || strings.Contains(msg, "not same device") ||
		strings.Contains(msg, "exdev") || strings.Contains(msg, "different filesystem")
}

// copyDirTree copies a directory tree without following symlinks (they are
// recreated as links pointing at the original target).
func copyDirTree(src, dst string) error {
	return filepath.WalkDir(src, func(path string, entry os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(src, path)
		if err != nil {
			return err
		}
		target := filepath.Join(dst, rel)
		info, err := entry.Info()
		if err != nil {
			return err
		}
		switch {
		case info.Mode()&os.ModeSymlink != 0:
			link, err := os.Readlink(path)
			if err != nil {
				return err
			}
			return os.Symlink(link, target)
		case entry.IsDir():
			return os.MkdirAll(target, info.Mode().Perm())
		case info.Mode().IsRegular():
			data, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			return os.WriteFile(target, data, info.Mode().Perm())
		default:
			// Sockets, devices and fifos are not workspace content; skip them
			// rather than failing the whole move.
			return nil
		}
	})
}
