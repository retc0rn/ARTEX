package sandbox

import (
	"context"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"strings"

	"github.com/pkg/sftp"
	"golang.org/x/crypto/ssh"
)

// WS3 §4.5: SFTP workspace sync between the panel task dir and the remote
// profile workspace. Push mirrors the panel workspace up before the first exec
// of a task; pull brings changed/new files back after each exec so evidence
// lands in the panel workspace. Both directions honor the same caps and skips:
// the capture-proxy traffic dir and VCS metadata never cross.

const (
	// MaxWorkspaceSyncBytes caps one sync direction (256 MiB, WS3 §4.5).
	MaxWorkspaceSyncBytes = 256 << 20
	// MaxWorkspaceSyncFiles caps the file count of one sync direction.
	MaxWorkspaceSyncFiles = 20000
)

// workspaceSkipDirs never cross the sync boundary: the capture proxy's traffic
// dir (huge, panel-local evidence), VCS metadata, and the runner's own state.
var workspaceSkipDirs = map[string]bool{
	"traffic": true,
	".git":    true,
	".svn":    true,
	".hg":     true,
}

// syncBudget tracks the remaining byte/file budget of one sync direction.
type syncBudget struct {
	bytesLeft int64
	filesLeft int
	truncated bool
}

func (b *syncBudget) take(size int64) bool {
	if b.filesLeft <= 0 || size > b.bytesLeft {
		b.truncated = true
		return false
	}
	b.bytesLeft -= size
	b.filesLeft--
	return true
}

func newSyncBudget() *syncBudget {
	return &syncBudget{bytesLeft: MaxWorkspaceSyncBytes, filesLeft: MaxWorkspaceSyncFiles}
}

// pushWorkspace mirrors localDir into the remote task dir. The remote workdir
// (remoteDir) is the directory execs cd into; the workspace root above it is
// remoteDir's parent when the workdir is a subdirectory of it.
func (r *SSHRunner) pushWorkspace(ctx context.Context, client *ssh.Client, taskID, localDir, remoteDir string) error {
	remoteRoot := r.remoteDir(taskID, "") // workspace root on the remote
	return r.syncDir(ctx, client, localDir, remoteRoot, true, taskID)
}

// pullWorkspace mirrors the remote workspace back into the panel task dir.
func (r *SSHRunner) pullWorkspace(ctx context.Context, client *ssh.Client, taskID, localDir, remoteDir string) error {
	remoteRoot := r.remoteDir(taskID, "")
	return r.syncDir(ctx, client, localDir, remoteRoot, false, taskID)
}

// syncDir copies between localDir (panel) and remoteRoot (profile), push when
// push=true, pull otherwise.
func (r *SSHRunner) syncDir(ctx context.Context, client *ssh.Client, localDir, remoteRoot string, push bool, taskID string) error {
	if _, err := os.Stat(localDir); err != nil {
		if os.IsNotExist(err) && !push {
			if err := os.MkdirAll(localDir, 0o755); err != nil {
				return err
			}
		} else if os.IsNotExist(err) {
			// Nothing to push: the workspace does not exist yet.
			return nil
		} else {
			return err
		}
	}
	fc, err := sftp.NewClient(client)
	if err != nil {
		return fmt.Errorf("sftp: %w", err)
	}
	defer fc.Close()

	budget := newSyncBudget()
	if push {
		err = r.pushTree(ctx, fc, localDir, remoteRoot, budget)
	} else {
		err = r.pullTree(ctx, fc, localDir, remoteRoot, budget)
	}
	if budget.truncated && r.prof.OnSyncNote != nil {
		r.prof.OnSyncNote(taskID, "workspace sync hit the size/file cap; use sync_workspace for large transfers")
	}
	return err
}

// pushTree walks localDir and writes every non-skipped file to remoteRoot.
func (r *SSHRunner) pushTree(ctx context.Context, fc *sftp.Client, localDir, remoteRoot string, budget *syncBudget) error {
	return filepath.WalkDir(localDir, func(p string, de fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		rel, err := filepath.Rel(localDir, p)
		if err != nil || rel == "." {
			return err
		}
		relSlash := filepath.ToSlash(rel)
		top := strings.SplitN(relSlash, "/", 2)[0]
		if de.IsDir() {
			if workspaceSkipDirs[de.Name()] && relSlash == top {
				return filepath.SkipDir
			}
			return fc.MkdirAll(path.Join(remoteRoot, relSlash))
		}
		if !de.Type().IsRegular() {
			return nil // symlinks/sockets/devices never cross
		}
		info, err := de.Info()
		if err != nil {
			return err
		}
		if !budget.take(info.Size()) {
			return nil
		}
		return copyFileToRemote(fc, p, path.Join(remoteRoot, relSlash), info.Mode())
	})
}

func copyFileToRemote(fc *sftp.Client, localPath, remotePath string, mode os.FileMode) error {
	if err := fc.MkdirAll(path.Dir(remotePath)); err != nil {
		return err
	}
	src, err := os.Open(localPath)
	if err != nil {
		return err
	}
	defer src.Close()
	dst, err := fc.OpenFile(remotePath, os.O_WRONLY|os.O_CREATE|os.O_TRUNC)
	if err != nil {
		return err
	}
	_, copyErr := io.Copy(dst, src)
	closeErr := dst.Close()
	if copyErr != nil {
		return copyErr
	}
	_ = fc.Chmod(remotePath, mode&0o777)
	return closeErr
}

// pullTree walks remoteRoot and writes every non-skipped file into localDir.
func (r *SSHRunner) pullTree(ctx context.Context, fc *sftp.Client, localDir, remoteRoot string, budget *syncBudget) error {
	walker := fc.Walk(remoteRoot)
	for walker.Step() {
		if err := walker.Err(); err != nil {
			// A missing remote root means nothing was ever created there.
			if os.IsNotExist(err) || strings.Contains(err.Error(), "no such file") {
				return nil
			}
			return err
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		rel, err := filepath.Rel(remoteRoot, walker.Path())
		if err != nil || rel == "." {
			continue
		}
		relSlash := filepath.ToSlash(rel)
		info := walker.Stat()
		if info.IsDir() {
			if workspaceSkipDirs[info.Name()] && !strings.Contains(relSlash, "/") {
				walker.SkipDir()
				continue
			}
			if err := os.MkdirAll(filepath.Join(localDir, relSlash), 0o755); err != nil {
				return err
			}
			continue
		}
		if !info.Mode().IsRegular() {
			continue
		}
		if !budget.take(info.Size()) {
			continue
		}
		if err := copyFileFromRemote(fc, walker.Path(), filepath.Join(localDir, relSlash), info.Mode()); err != nil {
			return err
		}
	}
	return nil
}

func copyFileFromRemote(fc *sftp.Client, remotePath, localPath string, mode os.FileMode) error {
	if err := os.MkdirAll(filepath.Dir(localPath), 0o755); err != nil {
		return err
	}
	src, err := fc.Open(remotePath)
	if err != nil {
		return err
	}
	defer src.Close()
	dst, err := os.OpenFile(localPath, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, mode&0o777)
	if err != nil {
		return err
	}
	_, copyErr := io.Copy(dst, src)
	closeErr := dst.Close()
	if copyErr != nil {
		return copyErr
	}
	return closeErr
}
