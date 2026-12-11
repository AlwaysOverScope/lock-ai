package runtime

import (
	"archive/tar"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"
	"unsafe"
)

const (
	// Linux ioctl FICLONE (0x40049409) for instant CoW reflinks on btrfs/xfs/bcachefs.
	ioctlFICLONE = 0x40049409

	// MaxCheckpointBytes caps total uncompressed bytes written or extracted during
	// Checkpoint/Restore (512 MiB) to prevent sparse-file or tar-bomb disk exhaustion.
	MaxCheckpointBytes int64 = 512 * 1024 * 1024

	// MaxCheckpointFiles caps total entries written or extracted during Checkpoint/Restore.
	MaxCheckpointFiles = 50_000

	// Linux O_PATH constant (identical on x86_64 and aarch64) for symlink-safe openat().
	linuxOPath = 0o10000000

	// maxSymlinkHops matches Linux SYMLOOP_MAX to stop symlink loops and deep indirection.
	maxSymlinkHops = 40

	// maxWalkDepth caps recursive directory traversal depth during workspace
	// seed, checkpoint, diff, symlink collection, and cleanup operations.
	maxWalkDepth = 64
)

// FileChange describes a single workspace modification relative to the clean seed baseline.
type FileChange struct {
	Path   string `json:"path"`
	Status string `json:"status"` // "added", "modified", "deleted"
	Size   int64  `json:"size,omitempty"`
}

type fileRecord struct {
	Size       int64  `json:"size"`
	SHA256     string `json:"sha256,omitempty"`
	IsSymlink  bool   `json:"is_symlink,omitempty"`
	LinkTarget string `json:"link_target,omitempty"`
}

// WorkspaceManager manages a sandbox's ephemeral-yet-persistent workspace:
// persistent across multiple concurrent agent sessions while work is underway,
// checkpointable/restorable in milliseconds, and cleanly resettable/disposable
// without ever mutating the host seed directory.
type WorkspaceManager struct {
	StateDir       string
	SandboxID      string
	RootDir        string
	WorkspaceDir   string
	CheckpointsDir string
	BaselineFile   string

	mu       sync.Mutex
	baseline map[string]fileRecord
}

// NewWorkspaceManager returns a WorkspaceManager rooted at <stateDir>/<sandboxID>.
func NewWorkspaceManager(stateDir, sandboxID string) *WorkspaceManager {
	root := filepath.Join(stateDir, sandboxID)
	return &WorkspaceManager{
		StateDir:       stateDir,
		SandboxID:      sandboxID,
		RootDir:        root,
		WorkspaceDir:   filepath.Join(root, "workspace"),
		CheckpointsDir: filepath.Join(root, "checkpoints"),
		BaselineFile:   filepath.Join(root, "baseline.json"),
	}
}

// Init creates the workspace and checkpoints directories on disk.
func (w *WorkspaceManager) Init() error {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.initLocked()
}

func (w *WorkspaceManager) initLocked() error {
	if w.StateDir == "" || w.SandboxID == "" {
		return errors.New("workspace requires non-empty StateDir and SandboxID")
	}
	if err := os.MkdirAll(w.WorkspaceDir, 0o700); err != nil {
		return fmt.Errorf("create workspace dir: %w", err)
	}
	if err := os.MkdirAll(w.CheckpointsDir, 0o700); err != nil {
		return fmt.Errorf("create checkpoints dir: %w", err)
	}
	if w.baseline == nil {
		if _, err := os.Stat(w.BaselineFile); errors.Is(err, os.ErrNotExist) {
			w.baseline = make(map[string]fileRecord)
			_ = w.saveBaselineLocked()
		}
	}
	return nil
}

// SeedFrom copies hostDir into the isolated workspace without mutating hostDir.
// It uses kernel-confined os.Root handles, excludes .git/hooks to prevent executable
// hook attacks while preserving .git safely, blocks escaping and chained relative symlinks,
// uses Linux CoW reflinks when supported, and falls back to fast stdlib copying.
func (w *WorkspaceManager) SeedFrom(hostDir string) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.seedFromLocked(hostDir)
}

func (w *WorkspaceManager) seedFromLocked(hostDir string) error {
	if err := w.initLocked(); err != nil {
		return err
	}
	if hostDir == "" {
		w.baseline = make(map[string]fileRecord)
		return w.saveBaselineLocked()
	}

	absSeed, err := filepath.Abs(hostDir)
	if err != nil {
		return fmt.Errorf("resolve seed dir: %w", err)
	}
	st, err := os.Stat(absSeed)
	if err != nil {
		return fmt.Errorf("stat seed dir %q: %w", absSeed, err)
	}
	if !st.IsDir() {
		return fmt.Errorf("seed path %q is not a directory", absSeed)
	}

	seedRoot, err := os.OpenRoot(absSeed)
	if err != nil {
		return fmt.Errorf("open seed root %q: %w", absSeed, err)
	}
	defer seedRoot.Close()

	wsRoot, err := os.OpenRoot(w.WorkspaceDir)
	if err != nil {
		return fmt.Errorf("open workspace root %q: %w", w.WorkspaceDir, err)
	}
	defer wsRoot.Close()

	// Collect all symlinks in the seed tree up front so chained relative symlink
	// escapes (e.g. d/b -> .., d/e1 -> b/..) are detected regardless of walk order.
	seedSymlinks, err := collectRootSymlinks(seedRoot, true)
	if err != nil {
		return fmt.Errorf("scan seed symlinks: %w", err)
	}

	err = walkRootNonBlocking(seedRoot, func(rel string, info os.FileInfo) error {
		// Exclude .git/hooks entirely to prevent malicious hook execution while preserving .git metadata.
		if rel == ".git/hooks" || strings.HasPrefix(rel, ".git/hooks/") {
			if info.IsDir() {
				return fs.SkipDir
			}
			return nil
		}

		mode := info.Mode()

		switch {
		case mode.IsDir():
			perm := mode.Perm()
			if perm == 0 {
				perm = 0o755
			}
			return rootMkdirAll(wsRoot, rel, perm|0o700)

		case mode&os.ModeSymlink != 0:
			target, ok := seedSymlinks[rel]
			if !ok {
				var readErr error
				target, readErr = rootReadlink(seedRoot, rel)
				if readErr != nil {
					return readErr
				}
			}
			// Block absolute symlinks, escaping symlinks, chained relative symlink escapes, and loops.
			if err := validateSymlinkChain(seedSymlinks, rel, target); err != nil {
				return nil
			}
			parent, _ := splitRootParent(rel)
			if parent != "." {
				if err := rootMkdirAll(wsRoot, parent, 0o755); err != nil {
					return err
				}
			}
			_ = wsRoot.Remove(rel)
			return rootSymlink(wsRoot, target, rel)

		case mode.IsRegular():
			return copyFileBetweenRoots(seedRoot, wsRoot, rel, mode.Perm())

		default:
			// Skip sockets, FIFOs, and device nodes.
			return nil
		}
	})
	if err != nil {
		return fmt.Errorf("seed workspace from %q: %w", absSeed, err)
	}

	baseline, err := scanDirectory(w.WorkspaceDir)
	if err != nil {
		return fmt.Errorf("record baseline: %w", err)
	}
	w.baseline = baseline
	return w.saveBaselineLocked()
}

// Checkpoint saves a fast tar snapshot of the current workspace under
// <StateDir>/<sandboxID>/checkpoints/<name>.tar and returns the checkpoint name.
// It confines all filesystem reads to WorkspaceDir via os.Root, skips FIFOs/devices/sockets
// and escaping/chained symlinks, and enforces MaxCheckpointBytes and MaxCheckpointFiles.
func (w *WorkspaceManager) Checkpoint(name string) (string, error) {
	w.mu.Lock()
	defer w.mu.Unlock()

	if err := w.initLocked(); err != nil {
		return "", err
	}
	if name == "" {
		name = fmt.Sprintf("ckpt-%s", time.Now().UTC().Format("20060102-150405.000"))
	}
	if err := validateCheckpointName(name); err != nil {
		return "", err
	}

	wsRoot, err := os.OpenRoot(w.WorkspaceDir)
	if err != nil {
		return "", fmt.Errorf("open workspace root: %w", err)
	}
	defer wsRoot.Close()

	// Collect all symlinks up front so chained relative escapes are detected regardless of walk order.
	wsSymlinks, err := collectRootSymlinks(wsRoot, false)
	if err != nil {
		return "", fmt.Errorf("scan workspace symlinks: %w", err)
	}

	finalPath := filepath.Join(w.CheckpointsDir, name+".tar")
	tmpPath := finalPath + ".tmp"
	f, err := os.OpenFile(tmpPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return "", fmt.Errorf("create checkpoint file: %w", err)
	}

	tw := tar.NewWriter(f)
	var totalBytes int64
	var fileCount int

	walkErr := walkRootNonBlocking(wsRoot, func(rel string, info os.FileInfo) error {
		mode := info.Mode()

		// Skip FIFOs, sockets, and device nodes cleanly.
		if !mode.IsDir() && !mode.IsRegular() && mode&os.ModeSymlink == 0 {
			return nil
		}

		var linkTarget string
		if mode&os.ModeSymlink != 0 {
			var ok bool
			linkTarget, ok = wsSymlinks[rel]
			if !ok {
				var readErr error
				linkTarget, readErr = rootReadlink(wsRoot, rel)
				if readErr != nil {
					return readErr
				}
			}
			// Skip symlinks pointing outside the workspace (including chained relative escapes).
			if err := validateSymlinkChain(wsSymlinks, rel, linkTarget); err != nil {
				return nil
			}
		}

		fileCount++
		if fileCount > MaxCheckpointFiles {
			return fmt.Errorf("checkpoint exceeds max file count (%d)", MaxCheckpointFiles)
		}

		if mode.IsRegular() {
			src, err := wsRoot.OpenFile(rel, os.O_RDONLY|syscall.O_NONBLOCK, 0)
			if err != nil {
				return err
			}
			fi, err := src.Stat()
			if err != nil {
				_ = src.Close()
				return err
			}
			if !fi.Mode().IsRegular() {
				_ = src.Close()
				return nil
			}
			size := fi.Size()
			if size < 0 || totalBytes+size > MaxCheckpointBytes {
				_ = src.Close()
				return fmt.Errorf("checkpoint exceeds max size (%d bytes)", MaxCheckpointBytes)
			}

			hdr, err := tar.FileInfoHeader(fi, "")
			if err != nil {
				_ = src.Close()
				return err
			}
			hdr.Name = rel
			if err := tw.WriteHeader(hdr); err != nil {
				_ = src.Close()
				return err
			}
			written, copyErr := io.Copy(tw, io.LimitReader(src, size))
			closeErr := src.Close()
			if copyErr != nil {
				return copyErr
			}
			if closeErr != nil {
				return closeErr
			}
			if written != size {
				return fmt.Errorf("file %q changed size during checkpoint (%d != %d)", rel, written, size)
			}
			totalBytes += written
			return nil
		}

		hdr, err := tar.FileInfoHeader(info, linkTarget)
		if err != nil {
			return err
		}
		hdr.Name = rel
		if info.IsDir() && !strings.HasSuffix(hdr.Name, "/") {
			hdr.Name += "/"
		}
		return tw.WriteHeader(hdr)
	})

	twErr := tw.Close()
	fErr := f.Close()
	if walkErr != nil {
		_ = os.Remove(tmpPath)
		return "", fmt.Errorf("write checkpoint %q: %w", name, walkErr)
	}
	if twErr != nil {
		_ = os.Remove(tmpPath)
		return "", fmt.Errorf("finalize checkpoint %q: %w", name, twErr)
	}
	if fErr != nil {
		_ = os.Remove(tmpPath)
		return "", fmt.Errorf("close checkpoint %q: %w", name, fErr)
	}
	if err := os.Rename(tmpPath, finalPath); err != nil {
		_ = os.Remove(tmpPath)
		return "", fmt.Errorf("commit checkpoint %q: %w", name, err)
	}
	return name, nil
}

// Restore replaces the current workspace contents with the named checkpoint snapshot.
// The entire tar archive is validated BEFORE clearing WorkspaceDir so corrupt or
// malicious archives never wipe the workspace. All writes are confined to WorkspaceDir
// via Go 1.24's os.OpenRoot.
func (w *WorkspaceManager) Restore(name string) error {
	w.mu.Lock()
	defer w.mu.Unlock()

	if err := validateCheckpointName(name); err != nil {
		return err
	}
	ckptPath := filepath.Join(w.CheckpointsDir, name+".tar")
	f, err := os.Open(ckptPath)
	if err != nil {
		return fmt.Errorf("open checkpoint %q: %w", name, err)
	}
	defer f.Close()

	// Pass 1: Validate the ENTIRE archive before touching WorkspaceDir.
	if err := validateCheckpointArchive(f); err != nil {
		return fmt.Errorf("invalid checkpoint %q: %w", name, err)
	}

	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return fmt.Errorf("rewind checkpoint %q: %w", name, err)
	}

	if err := clearDirContents(w.WorkspaceDir); err != nil {
		return fmt.Errorf("clear workspace for restore: %w", err)
	}

	wsRoot, err := os.OpenRoot(w.WorkspaceDir)
	if err != nil {
		return fmt.Errorf("open workspace root for restore: %w", err)
	}
	defer wsRoot.Close()

	// Pass 2: Extract validated entries strictly inside wsRoot.
	tr := tar.NewReader(f)
	var totalBytes int64
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return fmt.Errorf("read checkpoint %q: %w", name, err)
		}
		cleanName, err := cleanTarEntryName(hdr.Name)
		if err != nil {
			return err
		}

		switch hdr.Typeflag {
		case tar.TypeDir:
			perm := os.FileMode(hdr.Mode).Perm()
			if perm == 0 {
				perm = 0o755
			}
			if err := rootMkdirAll(wsRoot, cleanName, perm|0o700); err != nil {
				return err
			}
		case tar.TypeReg, tar.TypeRegA:
			parent, _ := splitRootParent(cleanName)
			if parent != "." {
				if err := rootMkdirAll(wsRoot, parent, 0o755); err != nil {
					return err
				}
			}
			perm := os.FileMode(hdr.Mode).Perm()
			if perm == 0 {
				perm = 0o644
			}
			out, err := wsRoot.OpenFile(cleanName, os.O_CREATE|os.O_WRONLY|os.O_TRUNC|syscall.O_NONBLOCK, perm|0o200)
			if err != nil {
				return err
			}
			outInfo, statErr := out.Stat()
			if statErr != nil {
				_ = out.Close()
				return statErr
			}
			if !outInfo.Mode().IsRegular() {
				_ = out.Close()
				return fmt.Errorf("refusing to restore onto non-regular file %q", cleanName)
			}
			remaining := MaxCheckpointBytes - totalBytes
			n, copyErr := io.Copy(out, io.LimitReader(tr, remaining+1))
			if copyErr != nil {
				_ = out.Close()
				return copyErr
			}
			if n > remaining {
				_ = out.Close()
				return fmt.Errorf("checkpoint exceeds max size (%d bytes)", MaxCheckpointBytes)
			}
			totalBytes += n
			_ = out.Chmod(perm)
			if err := out.Close(); err != nil {
				return err
			}
		case tar.TypeSymlink:
			parent, _ := splitRootParent(cleanName)
			if parent != "." {
				if err := rootMkdirAll(wsRoot, parent, 0o755); err != nil {
					return err
				}
			}
			_ = wsRoot.Remove(cleanName)
			if err := rootSymlink(wsRoot, hdr.Linkname, cleanName); err != nil {
				return err
			}
		}
	}
	return nil
}

// validateCheckpointArchive reads and validates every entry in a checkpoint tar archive
// before WorkspaceDir is cleared or modified.
func validateCheckpointArchive(r io.Reader) error {
	tr := tar.NewReader(r)
	symlinks := make(map[string]string)
	var allEntries []string
	var totalBytes int64
	var entryCount int

	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return fmt.Errorf("corrupt tar stream: %w", err)
		}

		entryCount++
		if entryCount > MaxCheckpointFiles {
			return fmt.Errorf("archive exceeds max file count (%d)", MaxCheckpointFiles)
		}

		cleanName, err := cleanTarEntryName(hdr.Name)
		if err != nil {
			return err
		}

		switch hdr.Typeflag {
		case tar.TypeDir:
			allEntries = append(allEntries, cleanName)
		case tar.TypeReg, tar.TypeRegA:
			if hdr.Size < 0 || totalBytes+hdr.Size > MaxCheckpointBytes {
				return fmt.Errorf("archive exceeds max size (%d bytes)", MaxCheckpointBytes)
			}
			remaining := MaxCheckpointBytes - totalBytes
			n, err := io.Copy(io.Discard, io.LimitReader(tr, remaining+1))
			if err != nil {
				return fmt.Errorf("truncated or corrupt entry %q: %w", hdr.Name, err)
			}
			if n > remaining || n != hdr.Size {
				return fmt.Errorf("entry %q size mismatch or exceeds limit", hdr.Name)
			}
			totalBytes += n
			allEntries = append(allEntries, cleanName)
		case tar.TypeSymlink:
			symlinks[cleanName] = hdr.Linkname
			allEntries = append(allEntries, cleanName)
		default:
			return fmt.Errorf("unsupported tar entry type %q for %q", hdr.Typeflag, hdr.Name)
		}
	}

	// Validate every symlink (including chained relative symlinks) against the complete link table.
	for linkPath, target := range symlinks {
		if err := validateSymlinkChain(symlinks, linkPath, target); err != nil {
			return err
		}
	}

	// Reject any archive entry whose parent path traverses a symlink.
	for _, entryPath := range allEntries {
		if anc, bad := hasSymlinkAncestor(symlinks, entryPath); bad {
			return fmt.Errorf("entry %q traverses symlink ancestor %q", entryPath, anc)
		}
	}

	return nil
}

// Reset wipes all ephemeral changes in WorkspaceDir and re-seeds cleanly from seedDir (if non-empty).
func (w *WorkspaceManager) Reset(seedDir string) error {
	w.mu.Lock()
	defer w.mu.Unlock()

	if err := w.initLocked(); err != nil {
		return err
	}
	if err := clearDirContents(w.WorkspaceDir); err != nil {
		return fmt.Errorf("clear workspace for reset: %w", err)
	}
	return w.seedFromLocked(seedDir)
}

// ListCheckpoints returns the sorted list of available checkpoint names.
func (w *WorkspaceManager) ListCheckpoints() ([]string, error) {
	w.mu.Lock()
	defer w.mu.Unlock()

	entries, err := os.ReadDir(w.CheckpointsDir)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var names []string
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		if strings.HasSuffix(e.Name(), ".tar") {
			names = append(names, strings.TrimSuffix(e.Name(), ".tar"))
		}
	}
	sort.Strings(names)
	return names, nil
}

// DiffFiles compares the current workspace against its initial seed baseline
// and returns a sorted slice of added, modified, and deleted files.
func (w *WorkspaceManager) DiffFiles() ([]FileChange, error) {
	w.mu.Lock()
	defer w.mu.Unlock()

	if w.baseline == nil {
		if err := w.loadBaselineLocked(); err != nil {
			return nil, err
		}
	}
	current, err := scanDirectory(w.WorkspaceDir)
	if err != nil {
		return nil, fmt.Errorf("scan workspace: %w", err)
	}

	var changes []FileChange
	for p, cur := range current {
		base, existed := w.baseline[p]
		if !existed {
			changes = append(changes, FileChange{
				Path:   p,
				Status: "added",
				Size:   cur.Size,
			})
			continue
		}
		if cur != base {
			changes = append(changes, FileChange{
				Path:   p,
				Status: "modified",
				Size:   cur.Size,
			})
		}
	}
	for p := range w.baseline {
		if _, exists := current[p]; !exists {
			changes = append(changes, FileChange{
				Path:   p,
				Status: "deleted",
			})
		}
	}

	sort.Slice(changes, func(i, j int) bool {
		return changes[i].Path < changes[j].Path
	})
	return changes, nil
}

// Destroy removes the sandbox root directory including its workspace and checkpoints.
func (w *WorkspaceManager) Destroy() error {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.baseline = nil
	if w.RootDir == "" {
		return nil
	}
	return os.RemoveAll(w.RootDir)
}

func (w *WorkspaceManager) saveBaselineLocked() error {
	data, err := json.Marshal(w.baseline)
	if err != nil {
		return err
	}
	return os.WriteFile(w.BaselineFile, data, 0o600)
}

func (w *WorkspaceManager) loadBaselineLocked() error {
	data, err := os.ReadFile(w.BaselineFile)
	if errors.Is(err, os.ErrNotExist) {
		w.baseline = make(map[string]fileRecord)
		return nil
	}
	if err != nil {
		return err
	}
	var m map[string]fileRecord
	if err := json.Unmarshal(data, &m); err != nil {
		return err
	}
	w.baseline = m
	return nil
}

func scanDirectory(rootDir string) (map[string]fileRecord, error) {
	r, err := os.OpenRoot(rootDir)
	if err != nil {
		return nil, err
	}
	defer r.Close()

	out := make(map[string]fileRecord)
	var totalBytes int64
	var fileCount int
	err = walkRootNonBlocking(r, func(rel string, info os.FileInfo) error {
		if info.IsDir() {
			return nil
		}
		fileCount++
		if fileCount > MaxCheckpointFiles {
			return fmt.Errorf("workspace scan exceeds max file count (%d)", MaxCheckpointFiles)
		}
		mode := info.Mode()
		if mode&os.ModeSymlink != 0 {
			target, err := rootReadlink(r, rel)
			if err != nil {
				return err
			}
			out[rel] = fileRecord{
				IsSymlink:  true,
				LinkTarget: target,
			}
			return nil
		}
		// Skip FIFOs, sockets, and device nodes cleanly (never open a FIFO).
		if !mode.IsRegular() {
			return nil
		}
		remaining := MaxCheckpointBytes - totalBytes
		if remaining < 0 {
			remaining = 0
		}
		sum, size, isReg, err := hashFileInRoot(r, rel, remaining)
		if err != nil {
			return err
		}
		if !isReg {
			return nil
		}
		totalBytes += size
		out[rel] = fileRecord{
			Size:   size,
			SHA256: sum,
		}
		return nil
	})
	return out, err
}

func hashFileInRoot(r *os.Root, rel string, maxBytes int64) (string, int64, bool, error) {
	f, err := r.OpenFile(rel, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return "", 0, false, err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return "", 0, false, err
	}
	if !fi.Mode().IsRegular() {
		return "", 0, false, nil
	}
	h := sha256.New()
	n, err := io.Copy(h, io.LimitReader(f, maxBytes+1))
	if err != nil {
		return "", 0, false, err
	}
	if n > maxBytes {
		return "", 0, false, fmt.Errorf("workspace scan exceeds max size (%d bytes)", MaxCheckpointBytes)
	}
	return hex.EncodeToString(h.Sum(nil)), n, true, nil
}

func copyFileBetweenRoots(srcRoot, dstRoot *os.Root, rel string, perm os.FileMode) error {
	parent, _ := splitRootParent(rel)
	if parent != "." {
		if err := rootMkdirAll(dstRoot, parent, 0o755); err != nil {
			return err
		}
	}
	src, err := srcRoot.OpenFile(rel, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return err
	}
	defer src.Close()
	srcInfo, err := src.Stat()
	if err != nil {
		return err
	}
	if !srcInfo.Mode().IsRegular() {
		return fmt.Errorf("refusing to copy non-regular file %q", rel)
	}

	if perm == 0 {
		perm = 0o644
	}
	dst, err := dstRoot.OpenFile(rel, os.O_CREATE|os.O_WRONLY|os.O_TRUNC|syscall.O_NONBLOCK, perm|0o200)
	if err != nil {
		return err
	}
	dstInfo, err := dst.Stat()
	if err != nil {
		_ = dst.Close()
		return err
	}
	if !dstInfo.Mode().IsRegular() {
		_ = dst.Close()
		return fmt.Errorf("refusing to overwrite non-regular file %q", rel)
	}

	// Attempt instant Linux CoW reflink first; fall back seamlessly to io.Copy (copy_file_range).
	_, _, errno := syscall.Syscall(syscall.SYS_IOCTL, dst.Fd(), ioctlFICLONE, src.Fd())
	if errno != 0 {
		if _, err := io.Copy(dst, src); err != nil {
			_ = dst.Close()
			return err
		}
	}
	if err := dst.Chmod(perm); err != nil {
		_ = dst.Close()
		return err
	}
	return dst.Close()
}

func clearDirContents(dir string) error {
	r, err := os.OpenRoot(dir)
	if errors.Is(err, os.ErrNotExist) {
		return os.MkdirAll(dir, 0o700)
	}
	if err != nil {
		return err
	}
	defer r.Close()
	return clearRootContents(r)
}

func clearRootContents(r *os.Root) error {
	return clearRootContentsDepth(r, 0)
}

func clearRootContentsDepth(r *os.Root, depth int) error {
	if depth > maxWalkDepth {
		return fmt.Errorf("workspace directory nesting depth exceeds maximum (%d)", maxWalkDepth)
	}
	dirFile, err := openRootDirNonBlocking(r, ".")
	if err != nil {
		return err
	}
	entries, readErr := dirFile.ReadDir(-1)
	_ = dirFile.Close()
	if readErr != nil {
		return readErr
	}

	for _, e := range entries {
		name := e.Name()
		st, err := r.Lstat(name)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return err
		}
		if !st.IsDir() {
			// Symlinks, regular files, FIFOs, etc.: unlink directly without following symlinks.
			if err := r.Remove(name); err != nil && !errors.Is(err, os.ErrNotExist) {
				return err
			}
			continue
		}

		// Ensure read-only directories created inside sandbox can still be cleaned up
		// without ever following a symlink or blocking on a FIFO.
		if st.Mode().Perm()&0o700 != 0o700 {
			if subFile, openErr := openRootDirNonBlocking(r, name); openErr == nil {
				_ = subFile.Chmod(0o755)
				_ = subFile.Close()
			} else if errors.Is(openErr, os.ErrPermission) {
				// Fallback for 0o000 directories where OpenFile() gets EACCES: open with
				// O_PATH|O_NOFOLLOW|O_DIRECTORY relative to r and chmod the pinned fd.
				_ = rootChmodDirNoFollow(r, name, 0o755)
			}
		}

		subRoot, err := r.OpenRoot(name)
		if err != nil {
			return err
		}
		subErr := clearRootContentsDepth(subRoot, depth+1)
		_ = subRoot.Close()
		if subErr != nil {
			return subErr
		}
		if err := r.Remove(name); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	return nil
}

func openRootDirNonBlocking(r *os.Root, dir string) (*os.File, error) {
	f, err := r.OpenFile(dir, os.O_RDONLY|syscall.O_NONBLOCK|syscall.O_DIRECTORY, 0)
	if err != nil {
		return nil, err
	}
	fi, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, err
	}
	if !fi.IsDir() {
		_ = f.Close()
		return nil, fmt.Errorf("path %q is not a directory", dir)
	}
	return f, nil
}

// walkRootNonBlocking traverses r recursively in lexical order without following
// symlinks and without blocking on FIFOs/pipes (opening every directory with
// O_RDONLY|O_NONBLOCK|O_DIRECTORY, verifying fstat IsDir(), and enforcing maxWalkDepth).
func walkRootNonBlocking(r *os.Root, fn func(rel string, info os.FileInfo) error) error {
	var walk func(relDir string, depth int) error
	walk = func(relDir string, depth int) error {
		if depth > maxWalkDepth {
			return fmt.Errorf("workspace directory nesting depth exceeds maximum (%d) at %q", maxWalkDepth, relDir)
		}
		dir, err := openRootDirNonBlocking(r, relDir)
		if err != nil {
			return err
		}
		entries, readErr := dir.ReadDir(-1)
		_ = dir.Close()
		if readErr != nil {
			return readErr
		}
		sort.Slice(entries, func(i, j int) bool {
			return entries[i].Name() < entries[j].Name()
		})
		for _, entry := range entries {
			name := entry.Name()
			childRel := name
			if relDir != "." {
				childRel = relDir + "/" + name
			}
			info, err := r.Lstat(childRel)
			if err != nil {
				return err
			}
			err = fn(childRel, info)
			if err != nil {
				if errors.Is(err, fs.SkipDir) && info.IsDir() {
					continue
				}
				return err
			}
			if info.IsDir() {
				if err := walk(childRel, depth+1); err != nil {
					return err
				}
			}
		}
		return nil
	}
	return walk(".", 0)
}

func rootChmodDirNoFollow(r *os.Root, name string, mode os.FileMode) error {
	parent, err := openRootDirNonBlocking(r, ".")
	if err != nil {
		return err
	}
	defer parent.Close()

	namePtr, err := syscall.BytePtrFromString(name)
	if err != nil {
		return err
	}
	flags := uintptr(linuxOPath | syscall.O_NOFOLLOW | syscall.O_DIRECTORY | syscall.O_CLOEXEC)
	fd, _, errno := syscall.Syscall6(
		syscall.SYS_OPENAT,
		parent.Fd(),
		uintptr(unsafe.Pointer(namePtr)),
		flags,
		0, 0, 0,
	)
	if errno != 0 {
		return errno
	}
	defer syscall.Close(int(fd))
	return os.Chmod(fmt.Sprintf("/proc/self/fd/%d", int(fd)), mode)
}

func rootMkdirAll(r *os.Root, rel string, perm os.FileMode) error {
	clean := path.Clean(filepath.ToSlash(rel))
	if clean == "." || clean == "" {
		return nil
	}
	if strings.HasPrefix(clean, "/") || clean == ".." || strings.HasPrefix(clean, "../") {
		return fmt.Errorf("unsafe relative directory path %q", rel)
	}

	parts := strings.Split(clean, "/")
	cur := ""
	for i, part := range parts {
		if part == "" || part == "." {
			continue
		}
		if cur == "" {
			cur = part
		} else {
			cur = cur + "/" + part
		}
		dirPerm := os.FileMode(0o755)
		if i == len(parts)-1 && perm != 0 {
			dirPerm = perm | 0o700
		}
		err := r.Mkdir(cur, dirPerm)
		if err == nil {
			continue
		}
		if errors.Is(err, os.ErrExist) {
			st, statErr := r.Lstat(cur)
			if statErr != nil {
				return statErr
			}
			if !st.IsDir() {
				return fmt.Errorf("path component %q exists and is not a directory", cur)
			}
			continue
		}
		return err
	}
	return nil
}

func collectRootSymlinks(r *os.Root, excludeGitHooks bool) (map[string]string, error) {
	symlinks := make(map[string]string)
	err := walkRootNonBlocking(r, func(rel string, info os.FileInfo) error {
		if excludeGitHooks && (rel == ".git/hooks" || strings.HasPrefix(rel, ".git/hooks/")) {
			if info.IsDir() {
				return fs.SkipDir
			}
			return nil
		}
		if info.Mode()&os.ModeSymlink != 0 {
			target, err := rootReadlink(r, rel)
			if err != nil {
				return err
			}
			symlinks[rel] = target
		}
		return nil
	})
	return symlinks, err
}

func splitRootParent(rel string) (parent, base string) {
	clean := path.Clean(filepath.ToSlash(rel))
	idx := strings.LastIndexByte(clean, '/')
	if idx < 0 {
		return ".", clean
	}
	return clean[:idx], clean[idx+1:]
}

func rootReadlink(r *os.Root, rel string) (string, error) {
	parent, base := splitRootParent(rel)
	dir, err := openRootDirNonBlocking(r, parent)
	if err != nil {
		return "", err
	}
	defer dir.Close()

	basePtr, err := syscall.BytePtrFromString(base)
	if err != nil {
		return "", err
	}
	buf := make([]byte, 4096)
	for {
		n, _, errno := syscall.Syscall6(
			syscall.SYS_READLINKAT,
			dir.Fd(),
			uintptr(unsafe.Pointer(basePtr)),
			uintptr(unsafe.Pointer(&buf[0])),
			uintptr(len(buf)),
			0, 0,
		)
		if errno != 0 {
			return "", errno
		}
		if int(n) < len(buf) {
			return string(buf[:n]), nil
		}
		if len(buf) >= 65536 {
			return "", errors.New("symlink target exceeds 64 KiB")
		}
		buf = make([]byte, len(buf)*2)
	}
}

func rootSymlink(r *os.Root, target, rel string) error {
	parent, base := splitRootParent(rel)
	dir, err := openRootDirNonBlocking(r, parent)
	if err != nil {
		return err
	}
	defer dir.Close()

	targetPtr, err := syscall.BytePtrFromString(target)
	if err != nil {
		return err
	}
	basePtr, err := syscall.BytePtrFromString(base)
	if err != nil {
		return err
	}
	_, _, errno := syscall.Syscall(
		syscall.SYS_SYMLINKAT,
		uintptr(unsafe.Pointer(targetPtr)),
		dir.Fd(),
		uintptr(unsafe.Pointer(basePtr)),
	)
	if errno != 0 {
		return errno
	}
	return nil
}

// validateSymlinkChain simulates full POSIX component-by-component symlink resolution
// against the complete set of symlinks in a tree/archive. It catches absolute targets,
// direct `..` escapes, chained relative symlink escapes (e.g. `d/b -> ..`, `d/e1 -> b/..`),
// and symlink loops.
func validateSymlinkChain(symlinks map[string]string, relPath, target string) error {
	if target == "" {
		return fmt.Errorf("symlink %q has empty target", relPath)
	}
	if strings.ContainsRune(target, 0) {
		return fmt.Errorf("symlink %q target contains NUL byte", relPath)
	}
	if strings.HasPrefix(target, "/") || filepath.IsAbs(target) {
		return fmt.Errorf("unsafe absolute symlink %q -> %q", relPath, target)
	}

	parent, _ := splitRootParent(relPath)
	var curParts []string
	if parent != "." && parent != "" {
		curParts = strings.Split(parent, "/")
	}

	queue := splitSlashComponents(target)
	hops := 0

	for len(queue) > 0 {
		comp := queue[0]
		queue = queue[1:]
		if comp == "" || comp == "." {
			continue
		}
		if comp == ".." {
			if len(curParts) == 0 {
				return fmt.Errorf("symlink %q -> %q escapes workspace", relPath, target)
			}
			curParts = curParts[:len(curParts)-1]
			continue
		}

		curParts = append(curParts, comp)
		curPath := strings.Join(curParts, "/")
		if nextTarget, isLink := symlinks[curPath]; isLink {
			hops++
			if hops > maxSymlinkHops {
				return fmt.Errorf("symlink %q -> %q exceeds max indirection (%d)", relPath, target, maxSymlinkHops)
			}
			if nextTarget == "" || strings.HasPrefix(nextTarget, "/") || filepath.IsAbs(nextTarget) {
				return fmt.Errorf("symlink chain from %q targets unsafe path %q", relPath, nextTarget)
			}
			// Resolve nextTarget relative to the intermediate symlink's parent directory.
			curParts = curParts[:len(curParts)-1]
			nextComps := splitSlashComponents(nextTarget)
			queue = append(nextComps, queue...)
		}
	}

	return nil
}

func hasSymlinkAncestor(symlinks map[string]string, cleanRel string) (string, bool) {
	parts := strings.Split(cleanRel, "/")
	if len(parts) <= 1 {
		return "", false
	}
	cur := ""
	for _, p := range parts[:len(parts)-1] {
		if cur == "" {
			cur = p
		} else {
			cur = cur + "/" + p
		}
		if _, ok := symlinks[cur]; ok {
			return cur, true
		}
	}
	return "", false
}

func splitSlashComponents(s string) []string {
	raw := strings.Split(filepath.ToSlash(s), "/")
	out := make([]string, 0, len(raw))
	for _, c := range raw {
		if c != "" {
			out = append(out, c)
		}
	}
	return out
}

func cleanTarEntryName(raw string) (string, error) {
	if raw == "" || strings.ContainsRune(raw, 0) {
		return "", fmt.Errorf("unsafe checkpoint entry %q", raw)
	}
	slashed := filepath.ToSlash(raw)
	if strings.HasPrefix(slashed, "/") {
		return "", fmt.Errorf("unsafe absolute checkpoint entry %q", raw)
	}
	// Reject any raw ".." path segment before cleaning so `d/b/../evil` cannot slip through.
	for _, seg := range strings.Split(slashed, "/") {
		if seg == ".." {
			return "", fmt.Errorf("unsafe checkpoint entry %q containing '..'", raw)
		}
	}
	trimmed := strings.TrimSuffix(slashed, "/")
	cleaned := path.Clean(trimmed)
	if cleaned == "." || cleaned == "" || cleaned == ".." || strings.HasPrefix(cleaned, "../") || strings.HasPrefix(cleaned, "/") {
		return "", fmt.Errorf("unsafe checkpoint entry %q", raw)
	}
	return cleaned, nil
}

func validateCheckpointName(name string) error {
	if name == "" {
		return errors.New("checkpoint name must not be empty")
	}
	if strings.ContainsAny(name, `/\`) || name == "." || name == ".." || strings.Contains(name, "..") {
		return fmt.Errorf("invalid checkpoint name %q", name)
	}
	for _, r := range name {
		if !((r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_' || r == '.') {
			return fmt.Errorf("invalid character %q in checkpoint name %q", r, name)
		}
	}
	return nil
}

func isWithinDir(baseDir, candidate string) bool {
	rel, err := filepath.Rel(baseDir, candidate)
	if err != nil {
		return false
	}
	return rel != ".." && !strings.HasPrefix(rel, ".."+string(os.PathSeparator))
}
