package seatprobe

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

const (
	SharedBinDir       = "/opt/haligward/bin"
	zshenvBeginMarker  = "# >>> haligward-seat PATH >>>"
	zshenvEndMarker    = "# <<< haligward-seat PATH <<<"
	managedZshenvLine  = `export PATH="/opt/haligward/bin:/opt/homebrew/bin:/usr/local/bin:$HOME/.local/bin:$PATH"`
)

var corePlatformBinaries = []string{"haligward", "haligward-pantheon", "haligward-sanctuary", "git-cow"}

// SyncBinsOptions configures shared binary staging into /opt/haligward/bin
// (0755, root:wheel) so unprivileged seats share read-only binaries with zero
// per-seat duplication and zero symlinks pointing into the operator's 0700 home.
type SyncBinsOptions struct {
	Harnesses        []string
	DestDir          string
	SharedSystemDirs []string
	OperatorHome     string
	Apply            bool
	GetEUID          func() int
	OperatorLookPath func(binary string) string
}

// SyncBinItem records the staging verdict for one binary.
type SyncBinItem struct {
	Name         string `json:"name"`
	Status       string `json:"status"` // already_shared | up_to_date | planned | staged | missing | error
	SourcePath   string `json:"source_path,omitempty"`
	ResolvedPath string `json:"resolved_path,omitempty"`
	DestPath     string `json:"dest_path,omitempty"`
	SHA256       string `json:"sha256,omitempty"`
	Bytes        int64  `json:"bytes,omitempty"`
	Detail       string `json:"detail,omitempty"`
}

// SyncBinsReport is the structured output of SyncBins.
type SyncBinsReport struct {
	Applied bool          `json:"applied"`
	OK      bool          `json:"ok"`
	DestDir string        `json:"dest_dir"`
	Items   []SyncBinItem `json:"items"`
	Error   string        `json:"error,omitempty"`
}

// SyncBins inspects or stages configured harness binaries plus core haligward
// platform binaries into DestDir (default /opt/haligward/bin).
func SyncBins(opts SyncBinsOptions) (SyncBinsReport, error) {
	targets, err := resolveTargets(opts.Harnesses)
	if err != nil {
		return SyncBinsReport{}, err
	}
	destDir := strings.TrimSpace(opts.DestDir)
	if destDir == "" {
		destDir = SharedBinDir
	}
	destDir = filepath.Clean(destDir)
	if !filepath.IsAbs(destDir) || destDir == "/" {
		return SyncBinsReport{}, fmt.Errorf("seatprobe: invalid sync-bins destination %q", destDir)
	}
	sharedDirs := opts.SharedSystemDirs
	if len(sharedDirs) == 0 {
		sharedDirs = []string{"/opt/homebrew/bin", "/usr/local/bin"}
	}
	operatorHome := strings.TrimSpace(opts.OperatorHome)
	if operatorHome == "" {
		operatorHome = defaultSafetyContext().OperatorHome
	}
	if operatorHome != "" {
		operatorHome = filepath.Clean(operatorHome)
	}
	euidFn := opts.GetEUID
	if euidFn == nil {
		euidFn = os.Geteuid
	}
	opLookPath := opts.OperatorLookPath
	if opLookPath == nil {
		opLookPath = func(binary string) string {
			return findOperatorBinary(binary, operatorHome)
		}
	}

	if opts.Apply && euidFn() != 0 {
		return SyncBinsReport{}, errors.New("seatprobe: sync-bins --apply requires root (run via sudo haligward-seat sync-bins --apply)")
	}

	// Build deduplicated ordered list of binaries: configured harnesses + core platform tools.
	seen := map[string]bool{}
	var binaries []string
	for _, t := range targets {
		if t.Binary != "" && !seen[t.Binary] {
			seen[t.Binary] = true
			binaries = append(binaries, t.Binary)
		}
	}
	for _, core := range corePlatformBinaries {
		if !seen[core] {
			seen[core] = true
			binaries = append(binaries, core)
		}
	}

	rep := SyncBinsReport{
		Applied: opts.Apply,
		OK:      true,
		DestDir: destDir,
		Items:   make([]SyncBinItem, 0, len(binaries)),
	}

	if opts.Apply {
		if err := ensureSharedBinDir(destDir, euidFn() == 0); err != nil {
			rep.OK = false
			rep.Error = err.Error()
			return rep, err
		}
	}

	for _, name := range binaries {
		item := syncOneBinary(name, destDir, sharedDirs, operatorHome, opts.Apply, euidFn() == 0, opLookPath)
		if item.Status == "error" {
			rep.OK = false
			if rep.Error == "" {
				rep.Error = fmt.Sprintf("%s: %s", item.Name, item.Detail)
			}
		}
		rep.Items = append(rep.Items, item)
	}

	if !rep.OK {
		return rep, errors.New(rep.Error)
	}
	return rep, nil
}

func syncOneBinary(name, destDir string, sharedDirs []string, operatorHome string, apply, asRoot bool, opLookPath func(string) string) SyncBinItem {
	// 1. If already accessible in /opt/homebrew/bin or /usr/local/bin AND its
	// resolved target does NOT live inside operator's 0700 home, skip staging.
	for _, dir := range sharedDirs {
		cand := filepath.Join(dir, name)
		info, err := os.Stat(cand)
		if err != nil || info.IsDir() {
			continue
		}
		realPath, rerr := filepath.EvalSymlinks(cand)
		if rerr != nil {
			continue
		}
		if isUnderDir(realPath, operatorHome) {
			continue
		}
		return SyncBinItem{
			Name:         name,
			Status:       "already_shared",
			SourcePath:   cand,
			ResolvedPath: realPath,
			Detail:       fmt.Sprintf("accessible to seats via %s", cand),
		}
	}

	// 2. Resolve operator binary (e.g. ~/.local/bin/<name> -> real versioned binary).
	src := opLookPath(name)
	if src == "" {
		return SyncBinItem{
			Name:   name,
			Status: "missing",
			Detail: "binary not found in shared dirs or operator PATH",
		}
	}
	realSrc, err := filepath.EvalSymlinks(src)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return SyncBinItem{
				Name:   name,
				Status: "missing",
				Detail: "binary not found in shared dirs or operator PATH",
			}
		}
		return SyncBinItem{
			Name:       name,
			Status:     "error",
			SourcePath: src,
			Detail:     fmt.Sprintf("resolving symlinks: %v", err),
		}
	}
	srcInfo, err := os.Stat(realSrc)
	if err != nil || srcInfo.IsDir() {
		return SyncBinItem{
			Name:         name,
			Status:       "error",
			SourcePath:   src,
			ResolvedPath: realSrc,
			Detail:       "resolved source is missing or a directory",
		}
	}
	srcHash, srcSize, err := sha256File(realSrc)
	if err != nil {
		return SyncBinItem{
			Name:         name,
			Status:       "error",
			SourcePath:   src,
			ResolvedPath: realSrc,
			Detail:       fmt.Sprintf("hashing source: %v", err),
		}
	}

	destPath := filepath.Join(destDir, name)
	// 3. Idempotent SHA-256 skip if destPath is already a standalone regular file
	// (never a symlink!) with matching content and 0755 permissions.
	if dstInfo, lerr := os.Lstat(destPath); lerr == nil && dstInfo.Mode().IsRegular() && dstInfo.Mode()&os.ModeSymlink == 0 {
		if dstHash, _, herr := sha256File(destPath); herr == nil && dstHash == srcHash && dstInfo.Mode().Perm() == 0o755 {
			return SyncBinItem{
				Name:         name,
				Status:       "up_to_date",
				SourcePath:   src,
				ResolvedPath: realSrc,
				DestPath:     destPath,
				SHA256:       srcHash,
				Bytes:        srcSize,
				Detail:       "SHA-256 unchanged",
			}
		}
	}

	if !apply {
		return SyncBinItem{
			Name:         name,
			Status:       "planned",
			SourcePath:   src,
			ResolvedPath: realSrc,
			DestPath:     destPath,
			SHA256:       srcHash,
			Bytes:        srcSize,
			Detail:       fmt.Sprintf("copy %s -> %s (0755, root:wheel)", realSrc, destPath),
		}
	}

	if err := atomicCopyExecutable(realSrc, destPath, asRoot); err != nil {
		return SyncBinItem{
			Name:         name,
			Status:       "error",
			SourcePath:   src,
			ResolvedPath: realSrc,
			DestPath:     destPath,
			SHA256:       srcHash,
			Detail:       err.Error(),
		}
	}

	return SyncBinItem{
		Name:         name,
		Status:       "staged",
		SourcePath:   src,
		ResolvedPath: realSrc,
		DestPath:     destPath,
		SHA256:       srcHash,
		Bytes:        srcSize,
		Detail:       "copied standalone root:wheel 0755 binary",
	}
}

func ensureSharedBinDir(destDir string, asRoot bool) error {
	parent := filepath.Dir(destDir)
	if parent == "/opt/haligward" {
		if err := os.MkdirAll(parent, 0o755); err != nil {
			return err
		}
		if err := os.Chmod(parent, 0o755); err != nil {
			return err
		}
		if asRoot {
			_ = os.Chown(parent, 0, 0)
		}
	}
	if err := os.MkdirAll(destDir, 0o755); err != nil {
		return err
	}
	if err := os.Chmod(destDir, 0o755); err != nil {
		return err
	}
	if asRoot {
		_ = os.Chown(destDir, 0, 0)
	}
	return nil
}

func sha256File(path string) (string, int64, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", 0, err
	}
	defer f.Close()
	h := sha256.New()
	n, err := io.Copy(h, f)
	if err != nil {
		return "", 0, err
	}
	return hex.EncodeToString(h.Sum(nil)), n, nil
}

func atomicCopyExecutable(src, dst string, asRoot bool) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()

	tmp, err := os.CreateTemp(filepath.Dir(dst), "."+filepath.Base(dst)+".tmp-*")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = tmp.Close()
			_ = os.Remove(tmpPath)
		}
	}()

	if _, err := io.Copy(tmp, in); err != nil {
		return err
	}
	if err := tmp.Chmod(0o755); err != nil {
		return err
	}
	if os.Geteuid() == 0 {
		if err := tmp.Chown(0, 0); err != nil {
			return err
		}
	}
	if err := tmp.Sync(); err != nil {
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, dst); err != nil {
		return err
	}
	cleanup = false
	return nil
}

// UpsertSeatZshenv idempotently writes or updates the managed PATH block in
// <seatHome>/.zshenv (0644) without disturbing any existing lines.
func UpsertSeatZshenv(seatHome string) (string, error) {
	path := filepath.Join(filepath.Clean(seatHome), ".zshenv")
	block := zshenvBeginMarker + "\n" + managedZshenvLine + "\n" + zshenvEndMarker + "\n"

	var content string
	if raw, err := os.ReadFile(path); err == nil {
		existing := string(raw)
		startIdx := strings.Index(existing, zshenvBeginMarker)
		endIdx := strings.Index(existing, zshenvEndMarker)
		if startIdx >= 0 && endIdx > startIdx {
			afterEnd := endIdx + len(zshenvEndMarker)
			if afterEnd < len(existing) && existing[afterEnd] == '\n' {
				afterEnd++
			}
			content = existing[:startIdx] + block + existing[afterEnd:]
		} else {
			if existing != "" && !strings.HasSuffix(existing, "\n") {
				existing += "\n"
			}
			content = existing + block
		}
	} else if errors.Is(err, os.ErrNotExist) {
		content = block
	} else {
		return path, err
	}

	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, []byte(content), 0o644); err != nil {
		return path, err
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return path, err
	}
	return path, nil
}

// RenderSyncBinsReport formats SyncBinsReport cleanly for operators.
func RenderSyncBinsReport(rep SyncBinsReport) string {
	var b strings.Builder
	mode := "DRY-RUN (pass --apply under sudo to stage into " + rep.DestDir + ")"
	if rep.Applied {
		if rep.OK {
			mode = "APPLIED OK"
		} else {
			mode = "APPLIED FAILED"
		}
	}
	fmt.Fprintf(&b, "Haligward Seat Sync-Bins: %s (dest=%s)\n", mode, rep.DestDir)
	for _, it := range rep.Items {
		shortHash := it.SHA256
		if len(shortHash) > 12 {
			shortHash = shortHash[:12]
		}
		if shortHash != "" {
			fmt.Fprintf(&b, "  [%s] %s: %s (sha256=%s, %d bytes)\n", strings.ToUpper(it.Status), it.Name, it.Detail, shortHash, it.Bytes)
		} else {
			fmt.Fprintf(&b, "  [%s] %s: %s\n", strings.ToUpper(it.Status), it.Name, it.Detail)
		}
	}
	if rep.Error != "" {
		fmt.Fprintf(&b, "ERROR: %s\n", rep.Error)
	}
	return b.String()
}

// StageGitCowIfInstalled stages `git-cow` into destDir/git-cow (default
// /opt/haligward/bin/git-cow, mode 0755) when git-cow is installed on the host
// and destDir is writable by the caller (e.g. during `sudo haligward-seat init`).
// When git-cow is absent or destDir requires root, it returns a descriptive
// non-fatal SyncBinItem so non-root `init` succeeds cleanly.
func StageGitCowIfInstalled(destDir, operatorHome string, opLookPath func(string) string) SyncBinItem {
	dest := strings.TrimSpace(destDir)
	if dest == "" {
		dest = SharedBinDir
	}
	dest = filepath.Clean(dest)
	if strings.TrimSpace(operatorHome) == "" {
		operatorHome = defaultSafetyContext().OperatorHome
	}
	if opLookPath == nil {
		opLookPath = func(binary string) string {
			return findOperatorBinary(binary, operatorHome)
		}
	}
	asRoot := os.Geteuid() == 0
	// Check whether we can write to dest (either root or writable custom/existing dir).
	canWrite := asRoot
	if !canWrite {
		if err := os.MkdirAll(dest, 0o755); err == nil {
			probeTmp := filepath.Join(dest, ".haligward-write-probe")
			if f, ferr := os.OpenFile(probeTmp, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600); ferr == nil {
				_ = f.Close()
				_ = os.Remove(probeTmp)
				canWrite = true
			}
		}
	}
	if canWrite && asRoot {
		_ = ensureSharedBinDir(dest, true)
	}
	return syncOneBinary("git-cow", dest, []string{"/opt/homebrew/bin", "/usr/local/bin"}, operatorHome, canWrite, asRoot, opLookPath)
}
