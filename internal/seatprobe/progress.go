package seatprobe

import (
	"context"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"
	"sync"
	"time"
)

type progressLogger struct {
	mu    sync.Mutex
	w     io.Writer
	scope string
	now   func() time.Time
}

func newProgressLogger(w io.Writer, scope string) *progressLogger {
	return &progressLogger{w: w, scope: scope, now: time.Now}
}

func (p *progressLogger) enabled() bool {
	return p != nil && p.w != nil
}

func (p *progressLogger) printf(format string, args ...any) {
	if !p.enabled() {
		return
	}
	msg := RedactSecrets(fmt.Sprintf(format, args...))
	msg = strings.TrimRight(msg, "\r\n")
	ts := p.now().Format("15:04:05")
	p.mu.Lock()
	defer p.mu.Unlock()
	_, _ = fmt.Fprintf(p.w, "[%s] [%s] %s\n", ts, p.scope, msg)
	if flusher, ok := p.w.(interface{ Flush() error }); ok {
		_ = flusher.Flush()
	}
}

func formatProgressDuration(ms int64) string {
	if ms < 0 {
		ms = 0
	}
	if ms < 1000 {
		return fmt.Sprintf("%dms", ms)
	}
	return fmt.Sprintf("%.1fs", float64(ms)/1000.0)
}

func formatTimeoutLabel(d time.Duration) string {
	if d <= 0 {
		return "0s"
	}
	if d%time.Second == 0 {
		return fmt.Sprintf("%ds", int64(d/time.Second))
	}
	return d.String()
}

// prewarmSudoInteractive validates/caches sudo credentials once in the
// foreground terminal (stdout/stderr routed strictly to stderr so --json stdout
// remains pure) so all subsequent automated probe subprocesses run with sudo -n
// and </dev/null without ever stalling on a hidden password prompt.
func prewarmSudoInteractive(ctx context.Context, progress io.Writer) error {
	if os.Geteuid() == 0 {
		return nil
	}
	cmd := exec.CommandContext(ctx, "sudo", "-v") // #nosec G204 -- constant argv
	cmd.Dir = neutralSeatExecDir
	cmd.Stdin = os.Stdin
	if progress != nil {
		cmd.Stdout = progress
		cmd.Stderr = progress
	} else {
		cmd.Stdout = os.Stderr
		cmd.Stderr = os.Stderr
	}
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("seatprobe: sudo -v credential pre-warm failed: %w", err)
	}
	return nil
}
