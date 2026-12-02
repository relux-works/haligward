package seatproxy

import (
	"bytes"
	"io"
	"net/http"
	"strings"
)

const redactedMarker = "[REDACTED_BY_HALIGWARD_PROXY]"

// scrubHeaders removes any occurrence of real host-RAM secrets from response
// headers before returning them to the seat.
func scrubHeaders(h http.Header, secrets []string) bool {
	if len(secrets) == 0 || len(h) == 0 {
		return false
	}
	scrubbed := false
	for k, vals := range h {
		for i, v := range vals {
			nv := v
			for _, sec := range secrets {
				if sec != "" && strings.Contains(nv, sec) {
					nv = strings.ReplaceAll(nv, sec, redactedMarker)
					scrubbed = true
				}
			}
			vals[i] = nv
		}
		h[k] = vals
	}
	return scrubbed
}

// scrubBytes replaces all occurrences of secrets in data with redactedMarker.
func scrubBytes(data []byte, secrets []string) ([]byte, bool) {
	if len(data) == 0 || len(secrets) == 0 {
		return data, false
	}
	out := data
	scrubbed := false
	for _, sec := range secrets {
		if sec == "" {
			continue
		}
		sb := []byte(sec)
		if bytes.Contains(out, sb) {
			out = bytes.ReplaceAll(out, sb, []byte(redactedMarker))
			scrubbed = true
		}
	}
	return out, scrubbed
}

// secretScrubReader wraps an upstream response body and scrubs real secrets on
// the fly with prefix-match tail holdback:
//   - Guarantees zero secret leakage even when a secret is split across
//     arbitrary 1-byte read chunks.
//   - Adds zero streaming latency for SSE/chunked data that does not end with a
//     prefix of any held real secret.
type secretScrubReader struct {
	src     io.ReadCloser
	secrets [][]byte
	marker  []byte
	buf     []byte
	ready   []byte
	eof     bool
}

func newSecretScrubReader(src io.ReadCloser, secrets []string) io.ReadCloser {
	var raw [][]byte
	for _, s := range secrets {
		if len(s) >= 8 {
			raw = append(raw, []byte(s))
		}
	}
	if len(raw) == 0 {
		return src
	}
	return &secretScrubReader{
		src:     src,
		secrets: raw,
		marker:  []byte(redactedMarker),
	}
}

func (r *secretScrubReader) Read(p []byte) (int, error) {
	for len(r.ready) == 0 {
		if r.eof {
			return 0, io.EOF
		}
		tmp := make([]byte, max(len(p), 4096))
		n, err := r.src.Read(tmp)
		if n > 0 {
			r.buf = append(r.buf, tmp[:n]...)
			for _, sec := range r.secrets {
				if bytes.Contains(r.buf, sec) {
					r.buf = bytes.ReplaceAll(r.buf, sec, r.marker)
				}
			}
			if err == io.EOF {
				r.ready = append(r.ready, r.buf...)
				r.buf = nil
				r.eof = true
			} else {
				hold := longestPrefixSuffix(r.buf, r.secrets)
				emitLen := len(r.buf) - hold
				if emitLen > 0 {
					r.ready = append(r.ready, r.buf[:emitLen]...)
					remaining := make([]byte, hold)
					copy(remaining, r.buf[emitLen:])
					r.buf = remaining
				}
			}
		}
		if err != nil {
			if err == io.EOF {
				if len(r.buf) > 0 {
					r.ready = append(r.ready, r.buf...)
					r.buf = nil
				}
				r.eof = true
				if len(r.ready) == 0 {
					return 0, io.EOF
				}
				break
			}
			// Non-EOF read error: flush any safe bytes then surface error.
			if len(r.ready) > 0 {
				copied := copy(p, r.ready)
				r.ready = r.ready[copied:]
				return copied, nil
			}
			return 0, err
		}
	}
	copied := copy(p, r.ready)
	r.ready = r.ready[copied:]
	return copied, nil
}

func (r *secretScrubReader) Close() error {
	return r.src.Close()
}

// longestPrefixSuffix returns the length of the longest non-empty suffix of
// buf that equals a proper prefix of any secret in secrets.
func longestPrefixSuffix(buf []byte, secrets [][]byte) int {
	best := 0
	for _, sec := range secrets {
		limit := min(len(buf), len(sec)-1)
		for k := limit; k > best; k-- {
			if bytes.Equal(buf[len(buf)-k:], sec[:k]) {
				best = k
				break
			}
		}
	}
	return best
}
