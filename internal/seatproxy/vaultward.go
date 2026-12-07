package seatproxy

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"syscall"
	"time"
	"unicode/utf8"
)

const (
	VaultWardBrokerSchema   = "vaultward-op-broker/v1"
	VaultWardBrokerSockEnv  = "VAULTWARD_BROKER_SOCK"
	VaultWardMaxFrameBytes  = 65536
	VaultWardMaxSecretBytes = 16384
	VaultWardDefaultTimeout = 3 * time.Second
)

var vaultRefPart = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,63}$`)

// ParseVaultRef splits a VaultWard namespace/key reference.
func ParseVaultRef(ref string) (namespace, key string, err error) {
	ns, key, found := strings.Cut(ref, "/")
	if !found || !vaultRefPart.MatchString(ns) || !vaultRefPart.MatchString(key) || strings.Contains(ref, "..") {
		return "", "", errors.New("seatproxy: invalid vault_ref")
	}
	return ns, key, nil
}

func validateVaultPath(p string) error {
	if p != strings.TrimSpace(p) || strings.IndexByte(p, 0) >= 0 || !filepath.IsAbs(p) {
		return errors.New("seatproxy: invalid VaultWard socket path")
	}
	return nil
}

// ResolveVaultSocketPath selects the explicit socket, broker environment setting,
// or the default socket in the operator's home directory.
func ResolveVaultSocketPath(explicit string, lookupEnv func(string) string) (string, error) {
	useOSHome := lookupEnv == nil
	if lookupEnv == nil {
		lookupEnv = os.Getenv
	}
	p := explicit
	if p == "" {
		p = lookupEnv(VaultWardBrokerSockEnv)
	}
	if p == "" {
		home := lookupEnv("HOME")
		if home == "" {
			if !useOSHome {
				return "", errors.New("seatproxy: VaultWard home unavailable")
			}
			var err error
			home, err = os.UserHomeDir()
			if err != nil {
				return "", errors.New("seatproxy: VaultWard home unavailable")
			}
		}
		if err := validateVaultPath(home); err != nil {
			return "", err
		}
		p = filepath.Join(home, ".vaultward-pq", "broker.sock")
	}
	if err := validateVaultPath(p); err != nil {
		return "", err
	}
	return p, nil
}

// VaultWardTokenSource keeps an eagerly fetched broker credential in host RAM.
// It retains up to 4 most-recently active credentials in history for response
// scrubbing across rotations (matching DynamicTokenSource). Note: raw wire
// frame byte slices are wiped with clear(), while Go's immutable string values
// remain subject to Go GC semantics.
type VaultWardTokenSource struct {
	name       string
	socketPath string
	namespace  string
	key        string
	timeout    time.Duration
	peerUID    func(*net.UnixConn) (uint32, error)

	refreshMu sync.Mutex
	mu        sync.RWMutex
	token     string
	history   []string
}

func NewVaultWardTokenSource(name, vaultRef, vaultSocket string, lookupEnv func(string) string) (*VaultWardTokenSource, error) {
	ns, key, err := ParseVaultRef(vaultRef)
	if err != nil {
		return nil, err
	}
	path, err := ResolveVaultSocketPath(vaultSocket, lookupEnv)
	if err != nil {
		return nil, err
	}
	s := &VaultWardTokenSource{
		name: name, socketPath: path, namespace: ns, key: key,
		timeout: VaultWardDefaultTimeout, peerUID: peerUID,
	}
	if _, err := s.Refresh(context.Background()); err != nil {
		return nil, err
	}
	return s, nil
}

func (s *VaultWardTokenSource) Name() string { return s.name }

func (s *VaultWardTokenSource) Token(ctx context.Context) (string, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if err := ctx.Err(); err != nil {
		return "", err
	}
	if s.token == "" {
		return "", errors.New("seatproxy: VaultWard token unavailable")
	}
	return s.token, nil
}

// Refresh serializes broker I/O via refreshMu without blocking concurrent
// Token() readers. The per-fetch timeout starts after acquiring refreshMu so
// queued refreshes cannot burn their budget waiting and clobber a valid token.
// A failed fetch disables injection while retaining previously exposed
// credentials for response scrubbing.
func (s *VaultWardTokenSource) Refresh(ctx context.Context) (string, error) {
	s.refreshMu.Lock()
	defer s.refreshMu.Unlock()
	if err := ctx.Err(); err != nil {
		return "", err
	}
	fetchCtx, cancel := context.WithTimeout(ctx, s.timeout)
	defer cancel()
	token, err := s.fetch(fetchCtx)
	s.mu.Lock()
	s.token = token
	if err == nil {
		// A broker may rotate back to a previously used credential.
		if i := slices.Index(s.history, token); i >= 0 {
			s.history = slices.Delete(s.history, i, i+1)
		}
		s.history = appendSecretBounded(s.history, token, 4)
	}
	s.mu.Unlock()
	return token, err
}

func (s *VaultWardTokenSource) AllActiveSecrets() []string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return append([]string(nil), s.history...)
}

func vaultSocketInfo(path string, uid uint32) (os.FileInfo, error) {
	info, err := os.Lstat(path)
	if err == nil && info.Mode().Type() == os.ModeSocket && info.Mode().Perm()&0o077 == 0 {
		if st, ok := info.Sys().(*syscall.Stat_t); ok && st.Uid == uid {
			return info, nil
		}
	}
	return nil, errors.New("seatproxy: untrusted VaultWard socket")
}

func (s *VaultWardTokenSource) fetch(ctx context.Context) (string, error) {
	uid := uint32(os.Geteuid())
	parent := filepath.Dir(s.socketPath)
	fd, err := syscall.Open(parent, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if err != nil {
		return "", errors.New("seatproxy: cannot open VaultWard socket directory")
	}
	defer syscall.Close(fd)
	var st syscall.Stat_t
	if err := syscall.Fstat(fd, &st); err != nil || st.Uid != uid || st.Mode&0o077 != 0 {
		return "", errors.New("seatproxy: untrusted VaultWard socket directory")
	}
	// Dir cleans its result. For a noncanonical path, ensure that resolving
	// the literal parent (possibly through symlink/..) reaches the checked inode.
	if s.socketPath != filepath.Clean(s.socketPath) {
		literalParent, _ := filepath.Split(s.socketPath)
		var actual syscall.Stat_t
		if err := syscall.Stat(literalParent, &actual); err != nil || actual.Dev != st.Dev || actual.Ino != st.Ino {
			return "", errors.New("seatproxy: ambiguous VaultWard socket directory")
		}
	}
	before, err := vaultSocketInfo(s.socketPath, uid)
	if err != nil {
		return "", err
	}
	var dialer net.Dialer
	conn, err := dialer.DialContext(ctx, "unix", s.socketPath)
	if err != nil {
		return "", errors.New("seatproxy: VaultWard broker unavailable")
	}
	defer conn.Close()
	// DialContext stops monitoring ctx after connecting.
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()
	deadline, _ := ctx.Deadline()
	if err := conn.SetDeadline(deadline); err != nil {
		return "", errors.New("seatproxy: cannot set VaultWard deadline")
	}
	peer, err := s.peerUID(conn.(*net.UnixConn))
	if err != nil || peer != uid {
		return "", errors.New("seatproxy: VaultWard peer_uid_denied")
	}
	after, err := vaultSocketInfo(s.socketPath, uid)
	if err != nil || !os.SameFile(before, after) {
		return "", errors.New("seatproxy: VaultWard socket changed")
	}

	request, err := json.Marshal(struct {
		Schema    string `json:"schema"`
		Op        string `json:"op"`
		Namespace string `json:"namespace"`
		Key       string `json:"key"`
	}{VaultWardBrokerSchema, "secret.get", s.namespace, s.key})
	if err != nil || len(request)+1 > VaultWardMaxFrameBytes {
		return "", errors.New("seatproxy: invalid VaultWard request")
	}
	if _, err := conn.Write(append(request, '\n')); err != nil {
		return "", errors.New("seatproxy: VaultWard request failed")
	}

	reader := bufio.NewReaderSize(io.LimitReader(conn, VaultWardMaxFrameBytes+1), VaultWardMaxFrameBytes+1)
	raw, err := reader.ReadSlice('\n')
	defer clear(raw[:cap(raw)])
	if len(raw) > VaultWardMaxFrameBytes {
		return "", errors.New("seatproxy: VaultWard frame_too_large")
	}
	if err != nil || len(raw) < 2 || !utf8.Valid(raw) {
		return "", errors.New("seatproxy: invalid VaultWard frame")
	}
	return s.decodeResponse(raw)
}

func validateStrictVaultResponseJSON(raw []byte) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	tok, err := dec.Token()
	if err != nil || tok != json.Delim('{') {
		return errors.New("seatproxy: invalid VaultWard response")
	}
	topSeen := make(map[string]struct{}, 4)
	for dec.More() {
		kTok, err := dec.Token()
		if err != nil {
			return errors.New("seatproxy: invalid VaultWard response")
		}
		key, ok := kTok.(string)
		if !ok {
			return errors.New("seatproxy: invalid VaultWard response")
		}
		if _, dup := topSeen[key]; dup {
			return errors.New("seatproxy: invalid VaultWard response")
		}
		topSeen[key] = struct{}{}
		switch key {
		case "schema", "ok":
			var rawVal json.RawMessage
			if err := dec.Decode(&rawVal); err != nil {
				return errors.New("seatproxy: invalid VaultWard response")
			}
		case "data":
			if err := validateStrictNestedObjectOrNull(dec, map[string]struct{}{
				"namespace": {}, "key": {}, "value": {}, "version": {}, "updated_at": {},
			}); err != nil {
				return err
			}
		case "error":
			if err := validateStrictNestedObjectOrNull(dec, map[string]struct{}{
				"code": {}, "message": {},
			}); err != nil {
				return err
			}
		default:
			return errors.New("seatproxy: invalid VaultWard response")
		}
	}
	endTok, err := dec.Token()
	if err != nil || endTok != json.Delim('}') {
		return errors.New("seatproxy: invalid VaultWard response")
	}
	if _, err := dec.Token(); err != io.EOF {
		return errors.New("seatproxy: invalid VaultWard response")
	}
	return nil
}

func validateStrictNestedObjectOrNull(dec *json.Decoder, allowed map[string]struct{}) error {
	tok, err := dec.Token()
	if err != nil {
		return errors.New("seatproxy: invalid VaultWard response")
	}
	if tok == nil {
		return nil
	}
	if tok != json.Delim('{') {
		return errors.New("seatproxy: invalid VaultWard response")
	}
	seen := make(map[string]struct{}, len(allowed))
	for dec.More() {
		kTok, err := dec.Token()
		if err != nil {
			return errors.New("seatproxy: invalid VaultWard response")
		}
		key, ok := kTok.(string)
		if !ok {
			return errors.New("seatproxy: invalid VaultWard response")
		}
		if _, permitted := allowed[key]; !permitted {
			return errors.New("seatproxy: invalid VaultWard response")
		}
		if _, dup := seen[key]; dup {
			return errors.New("seatproxy: invalid VaultWard response")
		}
		seen[key] = struct{}{}
		var rawVal json.RawMessage
		if err := dec.Decode(&rawVal); err != nil {
			return errors.New("seatproxy: invalid VaultWard response")
		}
		clear(rawVal)
	}
	endTok, err := dec.Token()
	if err != nil || endTok != json.Delim('}') {
		return errors.New("seatproxy: invalid VaultWard response")
	}
	return nil
}

func isValidVaultSecretValue(value string) bool {
	if len(value) == 0 || len(value) > VaultWardMaxSecretBytes || !utf8.ValidString(value) {
		return false
	}
	if value != strings.TrimSpace(value) {
		return false
	}
	for i := 0; i < len(value); i++ {
		if value[i] < 0x20 || value[i] == 0x7f {
			return false
		}
	}
	return true
}

func (s *VaultWardTokenSource) decodeResponse(raw []byte) (string, error) {
	if err := validateStrictVaultResponseJSON(raw); err != nil {
		return "", err
	}
	var resp struct {
		Schema string `json:"schema"`
		OK     *bool  `json:"ok"`
		Data   *struct {
			Namespace string  `json:"namespace"`
			Key       string  `json:"key"`
			Value     string  `json:"value"`
			Version   *uint64 `json:"version"`
			UpdatedAt *string `json:"updated_at"`
		} `json:"data"`
		Error *struct {
			Code    string `json:"code"`
			Message string `json:"message"`
		} `json:"error"`
	}
	if err := json.Unmarshal(raw, &resp); err != nil || resp.Schema != VaultWardBrokerSchema || resp.OK == nil {
		return "", errors.New("seatproxy: invalid VaultWard response")
	}
	if !*resp.OK {
		if resp.Data != nil || resp.Error == nil {
			return "", errors.New("seatproxy: invalid VaultWard response")
		}
		code := "unknown_error"
		switch resp.Error.Code {
		case "invalid_request", "frame_too_large", "peer_uid_denied", "invalid_namespace", "invalid_key",
			"secret_too_large", "secret_not_found", "custody_unavailable", "storage_corrupted", "internal_error":
			code = resp.Error.Code
		}
		return "", errors.New("seatproxy: VaultWard " + code)
	}
	if resp.Error != nil {
		return "", errors.New("seatproxy: invalid VaultWard response")
	}
	data := resp.Data
	if data == nil || data.Namespace != s.namespace || data.Key != s.key {
		return "", errors.New("seatproxy: invalid VaultWard secret identity")
	}
	if data.Version == nil || *data.Version == 0 || data.UpdatedAt == nil {
		return "", errors.New("seatproxy: invalid VaultWard response")
	}
	if _, err := time.Parse(time.RFC3339Nano, *data.UpdatedAt); err != nil {
		return "", errors.New("seatproxy: invalid VaultWard response")
	}
	if !isValidVaultSecretValue(data.Value) {
		return "", errors.New("seatproxy: invalid VaultWard secret value")
	}
	return data.Value, nil
}
