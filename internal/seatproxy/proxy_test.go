package seatproxy

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/relux-works/haligward/internal/harnessregistry"
)

func TestRunSelfTestAllPass(t *testing.T) {
	rep := RunSelfTest()
	for _, c := range rep.Checks {
		t.Logf("[%v] %s: %s", c.Passed, c.Name, c.Detail)
	}
	if !rep.Passed {
		t.Fatalf("RunSelfTest failed: %+v", rep)
	}
	if len(rep.Checks) < 5 {
		t.Fatalf("expected >= 5 checks, got %d", len(rep.Checks))
	}
}

func TestSecretScrubReaderChunkBoundaryAndZeroLatency(t *testing.T) {
	const secret = "sk-ant-REAL_TOP_SECRET_TOKEN_0123456789"
	input := "data: event-1\n\ndata: leak=" + secret + "-tail\n\ndata: event-2\n\n"

	// Force 1-byte reads to exercise every possible chunk boundary split.
	oneByteReader := &chunkedReader{data: []byte(input), chunkSize: 1}
	scrubbed := newSecretScrubReader(io.NopCloser(oneByteReader), []string{secret})
	out, err := io.ReadAll(scrubbed)
	if err != nil {
		t.Fatalf("ReadAll: %v", err)
	}
	if strings.Contains(string(out), secret) {
		t.Fatalf("secret leaked across 1-byte chunk boundary: %q", string(out))
	}
	if !strings.Contains(string(out), redactedMarker) {
		t.Fatalf("expected redaction marker in output: %q", string(out))
	}
	if !strings.Contains(string(out), "data: event-1\n\n") || !strings.Contains(string(out), "data: event-2\n\n") {
		t.Fatalf("non-secret SSE chunks corrupted: %q", string(out))
	}

	// Verify streaming zero-latency emission: an SSE frame not ending with a
	// secret prefix MUST be emitted immediately without waiting for EOF.
	pr, pw := io.Pipe()
	sr := newSecretScrubReader(pr, []string{secret})
	sseFrame := "data: {\"delta\":\"hello\"}\n\n"
	go func() {
		_, _ = pw.Write([]byte(sseFrame))
	}()
	buf := make([]byte, 256)
	readDone := make(chan string, 1)
	go func() {
		n, _ := sr.Read(buf)
		readDone <- string(buf[:n])
	}()
	select {
	case got := <-readDone:
		if got != sseFrame {
			t.Fatalf("expected immediate SSE frame %q, got %q", sseFrame, got)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("secretScrubReader stalled streaming SSE frame waiting for EOF")
	}
	_ = pw.Close()
}

type chunkedReader struct {
	data      []byte
	chunkSize int
}

func (c *chunkedReader) Read(p []byte) (int, error) {
	if len(c.data) == 0 {
		return 0, io.EOF
	}
	n := min(c.chunkSize, len(c.data), len(p))
	copy(p, c.data[:n])
	c.data = c.data[n:]
	return n, nil
}

func TestPathPrefixAllowlistBlocksUnallowedPathAndTraversal(t *testing.T) {
	prof, ok := harnessregistry.ResolveSeatProxyProfile("agy")
	if !ok {
		t.Fatal("agy profile missing")
	}
	const (
		realTok  = "ya29.REAL_GOOGLE_SECRET_VALUE_99999999"
		macroTok = "ya29.HWPROXY_DUMMY_MACRO_11111111"
	)
	bind := &SecretBinding{
		Profile:     prof,
		AccessMacro: macroTok,
		RealAccess:  realTok,
	}

	var gotPaths []string
	var gotAuths []string
	up := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPaths = append(gotPaths, r.URL.Path)
		gotAuths = append(gotAuths, r.Header.Get("Authorization"))
		w.WriteHeader(http.StatusOK)
	}))
	defer up.Close()

	upAddr := strings.TrimPrefix(up.URL, "https://")
	broker, err := NewBroker(BrokerConfig{
		Bindings: []*SecretBinding{bind},
		UpstreamDialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			return (&net.Dialer{Timeout: 3 * time.Second}).DialContext(ctx, network, upAddr)
		},
		UpstreamTLSConfig: &tls.Config{InsecureSkipVerify: true},
	})
	if err != nil {
		t.Fatalf("NewBroker: %v", err)
	}
	defer broker.Close()
	addr, err := broker.StartTCP("127.0.0.1:0")
	if err != nil {
		t.Fatalf("StartTCP: %v", err)
	}

	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(broker.CA().CertPEM())
	pURL, _ := url.Parse("http://" + addr)
	client := &http.Client{
		Timeout: 5 * time.Second,
		Transport: &http.Transport{
			Proxy:           http.ProxyURL(pURL),
			TLSClientConfig: &tls.Config{RootCAs: pool},
		},
	}

	// 1. Allowed path prefix on www.googleapis.com (/oauth2/v2/userinfo) -> injected.
	req1, _ := http.NewRequest(http.MethodGet, "https://www.googleapis.com/oauth2/v2/userinfo", nil)
	req1.Header.Set("Authorization", "Bearer "+macroTok)
	r1, err := client.Do(req1)
	if err != nil {
		t.Fatalf("allowed path req: %v", err)
	}
	_ = r1.Body.Close()

	// 2. Disallowed path on www.googleapis.com (/drive/v3/files) -> NOT injected!
	req2, _ := http.NewRequest(http.MethodGet, "https://www.googleapis.com/drive/v3/files", nil)
	req2.Header.Set("Authorization", "Bearer "+macroTok)
	r2, err := client.Do(req2)
	if err != nil {
		t.Fatalf("disallowed path req: %v", err)
	}
	_ = r2.Body.Close()

	// 3. Traversal attempt (/oauth2/../drive/v3/files) -> NOT injected!
	req3, _ := http.NewRequest(http.MethodGet, "https://www.googleapis.com/oauth2/../drive/v3/files", nil)
	req3.Header.Set("Authorization", "Bearer "+macroTok)
	r3, err := client.Do(req3)
	if err != nil {
		t.Fatalf("traversal path req: %v", err)
	}
	_ = r3.Body.Close()

	if len(gotAuths) != 3 {
		t.Fatalf("expected 3 upstream requests, got %d", len(gotAuths))
	}
	if gotAuths[0] != "Bearer "+realTok {
		t.Fatalf("expected real token on /oauth2/, got %q", gotAuths[0])
	}
	if gotAuths[1] != "Bearer "+macroTok {
		t.Fatalf("leaked real token on disallowed path /drive/v3/files: %q", gotAuths[1])
	}
	if gotAuths[2] != "Bearer "+macroTok {
		t.Fatalf("leaked real token on traversal path: %q", gotAuths[2])
	}
}

func TestTokenFilePermissionAndSymlinkRefusal(t *testing.T) {
	prof, ok := harnessregistry.ResolveSeatProxyProfile("claude")
	if !ok {
		t.Fatal("claude profile missing")
	}
	dir := t.TempDir()

	// 0644 token file MUST be refused.
	badPerm := filepath.Join(dir, "bad-perm.tok")
	if err := os.WriteFile(badPerm, []byte("sk-ant-real-token-123456789\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, _, err := LoadBindingForProfile(prof, LoadOptions{
		TokenFiles: map[string]string{prof.Name: badPerm},
		LookupEnv:  func(string) string { return "" },
	}); err == nil || !strings.Contains(err.Error(), "0600") {
		t.Fatalf("expected 0600 refusal, got %v", err)
	}

	// Symlink token file MUST be refused.
	goodPerm := filepath.Join(dir, "good.tok")
	if err := os.WriteFile(goodPerm, []byte("sk-ant-real-token-123456789\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	symPath := filepath.Join(dir, "sym.tok")
	if err := os.Symlink(goodPerm, symPath); err != nil {
		t.Fatal(err)
	}
	if _, _, err := LoadBindingForProfile(prof, LoadOptions{
		TokenFiles: map[string]string{prof.Name: symPath},
		LookupEnv:  func(string) string { return "" },
	}); err == nil || !strings.Contains(err.Error(), "symlink") {
		t.Fatalf("expected symlink refusal, got %v", err)
	}

	// Valid 0600 file succeeds and produces worthless macro != real secret.
	bind, found, err := LoadBindingForProfile(prof, LoadOptions{
		TokenFiles: map[string]string{prof.Name: goodPerm},
		LookupEnv:  func(string) string { return "" },
	})
	if err != nil || !found {
		t.Fatalf("expected valid binding, got found=%v err=%v", found, err)
	}
	if bind.AccessMacro == bind.RealAccess || !strings.HasPrefix(bind.AccessMacro, prof.MacroPrefix) {
		t.Fatalf("invalid macro generated: %q", bind.AccessMacro)
	}
}

func TestMaterializeSeatMacroFilesZeroRealSecretsOnDisk(t *testing.T) {
	opHome := t.TempDir()
	seatDir := t.TempDir()

	const (
		realCodexAccess  = "eyJhbGciOiJSUzI1NiJ9.REAL_CODEX_ACCESS_SECRET_999.sig"
		realCodexRefresh = "rt_REAL_CODEX_REFRESH_888"
		realCodexAcct    = "acct_REAL_SECRET_777"
		realAgyAccess    = "ya29.REAL_AGY_ACCESS_SECRET_666"
		realAgyRefresh   = "1//REAL_AGY_REFRESH_555"
		realClaudeTok    = "sk-ant-oat01-REAL_CLAUDE_SECRET_444"
	)

	// Populate fake operator home files (no real credentials).
	if err := os.MkdirAll(filepath.Join(opHome, ".codex"), 0o700); err != nil {
		t.Fatal(err)
	}
	codexRaw := fmt.Sprintf(`{"tokens":{"access_token":%q,"refresh_token":%q,"account_id":%q}}`,
		realCodexAccess, realCodexRefresh, realCodexAcct)
	if err := os.WriteFile(filepath.Join(opHome, ".codex", "auth.json"), []byte(codexRaw), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(opHome, ".gemini", "antigravity-cli"), 0o700); err != nil {
		t.Fatal(err)
	}
	agyRaw := fmt.Sprintf(`{"token":{"access_token":%q,"refresh_token":%q}}`, realAgyAccess, realAgyRefresh)
	if err := os.WriteFile(filepath.Join(opHome, ".gemini", "antigravity-cli", "antigravity-oauth-token"), []byte(agyRaw), 0o600); err != nil {
		t.Fatal(err)
	}

	allReal := []string{realCodexAccess, realCodexRefresh, realCodexAcct, realAgyAccess, realAgyRefresh, realClaudeTok}

	for _, prof := range harnessregistry.DefaultSeatProxyProfiles() {
		bind, found, err := LoadBindingForProfile(prof, LoadOptions{
			OperatorHome: opHome,
			LookupEnv: func(k string) string {
				if k == "CLAUDE_CODE_OAUTH_TOKEN" {
					return realClaudeTok
				}
				return ""
			},
		})
		if err != nil || !found {
			t.Fatalf("load %s: found=%v err=%v", prof.Name, found, err)
		}
		envMap, err := MaterializeSeatMacroFiles(seatDir, opHome, bind)
		if err != nil {
			t.Fatalf("materialize %s: %v", prof.Name, err)
		}
		for k, v := range envMap {
			for _, realSec := range allReal {
				if strings.Contains(v, realSec) {
					t.Fatalf("env %s leaked real secret for %s", k, prof.Name)
				}
			}
		}
		if prof.Name == "codex" {
			parts := strings.Split(bind.AccessMacro, ".")
			if len(parts) != 3 {
				t.Fatalf("expected 3-segment dummy JWT, got %q", bind.AccessMacro)
			}
			payBytes, err := base64.RawURLEncoding.DecodeString(parts[1])
			if err != nil {
				t.Fatalf("decode dummy JWT payload: %v", err)
			}
			var claims map[string]any
			if err := json.Unmarshal(payBytes, &claims); err != nil {
				t.Fatalf("parse dummy JWT claims: %v", err)
			}
			exp, _ := claims["exp"].(float64)
			if exp < 4000000000 {
				t.Fatalf("expected far-future exp, got %v", exp)
			}
		}
	}

	// Walk entire seatDir and guarantee ZERO bytes of any real secret exist on disk.
	err := filepath.Walk(seatDir, func(p string, info os.FileInfo, werr error) error {
		if werr != nil || info.IsDir() {
			return werr
		}
		raw, rerr := os.ReadFile(p)
		if rerr != nil {
			return rerr
		}
		for _, sec := range allReal {
			if bytes.Contains(raw, []byte(sec)) {
				t.Fatalf("seat file %s leaked real secret %q", p, sec)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

func TestUnixSocketPeerUIDEnforcement(t *testing.T) {
	sockDir, err := os.MkdirTemp("/tmp", "hwproxy-sock-*")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(sockDir)

	myUID := uint32(os.Getuid())
	// 1. Matching UID succeeds.
	sockOK := filepath.Join(sockDir, "ok.sock")
	bOK, err := NewBroker(BrokerConfig{})
	if err != nil {
		t.Fatal(err)
	}
	defer bOK.Close()
	if err := bOK.StartUnix(sockOK, myUID, 0o600); err != nil {
		t.Fatalf("StartUnix ok: %v", err)
	}
	unixClient := func(sp string) *http.Client {
		return &http.Client{
			Timeout: 3 * time.Second,
			Transport: &http.Transport{
				DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
					return (&net.Dialer{Timeout: 2 * time.Second}).DialContext(ctx, "unix", sp)
				},
			},
		}
	}
	resp, err := unixClient(sockOK).Get("http://unix/healthz")
	if err != nil {
		t.Fatalf("matching UID healthz failed: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200, got %d", resp.StatusCode)
	}

	// 2. Mismatched AllowedUID MUST fail closed and record peer_uid_denied.
	sockDeny := filepath.Join(sockDir, "deny.sock")
	bDeny, err := NewBroker(BrokerConfig{})
	if err != nil {
		t.Fatal(err)
	}
	defer bDeny.Close()
	if err := bDeny.StartUnix(sockDeny, myUID+99999, 0o600); err != nil {
		t.Fatalf("StartUnix deny: %v", err)
	}
	if _, err := unixClient(sockDeny).Get("http://unix/healthz"); err == nil {
		t.Fatal("expected mismatched peer UID connection to fail closed")
	}
	denied := false
	for _, ev := range bDeny.AuditEvents() {
		if ev.Action == "peer_uid_denied" {
			denied = true
		}
	}
	if !denied {
		t.Fatalf("expected peer_uid_denied audit event, got %+v", bDeny.AuditEvents())
	}
}
