package seatproxy

import (
	"bytes"
	"crypto/tls"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

var testCAStart = time.Date(2030, time.January, 1, 12, 0, 0, 0, time.FixedZone("test", 2*60*60))

func newTestEphemeralCA(t *testing.T, opts EphemeralCAOptions) *EphemeralCA {
	t.Helper()
	ca, err := NewEphemeralCAWithOptions(opts)
	if err != nil {
		t.Fatal(err)
	}
	return ca
}

func testLeafCert(t *testing.T, ca *EphemeralCA, host string) *tls.Certificate {
	t.Helper()
	leaf, err := ca.LeafCert(host)
	if err != nil {
		t.Fatal(err)
	}
	if leaf == nil || leaf.Leaf == nil {
		t.Fatal("LeafCert returned no parsed leaf")
	}
	return leaf
}

func TestEphemeralCADefaultTTL(t *testing.T) {
	ca, err := NewEphemeralCA()
	if err != nil {
		t.Fatal(err)
	}
	if got := ca.cert.NotAfter.Sub(ca.cert.NotBefore.Add(5 * time.Minute)); got != 720*time.Hour {
		t.Errorf("CA TTL = %s, want 720h", got)
	}

	ca = newTestEphemeralCA(t, EphemeralCAOptions{Now: func() time.Time { return testCAStart }})
	if got, want := ca.cert.NotBefore, testCAStart.UTC().Add(-5*time.Minute); got != want {
		t.Errorf("CA NotBefore = %s, want %s", got, want)
	}
	if got, want := ca.cert.NotAfter, testCAStart.UTC().Add(720*time.Hour); got != want {
		t.Errorf("CA NotAfter = %s, want %s", got, want)
	}
}

func TestValidateCATTL(t *testing.T) {
	for _, tt := range []struct {
		ttl     time.Duration
		wantErr bool
	}{
		{0, true},
		{-time.Hour, true},
		{30 * time.Minute, true},
		{time.Hour, true},
		{time.Hour + time.Nanosecond, false},
		{2 * time.Hour, false},
		{720 * time.Hour, false},
	} {
		t.Run(tt.ttl.String(), func(t *testing.T) {
			if err := ValidateCATTL(tt.ttl); (err != nil) != tt.wantErr {
				t.Errorf("ValidateCATTL(%s) = %v, want error: %t", tt.ttl, err, tt.wantErr)
			}
			if tt.ttl != 0 {
				ca, err := NewEphemeralCAWithOptions(EphemeralCAOptions{CATTL: tt.ttl})
				if (err != nil) != tt.wantErr || (ca == nil) != tt.wantErr {
					t.Errorf("constructor with CATTL %s returned a CA: %t, error: %v", tt.ttl, ca != nil, err)
				}
			}
		})
	}
}

func TestEphemeralCALeafExpiryClamped(t *testing.T) {
	ca := newTestEphemeralCA(t, EphemeralCAOptions{
		CATTL: 2 * time.Hour,
		Now:   func() time.Time { return testCAStart },
	})
	leaf := testLeafCert(t, ca, "provider.test")
	if got, want := leaf.Leaf.NotAfter, ca.cert.NotAfter; got != want {
		t.Errorf("leaf NotAfter = %s, want CA NotAfter %s", got, want)
	}
	if got, want := leaf.Leaf.NotBefore, testCAStart.UTC().Add(-5*time.Minute); got != want {
		t.Errorf("leaf NotBefore = %s, want %s", got, want)
	}
	if !bytes.Equal(leaf.Leaf.Raw, leaf.Certificate[0]) {
		t.Error("parsed leaf does not match the certificate chain")
	}
	if err := leaf.Leaf.CheckSignatureFrom(ca.cert); err != nil {
		t.Errorf("leaf signature: %v", err)
	}
}

func TestEphemeralCALeafCache(t *testing.T) {
	for _, tt := range []struct {
		name    string
		elapsed time.Duration
	}{
		{"at refresh boundary", 23 * time.Hour},
		{"after refresh boundary", 23*time.Hour + time.Second},
		{"after expiry", 24*time.Hour + time.Second},
	} {
		t.Run(tt.name, func(t *testing.T) {
			now := testCAStart
			ca := newTestEphemeralCA(t, EphemeralCAOptions{Now: func() time.Time { return now }})
			original := testLeafCert(t, ca, "provider.test")
			testLeafCert(t, ca, "stale.test")
			if got, want := original.Leaf.NotAfter, now.UTC().Add(24*time.Hour); got != want {
				t.Fatalf("default leaf NotAfter = %s, want %s", got, want)
			}

			now = testCAStart.Add(2 * time.Hour)
			fresh := testLeafCert(t, ca, "fresh.test")
			now = original.Leaf.NotAfter.Add(-time.Hour - time.Second)
			if got := testLeafCert(t, ca, "provider.test"); got != original {
				t.Fatal("leaf was replaced before the refresh boundary")
			}

			now = testCAStart.Add(tt.elapsed)
			replacement := testLeafCert(t, ca, "provider.test")
			if replacement == original || replacement.Leaf.SerialNumber.Cmp(original.Leaf.SerialNumber) == 0 {
				t.Fatal("stale leaf was reused")
			}
			if got, want := replacement.Leaf.NotAfter, now.UTC().Add(24*time.Hour); got != want {
				t.Errorf("replacement leaf NotAfter = %s, want %s", got, want)
			}
			if _, ok := ca.cache["stale.test"]; ok {
				t.Error("stale leaf for another host was not evicted")
			}
			if ca.cache["fresh.test"] != fresh || ca.cache["provider.test"] != replacement {
				t.Error("cache did not retain both fresh leaves")
			}
		})
	}
}

func TestEphemeralCACustomLeafLifetime(t *testing.T) {
	now := testCAStart
	ca := newTestEphemeralCA(t, EphemeralCAOptions{
		LeafTTL:       6 * time.Hour,
		RefreshMargin: 30 * time.Minute,
		Now:           func() time.Time { return now },
	})
	leaf := testLeafCert(t, ca, "provider.test")
	if got, want := leaf.Leaf.NotAfter, now.UTC().Add(6*time.Hour); got != want {
		t.Errorf("leaf NotAfter = %s, want %s", got, want)
	}
	now = testCAStart.Add(5 * time.Hour)
	if got := testLeafCert(t, ca, "provider.test"); got != leaf {
		t.Error("leaf was replaced before the configured refresh boundary")
	}
	now = now.Add(30 * time.Minute)
	if got := testLeafCert(t, ca, "provider.test"); got == leaf {
		t.Error("leaf was reused at the configured refresh boundary")
	}
}

func TestEphemeralCARejectsLeafRequestsAtExpiry(t *testing.T) {
	now := testCAStart
	ca := newTestEphemeralCA(t, EphemeralCAOptions{
		CATTL: 2 * time.Hour,
		Now:   func() time.Time { return now },
	})
	testLeafCert(t, ca, "cached.test")
	for _, elapsed := range []time.Duration{0, time.Second} {
		now = ca.cert.NotAfter.Add(elapsed)
		for _, host := range []string{"cached.test", "uncached.test"} {
			leaf, err := ca.LeafCert(host)
			if leaf != nil || err == nil || err.Error() != "seatproxy: ephemeral CA certificate expired" {
				t.Errorf("LeafCert(%q) at expiry + %s returned a leaf: %t, error: %v", host, elapsed, leaf != nil, err)
			}
		}
	}
}

func TestEphemeralCALeafCertConcurrent(t *testing.T) {
	ca := newTestEphemeralCA(t, EphemeralCAOptions{Now: func() time.Time { return testCAStart }})
	hosts := []string{"first.test", "second.test", "third.test"}
	const callers = 24
	type result struct {
		host string
		leaf *tls.Certificate
		err  error
	}
	start := make(chan struct{})
	results := make(chan result, callers)
	for i := range callers {
		go func(host string) {
			<-start
			leaf, err := ca.LeafCert(host)
			results <- result{host, leaf, err}
		}(hosts[i%len(hosts)])
	}
	close(start)
	seen := make(map[string]*tls.Certificate)
	for range callers {
		r := <-results
		if r.err != nil || r.leaf == nil || r.leaf.Leaf == nil {
			t.Errorf("LeafCert(%q) returned no parsed leaf or failed: %v", r.host, r.err)
			continue
		}
		if err := r.leaf.Leaf.VerifyHostname(r.host); err != nil {
			t.Error(err)
		}
		if previous := seen[r.host]; previous != nil && previous != r.leaf {
			t.Errorf("concurrent calls received different leaves for %q", r.host)
		}
		seen[r.host] = r.leaf
	}
}

func TestWriteCombinedCABundleWithPerms(t *testing.T) {
	ca := newTestEphemeralCA(t, EphemeralCAOptions{})
	dir := filepath.Join(t.TempDir(), "certs")
	dst := filepath.Join(dir, "bundle.pem")
	if err := ca.WriteCombinedCABundleWithPerms(dst, 0o700, 0o640, os.Getegid()); err != nil {
		t.Fatal(err)
	}
	checkMode := func(path string, want os.FileMode) os.FileInfo {
		t.Helper()
		info, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		if got := info.Mode().Perm(); got != want {
			t.Errorf("%s mode = %04o, want %04o", filepath.Base(path), got, want)
		}
		return info
	}
	checkMode(dir, 0o700)
	first := checkMode(dst, 0o640)
	if err := ca.WriteCombinedCABundle(dst); err != nil {
		t.Fatal(err)
	}
	if second := checkMode(dst, 0o644); os.SameFile(first, second) {
		t.Error("bundle was rewritten in place")
	}
	raw, err := os.ReadFile(dst)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.HasSuffix(raw, ca.CertPEM()) {
		t.Error("bundle does not end with the ephemeral CA certificate")
	}
}

func TestWriteCombinedCABundleWithPermsRefusesSymlinks(t *testing.T) {
	ca := newTestEphemeralCA(t, EphemeralCAOptions{})
	const original = "original contents"
	for _, name := range []string{"existing target", "missing target"} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			target := filepath.Join(dir, "target.pem")
			dst := filepath.Join(dir, "bundle.pem")
			if name == "existing target" {
				if err := os.WriteFile(target, []byte(original), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			if err := os.Symlink(target, dst); err != nil {
				t.Fatal(err)
			}
			if err := ca.WriteCombinedCABundleWithPerms(dst, 0o700, 0o640, -1); err == nil || !strings.Contains(err.Error(), "symlink") {
				t.Errorf("writing to symlink returned %v, want symlink refusal", err)
			}
			if got, err := os.Readlink(dst); err != nil || got != target {
				t.Errorf("destination symlink changed: target %q, error %v", got, err)
			}
			raw, err := os.ReadFile(target)
			if name == "existing target" && (err != nil || string(raw) != original) {
				t.Errorf("symlink target changed: contents %q, error %v", raw, err)
			}
			if name == "missing target" && !os.IsNotExist(err) {
				t.Errorf("reading dangling symlink target returned %v, want missing file", err)
			}
		})
	}
}

func TestWriteCombinedCABundleWithPermsCleansUpAfterRenameFailure(t *testing.T) {
	ca := newTestEphemeralCA(t, EphemeralCAOptions{})
	dir := t.TempDir()
	dst := filepath.Join(dir, "bundle.pem")
	if err := os.Mkdir(dst, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := ca.WriteCombinedCABundleWithPerms(dst, 0o700, 0o640, -1); err == nil {
		t.Fatal("replacing a directory succeeded")
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 || entries[0].Name() != filepath.Base(dst) || !entries[0].IsDir() {
		t.Errorf("destination directory contents changed after failed write: %v", entries)
	}
}
