package seatmail

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"sync"
	"testing"
	"time"
)

func TestVerificationSecurityBindings(t *testing.T) {
	ctx := context.Background()
	now := time.Unix(1800000000, 0)
	sp, err := NewShadowPair("parent", "child")
	if err != nil {
		t.Fatal(err)
	}
	msg, err := sp.SignFromParent(ctx, "assign", []byte("payload"), time.Minute, now, nil)
	if err != nil {
		t.Fatal(err)
	}
	sender := PeerEndpoint{SeatID: sp.ParentID, PublicKey: sp.ParentPub}
	tests := []struct {
		name   string
		mutate func(*Message)
		sender PeerEndpoint
		cache  *ReplayCache
		cipher CipherPlugin
		want   error
	}{
		{name: "valid", sender: sender, cache: NewReplayCache(1)},
		{name: "nil_cache", sender: sender, want: ErrReplayCacheRequired},
		{name: "sender_identity", sender: PeerEndpoint{SeatID: "impostor", PublicKey: sp.ParentPub}, cache: NewReplayCache(1), want: ErrSenderMismatch},
		{name: "cipher_metadata", sender: sender, cache: NewReplayCache(1), mutate: func(m *Message) { m.Cipher = "xor-test-e2ee" }, want: ErrCipherMismatch},
		{name: "signed_cipher", sender: sender, cache: NewReplayCache(1), mutate: func(m *Message) { m.Cipher = "xor-test-e2ee"; m.Envelope.Cipher = m.Cipher }, cipher: xorTestCipher{mask: 1}, want: ErrInvalidSignature},
		{name: "missing_signed_cipher", sender: sender, cache: NewReplayCache(1), mutate: func(m *Message) { m.Envelope.Cipher = "" }, want: ErrInvalidEnvelope},
		{name: "wrong_plugin", sender: sender, cache: NewReplayCache(1), cipher: xorTestCipher{mask: 1}, want: ErrCipherMismatch},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			candidate := msg
			if tc.mutate != nil {
				tc.mutate(&candidate)
			}
			plain, err := VerifyWithEd25519(ctx, candidate, sp.ChildID, tc.sender, now, tc.cache, tc.cipher)
			if !errors.Is(err, tc.want) {
				t.Fatalf("got %v, want %v", err, tc.want)
			}
			if err == nil && string(plain) != "payload" {
				t.Fatalf("plaintext=%q", plain)
			}
		})
	}
	// Even a valid signature for a different claimed From cannot authenticate as sender.
	forged, err := SignWithEd25519(ctx, "impostor", PeerEndpoint{SeatID: sp.ChildID}, "assign", nil, time.Minute, now, sp.ParentPriv, AuthSchemeShadowPair, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = VerifyWithEd25519(ctx, forged, sp.ChildID, sender, now, NewReplayCache(1), nil); !errors.Is(err, ErrSenderMismatch) {
		t.Fatalf("claimed sender accepted: %v", err)
	}
	var cache *ReplayCache
	if err := cache.CheckAndRecord("parent", "nonce", now.Unix()+1, now); !errors.Is(err, ErrReplayCacheRequired) {
		t.Fatal(err)
	}
}

func TestEnvelopeTTLBound(t *testing.T) {
	ctx := context.Background()
	now := time.Unix(1800000000, 0)
	sp, err := NewShadowPair("parent", "child")
	if err != nil {
		t.Fatal(err)
	}
	for _, ttl := range []time.Duration{0, time.Minute, MaxEnvelopeTTL, MaxEnvelopeTTL + time.Second, time.Duration(1<<63 - 1)} {
		t.Run(ttl.String(), func(t *testing.T) {
			msg, err := sp.SignFromParent(ctx, "assign", nil, ttl, now, nil)
			if ttl > MaxEnvelopeTTL {
				if !errors.Is(err, ErrEnvelopeTTLExceeded) {
					t.Fatalf("overlong TTL: %v", err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if _, err := sp.VerifyAsChild(ctx, msg, now, NewReplayCache(1), nil); err != nil {
				t.Fatal(err)
			}
			// A malicious signer must also be refused by the receiver.
			msg.Envelope.Exp = msg.Envelope.Iat + int64(MaxEnvelopeTTL/time.Second) + 1
			msg.Envelope.Proof = base64.RawURLEncoding.EncodeToString(ed25519.Sign(sp.ParentPriv, CanonicalSignBytes(msg.Envelope)))
			if _, err := sp.VerifyAsChild(ctx, msg, now, NewReplayCache(1), nil); !errors.Is(err, ErrEnvelopeTTLExceeded) {
				t.Fatalf("receiver accepted overlong TTL: %v", err)
			}
		})
	}
}

func TestReplayThroughEntireSkewHorizon(t *testing.T) {
	ctx := context.Background()
	now := time.Unix(1800000000, 0)
	sp, err := NewShadowPair("parent", "child")
	if err != nil {
		t.Fatal(err)
	}
	msg, err := sp.SignFromParent(ctx, "assign", nil, time.Minute, now, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, offset := range []time.Duration{0, time.Second, DefaultMaxClockSkew - time.Second, DefaultMaxClockSkew} {
		t.Run(offset.String(), func(t *testing.T) {
			at := time.Unix(msg.Envelope.Exp, 0).Add(offset)
			if _, err := sp.VerifyAsChild(ctx, msg, at, NewReplayCache(1), nil); err != nil {
				t.Fatalf("first acceptance within skew: %v", err)
			}
			cache := NewReplayCache(1)
			if _, err := sp.VerifyAsChild(ctx, msg, now, cache, nil); err != nil {
				t.Fatal(err)
			}
			if _, err := sp.VerifyAsChild(ctx, msg, at, cache, nil); !errors.Is(err, ErrNonceReplayed) {
				t.Fatalf("replay at %v: %v", at, err)
			}
		})
	}
	if _, err := sp.VerifyAsChild(ctx, msg, time.Unix(msg.Envelope.Exp, 0).Add(DefaultMaxClockSkew+time.Second), NewReplayCache(1), nil); !errors.Is(err, ErrEnvelopeExpired) {
		t.Fatalf("past horizon: %v", err)
	}
}

func TestReplayCacheFullPreservesLiveNonces(t *testing.T) {
	ctx := context.Background()
	now := time.Unix(1800000000, 0)
	sp, err := NewShadowPair("parent", "child")
	if err != nil {
		t.Fatal(err)
	}
	sign := func(at time.Time) Message {
		t.Helper()
		m, e := sp.SignFromParent(ctx, "assign", nil, time.Minute, at, nil)
		if e != nil {
			t.Fatal(e)
		}
		return m
	}
	first, second := sign(now), sign(now)
	cache := NewReplayCache(1)
	verify := func(m Message, at time.Time, want error) {
		t.Helper()
		_, err := sp.VerifyAsChild(ctx, m, at, cache, nil)
		if !errors.Is(err, want) {
			t.Fatalf("got %v, want %v", err, want)
		}
	}
	verify(first, now, nil)
	verify(second, now, ErrReplayCacheFull)
	verify(first, now, ErrNonceReplayed)
	end := time.Unix(first.Envelope.Exp, 0).Add(DefaultMaxClockSkew)
	verify(second, end, ErrReplayCacheFull)
	verify(first, end, ErrNonceReplayed)
	later := end.Add(time.Second)
	verify(sign(later), later, nil) // Expired records are pruned, freeing capacity.
}

func TestConcurrentReplayAcceptance(t *testing.T) {
	ctx := context.Background()
	now := time.Unix(1800000000, 0)
	sp, err := NewShadowPair("parent", "child")
	if err != nil {
		t.Fatal(err)
	}
	msg, err := sp.SignFromParent(ctx, "assign", nil, time.Minute, now, nil)
	if err != nil {
		t.Fatal(err)
	}
	cache := NewReplayCache(1)
	results := make(chan error, 32)
	var wg sync.WaitGroup
	for i := 0; i < cap(results); i++ {
		wg.Add(1)
		go func() { defer wg.Done(); _, err := sp.VerifyAsChild(ctx, msg, now, cache, nil); results <- err }()
	}
	wg.Wait()
	close(results)
	accepted := 0
	for err := range results {
		if err == nil {
			accepted++
		} else if !errors.Is(err, ErrNonceReplayed) {
			t.Fatal(err)
		}
	}
	if accepted != 1 {
		t.Fatalf("accepted %d copies", accepted)
	}
}
