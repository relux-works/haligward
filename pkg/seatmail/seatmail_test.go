package seatmail

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"
)

type xorTestCipher struct{ mask byte }

func (x xorTestCipher) Name() string { return "xor-test-e2ee" }
func (x xorTestCipher) Encrypt(_ context.Context, _ PeerEndpoint, in []byte) ([]byte, error) {
	out := make([]byte, len(in))
	for i, b := range in {
		out[i] = b ^ x.mask
	}
	return out, nil
}
func (x xorTestCipher) Decrypt(ctx context.Context, p PeerEndpoint, in []byte) ([]byte, error) {
	return x.Encrypt(ctx, p, in)
}

func TestShadowPairSignVerifyTamperReplayExpiryAndForgery(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 2, 18, 0, 0, 0, time.UTC)
	sp, err := NewShadowPair("haligward-lead", "haligward-lead-worker-1")
	if err != nil {
		t.Fatal(err)
	}
	replay := NewReplayCache(64)

	// 1. Parent -> child happy path (default NoneCipher).
	msg, err := sp.SignFromParent(ctx, "task.assign", []byte(`{"slice":"proxy"}`), 5*time.Minute, now, nil)
	if err != nil {
		t.Fatalf("SignFromParent: %v", err)
	}
	plain, err := sp.VerifyAsChild(ctx, msg, now.Add(10*time.Second), replay, nil)
	if err != nil || string(plain) != `{"slice":"proxy"}` {
		t.Fatalf("VerifyAsChild: plain=%q err=%v", string(plain), err)
	}

	// 2. Replaying the exact same message MUST fail with ErrNonceReplayed!
	if _, err := sp.VerifyAsChild(ctx, msg, now.Add(11*time.Second), replay, nil); !errors.Is(err, ErrNonceReplayed) {
		t.Fatalf("expected ErrNonceReplayed, got %v", err)
	}

	// 3. Tampered body MUST fail with ErrBodySHA256Mismatch!
	tamperedBody := msg
	tamperedBody.Body = []byte(`{"slice":"evil"}`)
	if _, err := sp.VerifyAsChild(ctx, tamperedBody, now.Add(12*time.Second), NewReplayCache(16), nil); !errors.Is(err, ErrBodySHA256Mismatch) {
		t.Fatalf("expected ErrBodySHA256Mismatch, got %v", err)
	}

	// 4. Tampered envelope header MUST fail with ErrInvalidSignature!
	tamperedOp := msg
	tamperedOp.Envelope.Op = "task.escalate"
	if _, err := sp.VerifyAsChild(ctx, tamperedOp, now.Add(12*time.Second), NewReplayCache(16), nil); !errors.Is(err, ErrInvalidSignature) {
		t.Fatalf("expected ErrInvalidSignature for tampered op, got %v", err)
	}

	// 5. Expired envelope MUST fail with ErrEnvelopeExpired!
	if _, err := sp.VerifyAsChild(ctx, msg, now.Add(10*time.Minute), NewReplayCache(16), nil); !errors.Is(err, ErrEnvelopeExpired) {
		t.Fatalf("expected ErrEnvelopeExpired, got %v", err)
	}

	// 6. Foreign Ed25519 key forgery MUST fail with ErrInvalidSignature!
	_, evilPriv, _ := ed25519.GenerateKey(rand.Reader)
	forged, err := SignWithEd25519(ctx, sp.ParentID, PeerEndpoint{SeatID: sp.ChildID, PublicKey: sp.ChildPub}, "task.assign", []byte("forged"), 5*time.Minute, now, evilPriv, AuthSchemeShadowPair, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := sp.VerifyAsChild(ctx, forged, now, NewReplayCache(16), nil); !errors.Is(err, ErrInvalidSignature) {
		t.Fatalf("expected ErrInvalidSignature for forged signer, got %v", err)
	}

	// 7. Child -> parent round-trip with pluggable E2EE CipherPlugin!
	e2ee := xorTestCipher{mask: 0x5A}
	replyMsg, err := sp.SignFromChild(ctx, "task.done", []byte("secret-diff-summary"), 5*time.Minute, now, e2ee)
	if err != nil {
		t.Fatalf("SignFromChild: %v", err)
	}
	if bytes.Contains(replyMsg.Body, []byte("secret-diff-summary")) {
		t.Fatal("expected encrypted wire body under CipherPlugin")
	}
	gotReply, err := sp.VerifyAsParent(ctx, replyMsg, now, replay, e2ee)
	if err != nil || string(gotReply) != "secret-diff-summary" {
		t.Fatalf("VerifyAsParent E2EE: got=%q err=%v", string(gotReply), err)
	}
}

func TestSanctuaryIPCTransportAndRouter(t *testing.T) {
	sockDir, err := os.MkdirTemp("/tmp", "seatmail-ipc-*")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(sockDir)
	sockPath := filepath.Join(sockDir, "host.sock")

	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	receivedCh := make(chan Message, 1)
	go func() {
		conn, aerr := ln.Accept()
		if aerr != nil {
			return
		}
		defer conn.Close()
		line, rerr := bufio.NewReader(conn).ReadBytes('\n')
		if rerr != nil {
			return
		}
		var req struct {
			Op        string `json:"op"`
			Execution string `json:"execution"`
			Notice    struct {
				ID        string `json:"id"`
				Reference string `json:"reference"`
				Prompt    string `json:"prompt"`
			} `json:"notice"`
		}
		if json.Unmarshal(line, &req) == nil && req.Op == "enqueue" {
			var m Message
			if json.Unmarshal([]byte(req.Notice.Prompt), &m) == nil {
				receivedCh <- m
			}
			_, _ = conn.Write([]byte(`{"code":"ok"}` + "\n"))
		}
	}()

	now := time.Date(2026, 12, 2, 18, 0, 0, 0, time.UTC)
	sp, err := NewShadowPair("haligward-lead", "worker-1")
	if err != nil {
		t.Fatal(err)
	}
	res := NewStaticResolver()
	res.Register(PeerEndpoint{
		SeatID:     "worker-1",
		PublicKey:  sp.ChildPub,
		Transports: map[string]string{"sanctuary-ipc": sockPath},
	})
	router := &Router{
		Resolver:   res,
		Transports: []Transport{NewSanctuaryIPCTransport(3 * time.Second)},
	}

	msg, err := sp.SignFromParent(context.Background(), "handoff.slice", []byte(`{"ok":true}`), 5*time.Minute, now, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := router.Send(context.Background(), msg); err != nil {
		t.Fatalf("Router.Send via sanctuary-ipc failed: %v", err)
	}

	select {
	case got := <-receivedCh:
		plain, verr := sp.VerifyAsChild(context.Background(), got, now, NewReplayCache(16), nil)
		if verr != nil || string(plain) != `{"ok":true}` {
			t.Fatalf("received message failed verification: plain=%q err=%v", string(plain), verr)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for sanctuary-ipc delivery")
	}
}
