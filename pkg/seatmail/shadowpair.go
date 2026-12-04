package seatmail

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
	"time"
)

// ShadowPair binds an ephemeral parent lead and shadow child worker running
// inside the same OS UID using two freshly generated in-RAM Ed25519 keypairs.
type ShadowPair struct {
	ParentID   string
	ChildID    string
	ParentPub  ed25519.PublicKey
	ParentPriv ed25519.PrivateKey
	ChildPub   ed25519.PublicKey
	ChildPriv  ed25519.PrivateKey
}

// NewShadowPair mints fresh ephemeral Ed25519 parent/child keypairs strictly
// in RAM (zero disk persistence, dies when the shadow worker exits).
func NewShadowPair(parentID, childID string) (*ShadowPair, error) {
	parentID = strings.TrimSpace(parentID)
	childID = strings.TrimSpace(childID)
	if parentID == "" || childID == "" || parentID == childID {
		return nil, errors.New("seatmail: shadow-pair requires distinct non-empty parent and child IDs")
	}
	pPub, pPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	cPub, cPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	return &ShadowPair{
		ParentID:   parentID,
		ChildID:    childID,
		ParentPub:  pPub,
		ParentPriv: pPriv,
		ChildPub:   cPub,
		ChildPriv:  cPriv,
	}, nil
}

// SignWithEd25519 creates a canonical signed seatmail Message using priv.
// If cipher is nil, NoneCipher ("none") is used.
func SignWithEd25519(ctx context.Context, from string, peer PeerEndpoint, op string, plaintext []byte, ttl time.Duration, now time.Time, priv ed25519.PrivateKey, authScheme string, cipher CipherPlugin) (Message, error) {
	if len(priv) != ed25519.PrivateKeySize {
		return Message{}, errors.New("seatmail: invalid ed25519 signing key")
	}
	if ttl <= 0 {
		ttl = 5 * time.Minute
	}
	if ttl > MaxEnvelopeTTL {
		return Message{}, ErrEnvelopeTTLExceeded
	}
	if authScheme == "" {
		authScheme = AuthSchemeShadowPair
	}
	if cipher == nil {
		cipher = NoneCipher{}
	}
	wireBody, err := cipher.Encrypt(ctx, peer, plaintext)
	if err != nil {
		return Message{}, err
	}
	nonce, err := NewNonce()
	if err != nil {
		return Message{}, err
	}
	iat := now.UTC().Unix()
	exp := now.UTC().Add(ttl).Unix()
	env := Envelope{
		From:       from,
		To:         peer.SeatID,
		Op:         op,
		Nonce:      nonce,
		Iat:        iat,
		Exp:        exp,
		BodySHA256: BodyDigestHex(wireBody),
		AuthScheme: authScheme,
		Cipher:     cipher.Name(),
	}
	sig := ed25519.Sign(priv, CanonicalSignBytes(env))
	env.Proof = base64.RawURLEncoding.EncodeToString(sig)
	return Message{
		Envelope: env,
		Cipher:   env.Cipher,
		Body:     wireBody,
	}, nil
}

// VerifyWithEd25519 enforces recipient binding, envelope time/digest validity,
// Ed25519 signature authenticity against expectedSenderPub, replay protection,
// and optional CipherPlugin decryption.
func VerifyWithEd25519(ctx context.Context, msg Message, expectedRecipient string, sender PeerEndpoint, now time.Time, replay *ReplayCache, cipher CipherPlugin) ([]byte, error) {
	if replay == nil {
		return nil, ErrReplayCacheRequired
	}
	if msg.Envelope.From != sender.SeatID {
		return nil, ErrSenderMismatch
	}
	if strings.TrimSpace(expectedRecipient) != "" && msg.Envelope.To != expectedRecipient {
		return nil, fmt.Errorf("%w: got %q want %q", ErrRecipientMismatch, msg.Envelope.To, expectedRecipient)
	}
	if err := ValidateEnvelope(msg.Envelope, msg.Body, now, DefaultMaxClockSkew); err != nil {
		return nil, err
	}
	if len(sender.PublicKey) != ed25519.PublicKeySize {
		return nil, ErrInvalidSignature
	}
	sig, err := base64.RawURLEncoding.DecodeString(msg.Envelope.Proof)
	if err != nil || len(sig) != ed25519.SignatureSize {
		return nil, ErrInvalidSignature
	}
	if !ed25519.Verify(sender.PublicKey, CanonicalSignBytes(msg.Envelope), sig) {
		return nil, ErrInvalidSignature
	}
	if cipher == nil {
		cipher = NoneCipher{}
	}
	if msg.Cipher != msg.Envelope.Cipher || msg.Cipher != cipher.Name() {
		return nil, ErrCipherMismatch
	}
	retainUntil := msg.Envelope.Exp + int64(DefaultMaxClockSkew/time.Second)
	if err := replay.CheckAndRecord(msg.Envelope.From, msg.Envelope.Nonce, retainUntil, now); err != nil {
		return nil, err
	}
	return cipher.Decrypt(ctx, sender, msg.Body)
}

// SignFromParent signs a parent -> child shadow-pair Message.
func (sp *ShadowPair) SignFromParent(ctx context.Context, op string, body []byte, ttl time.Duration, now time.Time, cipher CipherPlugin) (Message, error) {
	return SignWithEd25519(ctx, sp.ParentID, PeerEndpoint{SeatID: sp.ChildID, PublicKey: sp.ChildPub}, op, body, ttl, now, sp.ParentPriv, AuthSchemeShadowPair, cipher)
}

// SignFromChild signs a child -> parent shadow-pair Message.
func (sp *ShadowPair) SignFromChild(ctx context.Context, op string, body []byte, ttl time.Duration, now time.Time, cipher CipherPlugin) (Message, error) {
	return SignWithEd25519(ctx, sp.ChildID, PeerEndpoint{SeatID: sp.ParentID, PublicKey: sp.ParentPub}, op, body, ttl, now, sp.ChildPriv, AuthSchemeShadowPair, cipher)
}

// VerifyAsChild verifies a parent -> child shadow-pair Message.
func (sp *ShadowPair) VerifyAsChild(ctx context.Context, msg Message, now time.Time, replay *ReplayCache, cipher CipherPlugin) ([]byte, error) {
	if msg.Envelope.From != sp.ParentID || msg.Envelope.AuthScheme != AuthSchemeShadowPair {
		return nil, ErrInvalidSignature
	}
	return VerifyWithEd25519(ctx, msg, sp.ChildID, PeerEndpoint{SeatID: sp.ParentID, PublicKey: sp.ParentPub}, now, replay, cipher)
}

// VerifyAsParent verifies a child -> parent shadow-pair Message.
func (sp *ShadowPair) VerifyAsParent(ctx context.Context, msg Message, now time.Time, replay *ReplayCache, cipher CipherPlugin) ([]byte, error) {
	if msg.Envelope.From != sp.ChildID || msg.Envelope.AuthScheme != AuthSchemeShadowPair {
		return nil, ErrInvalidSignature
	}
	return VerifyWithEd25519(ctx, msg, sp.ParentID, PeerEndpoint{SeatID: sp.ChildID, PublicKey: sp.ChildPub}, now, replay, cipher)
}
