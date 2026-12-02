// Package seatmail implements the transport-agnostic signed messaging envelope,
// peer resolver, pluggable transport (including sanctuary-ipc), optional
// CipherPlugin confidentiality layer, and ephemeral parent/child shadow-pair
// Ed25519 authentication for isolated Haligward seats.
package seatmail

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	// AuthSchemeShadowPair identifies ephemeral parent/child Ed25519 signatures
	// binding shadow worker seats inside the parent lead's OS UID.
	AuthSchemeShadowPair = "shadow-pair-ed25519"
	// AuthSchemeSealLink identifies Phase-2 SealLink grant-chained envelopes.
	AuthSchemeSealLink = "seallink-grant/1"

	DefaultMaxClockSkew = 30 * time.Second
	DefaultReplayMax    = 4096
)

var (
	ErrInvalidEnvelope    = errors.New("seatmail: invalid_envelope")
	ErrEnvelopeExpired    = errors.New("seatmail: envelope_expired")
	ErrEnvelopeNotYet     = errors.New("seatmail: envelope_not_yet_valid")
	ErrBodySHA256Mismatch = errors.New("seatmail: body_sha256_mismatch")
	ErrNonceReplayed      = errors.New("seatmail: nonce_replayed")
	ErrInvalidSignature   = errors.New("seatmail: invalid_signature")
	ErrRecipientMismatch  = errors.New("seatmail: recipient_mismatch")
	ErrPeerNotFound       = errors.New("seatmail: peer_not_found")
)

// Envelope is the canonical transport-agnostic signed message header shared
// across sanctuary-ipc, voxloom, matrix, and nostr transports.
type Envelope struct {
	From       string `json:"from"`
	To         string `json:"to"`
	Op         string `json:"op"`
	Nonce      string `json:"nonce"`
	Iat        int64  `json:"iat"`
	Exp        int64  `json:"exp"`
	BodySHA256 string `json:"body_sha256"`
	AuthScheme string `json:"auth_scheme"`
	Proof      string `json:"proof"`
}

// Message bundles a canonical signed Envelope with its body bytes and active
// CipherPlugin identifier ("none" by default).
type Message struct {
	Envelope Envelope `json:"envelope"`
	Cipher   string   `json:"cipher,omitempty"`
	Body     []byte   `json:"body"`
}

// BodyDigestHex returns the lowercase hex SHA-256 digest of body.
func BodyDigestHex(body []byte) string {
	sum := sha256.Sum256(body)
	return hex.EncodeToString(sum[:])
}

// NewNonce generates a 128-bit cryptographically random hex nonce.
func NewNonce() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(b[:]), nil
}

// CanonicalSignBytes produces deterministic, domain-separated bytes signed by
// Proof (excluding Proof itself so verification is unambiguous across JSON
// encoders and transports).
func CanonicalSignBytes(env Envelope) []byte {
	var b strings.Builder
	b.WriteString("seatmail-v1\n")
	b.WriteString(env.From)
	b.WriteByte('\n')
	b.WriteString(env.To)
	b.WriteByte('\n')
	b.WriteString(env.Op)
	b.WriteByte('\n')
	b.WriteString(env.Nonce)
	b.WriteByte('\n')
	b.WriteString(strconv.FormatInt(env.Iat, 10))
	b.WriteByte('\n')
	b.WriteString(strconv.FormatInt(env.Exp, 10))
	b.WriteByte('\n')
	b.WriteString(env.BodySHA256)
	b.WriteByte('\n')
	b.WriteString(env.AuthScheme)
	return []byte(b.String())
}

// ValidateEnvelope checks structural validity, time bounds, and body SHA-256
// integrity before signature verification.
func ValidateEnvelope(env Envelope, body []byte, now time.Time, maxSkew time.Duration) error {
	if strings.TrimSpace(env.From) == "" || strings.TrimSpace(env.To) == "" ||
		strings.TrimSpace(env.Op) == "" || strings.TrimSpace(env.Nonce) == "" ||
		strings.TrimSpace(env.AuthScheme) == "" || strings.TrimSpace(env.Proof) == "" {
		return ErrInvalidEnvelope
	}
	if strings.ContainsAny(env.From+env.To+env.Op+env.Nonce+env.AuthScheme, "\r\n\x00") {
		return ErrInvalidEnvelope
	}
	if env.Iat <= 0 || env.Exp <= env.Iat {
		return ErrInvalidEnvelope
	}
	if maxSkew <= 0 {
		maxSkew = DefaultMaxClockSkew
	}
	nowUnix := now.UTC().Unix()
	skewSec := int64(maxSkew.Seconds())
	if env.Iat > nowUnix+skewSec {
		return ErrEnvelopeNotYet
	}
	if nowUnix > env.Exp+skewSec {
		return ErrEnvelopeExpired
	}
	wantDigest := BodyDigestHex(body)
	if len(env.BodySHA256) != len(wantDigest) || subtle.ConstantTimeCompare([]byte(env.BodySHA256), []byte(wantDigest)) != 1 {
		return ErrBodySHA256Mismatch
	}
	return nil
}

// ReplayCache tracks recently accepted (from, nonce) pairs until their exp
// timestamp to prevent message replay attacks.
type ReplayCache struct {
	mu      sync.Mutex
	maxSize int
	seen    map[string]int64 // key -> exp unix seconds
}

// NewReplayCache creates a bounded ReplayCache.
func NewReplayCache(maxSize int) *ReplayCache {
	if maxSize <= 0 {
		maxSize = DefaultReplayMax
	}
	return &ReplayCache{
		maxSize: maxSize,
		seen:    make(map[string]int64),
	}
}

// CheckAndRecord returns ErrNonceReplayed if (from, nonce) was already accepted;
// otherwise records it until expUnix and prunes expired entries.
func (c *ReplayCache) CheckAndRecord(from, nonce string, expUnix int64, now time.Time) error {
	if c == nil {
		return nil
	}
	nowUnix := now.UTC().Unix()
	key := from + "\x00" + nonce
	c.mu.Lock()
	defer c.mu.Unlock()

	for k, exp := range c.seen {
		if exp < nowUnix {
			delete(c.seen, k)
		}
	}
	if _, exists := c.seen[key]; exists {
		return fmt.Errorf("%w: from=%s nonce=%s", ErrNonceReplayed, from, nonce)
	}
	if len(c.seen) >= c.maxSize {
		// Evict earliest-expiring entry to stay strictly bounded.
		var oldestKey string
		var oldestExp int64 = 1<<62 - 1
		for k, exp := range c.seen {
			if exp < oldestExp {
				oldestExp = exp
				oldestKey = k
			}
		}
		if oldestKey != "" {
			delete(c.seen, oldestKey)
		}
	}
	c.seen[key] = expUnix
	return nil
}
