// Package regprotocol defines the HTTPS registration messages and key proof.
package regprotocol

import (
	"bytes"
	"crypto/ecdh"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"time"
)

const (
	ChallengePath = "/api/v1/register/challenge"
	RegisterPath  = "/api/v1/register"
	StatusPath    = "/api/v1/register/status"

	DiscoveryChallengePath = "/api/v1/discovery/challenge"
	DiscoveryPath          = "/api/v1/discovery"
	DiscoveryStatusPath    = "/api/v1/discovery/status"
)

type ChallengeRequest struct {
	MAC       string `json:"mac"`
	PublicKey string `json:"public_key"`
}

type Challenge struct {
	ID        string `json:"id"`
	ServerKey string `json:"server_key"`
}

type CompleteRequest struct {
	ChallengeID string `json:"challenge_id"`
	Proof       string `json:"proof"`
	PollSecret  string `json:"poll_secret"`
}

type Result struct {
	Status        string     `json:"status"`
	Address       string     `json:"address,omitempty"`
	RequestID     string     `json:"request_id,omitempty"`
	ExpiresAt     *time.Time `json:"expires_at,omitempty"`
	DiscoveryCode string     `json:"verification_code,omitempty"`
}

// DiscoveryVerificationCode identifies the locally generated WireGuard key
// for comparison with the physical device before it is granted access.
func DiscoveryVerificationCode(publicKey string) (string, error) {
	key, err := ParsePublicKey(publicKey)
	if err != nil {
		return "", err
	}
	digest := sha256.Sum256(key.Bytes())
	return fmt.Sprintf("%X", digest[:8]), nil
}

type Failure struct {
	Error string `json:"error"`
}

func CanonicalMAC(value string) (string, error) {
	mac, err := net.ParseMAC(value)
	if err != nil || len(mac) != 6 || mac[0]&1 != 0 || bytes.Equal(mac, make([]byte, 6)) {
		return "", errors.New("invalid MAC address")
	}
	return mac.String(), nil
}

func decode32(encoding *base64.Encoding, value string) ([32]byte, error) {
	decoded, err := encoding.Strict().DecodeString(value)
	if err != nil || len(decoded) != 32 || encoding.EncodeToString(decoded) != value {
		return [32]byte{}, errors.New("invalid encoding for a 32-byte value")
	}
	return [32]byte(decoded), nil
}

func DecodeSecret(value string) ([32]byte, error) {
	return decode32(base64.RawURLEncoding, value)
}

func ParsePublicKey(value string) (*ecdh.PublicKey, error) {
	raw, err := decode32(base64.StdEncoding, value)
	if err != nil {
		return nil, err
	}
	// X25519 accepts alternate representations of field elements. Registration
	// needs a single encoding for each identity, so require a value below 2^255-19.
	if raw[31]&0x80 != 0 || !canonicalFieldElement(raw) {
		return nil, errors.New("noncanonical WireGuard public key")
	}
	return ecdh.X25519().NewPublicKey(raw[:])
}

func canonicalFieldElement(raw [32]byte) bool {
	if raw[31] < 0x7f {
		return true
	}
	for i := 30; i > 0; i-- {
		if raw[i] < 0xff {
			return true
		}
	}
	return raw[0] < 0xed
}

func ParsePrivateKey(value string) (*ecdh.PrivateKey, error) {
	raw, err := decode32(base64.StdEncoding, value)
	if err != nil {
		return nil, err
	}
	if raw == ([32]byte{}) {
		return nil, errors.New("invalid WireGuard private key")
	}
	return ecdh.X25519().NewPrivateKey(raw[:])
}

func Proof(privateKey *ecdh.PrivateKey, peer *ecdh.PublicKey, challenge Challenge, mac, publicKey string) (string, error) {
	mac, err := CanonicalMAC(mac)
	if err != nil {
		return "", err
	}
	id, err := DecodeSecret(challenge.ID)
	if err != nil {
		return "", err
	}
	server, err := ParsePublicKey(challenge.ServerKey)
	if err != nil {
		return "", err
	}
	client, err := ParsePublicKey(publicKey)
	if err != nil {
		return "", err
	}
	shared, err := privateKey.ECDH(peer)
	if err != nil {
		return "", err
	}
	// Each field after the domain separator has a fixed length.
	macProof := hmac.New(sha256.New, shared)
	defer clear(shared)
	macProof.Write([]byte("nx-controller/registration-proof/v1\x00"))
	macProof.Write(id[:])
	macProof.Write(server.Bytes())
	macProof.Write(client.Bytes())
	macProof.Write([]byte(mac))
	return base64.RawURLEncoding.EncodeToString(macProof.Sum(nil)), nil
}

// BindPoll binds the possession proof to the secret that can read its result.
func BindPoll(proof, pollSecret string) (string, error) {
	raw, err := DecodeSecret(proof)
	if err != nil {
		return "", err
	}
	poll, err := DecodeSecret(pollSecret)
	if err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(PollProof(raw, poll)), nil
}

func PollProof(proof, pollSecret [32]byte) []byte {
	bound := hmac.New(sha256.New, proof[:])
	bound.Write([]byte("nx-controller/registration-poll/v1\x00"))
	bound.Write(pollSecret[:])
	return bound.Sum(nil)
}
