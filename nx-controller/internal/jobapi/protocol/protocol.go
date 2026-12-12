// Package protocol defines the service WireGuard job proof and wire messages.
package protocol

import (
	"crypto/ecdh"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"io"
	"regexp"

	"nx-controller/internal/regprotocol"
)

const (
	ChallengePath = "/api/v1/jobs/challenge"
	ActionPath    = "/api/v1/jobs/action"
	Claim         = "claim"
	Permit        = "permit"
	Confirmed     = "confirmed"
	RolledBack    = "rolled_back"
	IssueLuCI     = "issue_luci"

	maxLuCICSRSize = 1500
)

var (
	jobID   = regexp.MustCompile(`^[A-Za-z0-9._-]{1,64}$`)
	attempt = regexp.MustCompile(`^[a-f0-9]{32}$`)
)

type ChallengeRequest struct {
	MAC       string `json:"mac"`
	PublicKey string `json:"public_key"`
	Operation string `json:"operation"`
	JobID     string `json:"job_id,omitempty"`
	Attempt   string `json:"attempt,omitempty"`
	CSRPEM    string `json:"csr_pem,omitempty"`
}

type Challenge struct {
	ID        string `json:"id"`
	ServerKey string `json:"server_key"`
}

type ActionRequest struct {
	ChallengeID string `json:"challenge_id"`
	Proof       string `json:"proof"`
}

type LuCICertificateResponse struct {
	CertificatePEM string `json:"certificate_pem"`
}

func (request ChallengeRequest) Valid() bool {
	mac, err := regprotocol.CanonicalMAC(request.MAC)
	if err != nil || mac != request.MAC {
		return false
	}
	if request.Operation == IssueLuCI {
		return request.JobID == "" && request.Attempt == "" &&
			len(request.CSRPEM) > 0 && len(request.CSRPEM) <= maxLuCICSRSize
	}
	if request.CSRPEM != "" {
		return false
	}
	switch request.Operation {
	case Claim:
		return request.JobID == "" && request.Attempt == ""
	case Permit, Confirmed, RolledBack:
		return jobID.MatchString(request.JobID) && attempt.MatchString(request.Attempt)
	default:
		return false
	}
}

// Proof binds a fresh X25519 challenge to the device and one specific action.
// The device supplies its private key and the challenge's public key.
// The controller supplies the ephemeral private key and the registered public key.
func Proof(private *ecdh.PrivateKey, peer *ecdh.PublicKey, request ChallengeRequest, challenge Challenge) ([32]byte, error) {
	var proof [32]byte
	nonce, err := regprotocol.DecodeSecret(challenge.ID)
	if err != nil || !request.Valid() {
		return proof, errors.New("invalid WireGuard job proof transcript")
	}
	client, err := regprotocol.ParsePublicKey(request.PublicKey)
	if err != nil {
		return proof, err
	}
	server, err := regprotocol.ParsePublicKey(challenge.ServerKey)
	if err != nil {
		return proof, err
	}
	local := private.PublicKey()
	if !(local.Equal(client) && peer.Equal(server)) && !(local.Equal(server) && peer.Equal(client)) {
		return proof, errors.New("WireGuard job keys do not match the proof transcript")
	}
	shared, err := private.ECDH(peer)
	if err != nil {
		return proof, err
	}
	defer clear(shared)
	mac := hmac.New(sha256.New, shared)
	io.WriteString(mac, "nx-controller/wireguard-job-proof/v1\x00")
	mac.Write(nonce[:])
	mac.Write(server.Bytes())
	mac.Write(client.Bytes())
	for _, field := range []string{request.MAC, request.Operation, request.JobID, request.Attempt} {
		io.WriteString(mac, field)
		mac.Write([]byte{0})
	}
	if request.Operation == IssueLuCI {
		io.WriteString(mac, request.CSRPEM)
	}
	copy(proof[:], mac.Sum(nil))
	return proof, nil
}

func EncodeProof(proof [32]byte) string {
	return base64.RawURLEncoding.EncodeToString(proof[:])
}
