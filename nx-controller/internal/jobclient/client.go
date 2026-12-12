// Package jobclient talks to the queue over the private service WireGuard link.
package jobclient

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"math"
	"mime"
	"net"
	"net/http"
	"net/netip"
	"time"

	"nx-controller/internal/jobapi/protocol"
	"nx-controller/internal/regprotocol"
	"nx-controller/internal/wgconfig"
)

var (
	ErrNoJob            = errors.New("no WireGuard job is available")
	ErrRollbackRequired = errors.New("the controller requires WireGuard rollback")
	ErrJobChanged       = errors.New("the controller no longer recognizes this WireGuard job state")
	ErrUnavailable      = errors.New("the WireGuard job API is unavailable")
	ErrInvalidReply     = errors.New("the WireGuard job API returned an invalid reply")
	errInvalidRequest   = errors.New("invalid WireGuard job request")
)

const (
	maxReplyBytes = 4096
	maxLeaseMS    = 180000
	challengeGap  = 250 * time.Millisecond
)

type Payload struct {
	Endpoint        string `json:"endpoint"`
	ServerPublicKey string `json:"server_public_key"`
}

type Delivery struct {
	JobID            string     `json:"job_id"`
	Attempt          string     `json:"attempt"`
	MAC              string     `json:"mac"`
	State            string     `json:"state"`
	ExpectedVersion  int        `json:"expected_version"`
	CandidateVersion int        `json:"candidate_version"`
	RollbackAt       *time.Time `json:"rollback_at"`
	RemainingMS      *int64     `json:"remaining_ms"`
	Payload          *Payload   `json:"payload"`
}

type Client struct {
	origin        string
	mac           string
	public        string
	private       *ecdh.PrivateKey
	http          *http.Client
	gate          chan struct{}
	nextChallenge time.Time
}

// New requires an explicit CA for the fixed service address and an assigned
// client address for the outgoing socket. The socket must use nxsvc.
func New(source netip.Addr, port uint16, ca []byte, mac string, private *ecdh.PrivateKey) (*Client, error) {
	canonical, err := regprotocol.CanonicalMAC(mac)
	if !wgconfig.IsClientAddress(source) || port == 0 || err != nil || private == nil || private.Curve() != ecdh.X25519() {
		return nil, errors.New("invalid WireGuard job client identity or address")
	}
	roots := x509.NewCertPool()
	if len(ca) == 0 || !roots.AppendCertsFromPEM(ca) {
		return nil, errors.New("missing or invalid WireGuard job CA")
	}
	serviceIP := netip.MustParsePrefix(wgconfig.ServerAddress).Addr()
	authority := netip.AddrPortFrom(serviceIP, port).String()
	dialer := net.Dialer{Timeout: 4 * time.Second, LocalAddr: &net.TCPAddr{IP: source.AsSlice()}, Control: bindService}
	return &Client{
		origin:  "https://" + authority,
		mac:     canonical,
		public:  base64.StdEncoding.EncodeToString(private.PublicKey().Bytes()),
		private: private,
		gate:    make(chan struct{}, 1),
		http: &http.Client{
			Transport: &http.Transport{
				DialContext: func(ctx context.Context, _, addr string) (net.Conn, error) {
					if addr != authority {
						return nil, ErrUnavailable
					}
					return dialer.DialContext(ctx, "tcp4", addr)
				},
				TLSClientConfig:        &tls.Config{RootCAs: roots, ServerName: serviceIP.String(), MinVersion: tls.VersionTLS12},
				TLSHandshakeTimeout:    4 * time.Second,
				ResponseHeaderTimeout:  5 * time.Second,
				MaxResponseHeaderBytes: 16 * 1024,
				DisableCompression:     true,
				DisableKeepAlives:      true,
			},
			Timeout:       6 * time.Second,
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
	}, nil
}

// Close releases any idle HTTP connections.
func (c *Client) Close() { c.http.CloseIdleConnections() }

func (c *Client) Claim(ctx context.Context) (Delivery, error) {
	var result Delivery
	if err := c.action(ctx, protocol.ChallengeRequest{Operation: protocol.Claim}, &result); err != nil {
		return Delivery{}, err
	}
	if !c.validDelivery(result) {
		return Delivery{}, ErrInvalidReply
	}
	return result, nil
}

// IssueLuCI submits a certificate signing request over the authenticated service link.
func (c *Client) IssueLuCI(ctx context.Context, csrPEM string) (string, error) {
	var result protocol.LuCICertificateResponse
	request := protocol.ChallengeRequest{Operation: protocol.IssueLuCI, CSRPEM: csrPEM}
	if err := c.action(ctx, request, &result); err != nil {
		return "", err
	}
	if result.CertificatePEM == "" {
		return "", ErrInvalidReply
	}
	return result.CertificatePEM, nil
}

func (c *Client) validDelivery(d Delivery) bool {
	identity := protocol.ChallengeRequest{
		MAC: d.MAC, Operation: protocol.Permit, JobID: d.JobID, Attempt: d.Attempt,
	}
	if d.MAC != c.mac || !identity.Valid() || d.ExpectedVersion < 1 ||
		d.ExpectedVersion == math.MaxInt || d.CandidateVersion != d.ExpectedVersion+1 ||
		d.RollbackAt == nil || d.RollbackAt.IsZero() || d.RemainingMS == nil ||
		*d.RemainingMS < 0 || *d.RemainingMS > maxLeaseMS {
		return false
	}
	switch d.State {
	case "issued":
		if d.Payload == nil || d.Payload.ServerPublicKey == c.public {
			return false
		}
		_, endpointErr := wgconfig.ParseEndpoint(d.Payload.Endpoint)
		public, keyErr := regprotocol.ParsePublicKey(d.Payload.ServerPublicKey)
		return endpointErr == nil && keyErr == nil && !bytes.Equal(public.Bytes(), make([]byte, 32))
	case "commit_offered", "rollback_due":
		return d.Payload == nil
	default:
		return false
	}
}

func (c *Client) Permit(ctx context.Context, jobID, attempt string) error {
	return c.receipt(ctx, protocol.Permit, "commit_offered", jobID, attempt)
}

func (c *Client) Final(ctx context.Context, jobID, attempt string, confirmed bool) error {
	operation := protocol.RolledBack
	if confirmed {
		operation = protocol.Confirmed
	}
	return c.receipt(ctx, operation, operation, jobID, attempt)
}

func (c *Client) receipt(ctx context.Context, operation, state, jobID, attempt string) error {
	var result struct {
		MAC             string     `json:"mac"`
		State           string     `json:"state"`
		ExpectedVersion int        `json:"expected_version"`
		RollbackAt      *time.Time `json:"rollback_at"`
		JobID           *string    `json:"job_id"`
		Attempt         *string    `json:"attempt"`
	}
	request := protocol.ChallengeRequest{Operation: operation, JobID: jobID, Attempt: attempt}
	if err := c.action(ctx, request, &result); err != nil {
		return err
	}
	// Older controllers return just the target; the authenticated HTTPS
	// request already binds its outcome to this job and attempt.
	if result.MAC != c.mac || result.State != state || result.ExpectedVersion < 1 ||
		result.RollbackAt == nil || result.RollbackAt.IsZero() ||
		(result.JobID != nil && *result.JobID != jobID) || (result.Attempt != nil && *result.Attempt != attempt) {
		return ErrInvalidReply
	}
	return nil
}

func (c *Client) action(ctx context.Context, request protocol.ChallengeRequest, result any) error {
	request.MAC, request.PublicKey = c.mac, c.public
	if !request.Valid() {
		return errInvalidRequest
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	// A second challenge replaces the first one for the same device.
	select {
	case c.gate <- struct{}{}:
		defer func() { <-c.gate }()
	case <-ctx.Done():
		return ctx.Err()
	}
	if delay := time.Until(c.nextChallenge); delay > 0 {
		timer := time.NewTimer(delay)
		defer timer.Stop()
		select {
		case <-timer.C:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	var challenge protocol.Challenge
	err := c.post(ctx, protocol.ChallengePath, request, http.StatusCreated, false, &challenge)
	c.nextChallenge = time.Now().Add(challengeGap)
	if err != nil {
		return err
	}
	server, err := regprotocol.ParsePublicKey(challenge.ServerKey)
	if err != nil {
		return ErrInvalidReply
	}
	proof, err := protocol.Proof(c.private, server, request, challenge)
	if err != nil {
		return ErrInvalidReply
	}
	defer clear(proof[:])
	return c.post(ctx, protocol.ActionPath,
		protocol.ActionRequest{ChallengeID: challenge.ID, Proof: protocol.EncodeProof(proof)},
		http.StatusOK, request.Operation == protocol.Claim, result)
}

func (c *Client) post(ctx context.Context, path string, request any, success int, idleAllowed bool, result any) error {
	body, err := json.Marshal(request)
	if err != nil {
		return errInvalidRequest
	}
	defer clear(body)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.origin+path, bytes.NewReader(body))
	if err != nil {
		return errInvalidRequest
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Content-Type", "application/json")
	response, err := c.http.Do(req)
	if err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return ErrUnavailable
	}
	defer response.Body.Close()
	if idleAllowed && response.StatusCode == http.StatusNoContent {
		return ErrNoJob
	}
	switch response.StatusCode {
	case success:
		return decodeReply(response, result)
	case http.StatusConflict:
		var failure regprotocol.Failure
		if err := decodeReply(response, &failure); err != nil {
			return err
		}
		switch failure.Error {
		case "rollback_required":
			return ErrRollbackRequired
		case "job_changed":
			return ErrJobChanged
		default:
			return ErrInvalidReply
		}
	default:
		return ErrUnavailable
	}
}

func decodeReply(response *http.Response, dest any) error {
	mediaType, _, err := mime.ParseMediaType(response.Header.Get("Content-Type"))
	if err != nil || mediaType != "application/json" {
		return ErrInvalidReply
	}
	body, err := io.ReadAll(io.LimitReader(response.Body, maxReplyBytes+1))
	if err != nil || len(body) > maxReplyBytes || json.Unmarshal(body, dest) != nil {
		return ErrInvalidReply
	}
	return nil
}
