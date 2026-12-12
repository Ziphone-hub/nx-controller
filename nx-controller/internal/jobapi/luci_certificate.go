package jobapi

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"errors"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"time"

	"nx-controller/internal/jobapi/protocol"
)

const (
	luciCertificateLifetime = 90 * 24 * time.Hour
	luciCertificateSpacing  = time.Minute
)

var luciSubjectAltName = asn1.ObjectIdentifier{2, 5, 29, 17}

// LuCIIssuer signs the LuCI TLS leaf of an authenticated WireGuard peer.
type LuCIIssuer struct {
	ca  *x509.Certificate
	key crypto.Signer
}

func NewLuCIIssuer(pair tls.Certificate, now time.Time) (*LuCIIssuer, error) {
	key, ok := pair.PrivateKey.(crypto.Signer)
	if !ok || len(pair.Certificate) != 1 {
		return nil, errors.New("LuCI issuer needs one CA certificate and its private key")
	}
	ca, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil || !ca.BasicConstraintsValid || !ca.IsCA || ca.KeyUsage&x509.KeyUsageCertSign == 0 {
		return nil, errors.New("invalid LuCI issuing CA")
	}
	issuer := &LuCIIssuer{ca: ca, key: key}
	if !issuer.validAt(now) {
		return nil, errors.New("LuCI issuing CA is not valid for the next 24 hours")
	}
	return issuer, nil
}

func (i *LuCIIssuer) validAt(now time.Time) bool {
	return !now.Before(i.ca.NotBefore) && !i.ca.NotAfter.Before(now.Add(24*time.Hour))
}

func luciCSRKey(request string, address netip.Addr) (*ecdsa.PublicKey, error) {
	encoded := []byte(request)
	bad := errors.New("invalid LuCI certificate request")
	if !bytes.HasPrefix(encoded, []byte("-----BEGIN CERTIFICATE REQUEST-----\n")) {
		return nil, bad
	}
	block, rest := pem.Decode(encoded)
	if block == nil || block.Type != "CERTIFICATE REQUEST" || len(block.Headers) != 0 ||
		len(bytes.TrimSpace(rest)) != 0 {
		return nil, bad
	}
	csr, err := x509.ParseCertificateRequest(block.Bytes)
	if err != nil || csr.SignatureAlgorithm != x509.ECDSAWithSHA256 || csr.CheckSignature() != nil {
		return nil, bad
	}
	key, ok := csr.PublicKey.(*ecdsa.PublicKey)
	if !ok || key.Curve != elliptic.P256() || len(csr.Extensions) != 1 ||
		!csr.Extensions[0].Id.Equal(luciSubjectAltName) || !address.Is4() {
		return nil, bad
	}
	// Match the exact single IPv4 GeneralName. x509 ignores some SAN types
	// when it exposes the parsed DNS and IP fields.
	san, err := asn1.Marshal([]asn1.RawValue{{Class: asn1.ClassContextSpecific, Tag: 7, Bytes: address.AsSlice()}})
	if err != nil || !bytes.Equal(csr.Extensions[0].Value, san) {
		return nil, bad
	}
	return key, nil
}

func (i *LuCIIssuer) sign(key *ecdsa.PublicKey, address netip.Addr, now time.Time) (string, error) {
	if !i.validAt(now) {
		return "", errors.New("LuCI issuing CA unavailable")
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return "", err
	}
	serial.Add(serial, big.NewInt(1))
	notBefore, notAfter := now.Add(-5*time.Minute), now.Add(luciCertificateLifetime)
	if i.ca.NotBefore.After(notBefore) {
		notBefore = i.ca.NotBefore
	}
	if i.ca.NotAfter.Before(notAfter) {
		notAfter = i.ca.NotAfter
	}
	template := &x509.Certificate{
		SerialNumber: serial, Subject: pkix.Name{CommonName: "Netis NX31 LuCI"},
		NotBefore: notBefore, NotAfter: notAfter,
		BasicConstraintsValid: true, KeyUsage: x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses: []net.IP{net.IP(address.AsSlice())},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, i.ca, key, i.key)
	if err != nil {
		return "", err
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})), nil
}

func (s *server) issueLuCICertificate(w http.ResponseWriter, r *http.Request, ch pending) {
	err := s.store.CheckApprovedDiscoveryIdentity(r.Context(), ch.request.MAC, ch.request.PublicKey, ch.address.String())
	if err != nil {
		storeError(w, err)
		return
	}
	if s.luciIssuer == nil {
		failure(w, http.StatusServiceUnavailable, "luci_issuer_unavailable")
		return
	}
	key, err := luciCSRKey(ch.request.CSRPEM, ch.address)
	if err != nil {
		failure(w, http.StatusBadRequest, "invalid_luci_csr")
		return
	}
	now := s.now()
	ip := ch.address.As4()
	offset := int(ip[2])*256 + int(ip[3])
	s.mu.Lock()
	if s.luciIssuedAt[offset].Add(luciCertificateSpacing).After(now) {
		s.mu.Unlock()
		failure(w, http.StatusTooManyRequests, "retry_later")
		return
	}
	s.luciIssuedAt[offset] = now
	s.mu.Unlock()
	cert, err := s.luciIssuer.sign(key, ch.address, now)
	if err != nil {
		failure(w, http.StatusServiceUnavailable, "luci_issuer_unavailable")
		return
	}
	if err := s.store.CheckApprovedDiscoveryIdentity(r.Context(), ch.request.MAC, ch.request.PublicKey, ch.address.String()); err != nil {
		storeError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, protocol.LuCICertificateResponse{CertificatePEM: cert})
}
