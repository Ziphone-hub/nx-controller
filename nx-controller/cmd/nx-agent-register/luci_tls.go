package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/asn1"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"flag"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"time"

	"nx-controller/internal/jobclient"
	"nx-controller/internal/wgconfig"
)

const (
	luciDir     = "/etc/nx-luci-tls"
	luciConfig  = "/etc/config/uhttpd"
	luciRenewAt = 14 * 24 * time.Hour
)

func runLuCITLS(ctx context.Context, args []string) error {
	flags := flag.NewFlagSet("luci-tls", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	planPath := flags.String("plan", "", "active WireGuard client plan")
	keyPath := flags.String("key-file", "", "WireGuard private key")
	caPath := flags.String("ca-file", "", "approved job API CA")
	mac := flags.String("mac", "", "registered device WAN MAC")
	public := flags.String("public-key", "", "registered WireGuard public key")
	address := flags.String("address", "", "registered device VPN IPv4")
	if err := flags.Parse(args); err != nil || flags.NArg() != 0 ||
		!filepath.IsAbs(*planPath) || !filepath.IsAbs(*keyPath) || !filepath.IsAbs(*caPath) {
		return errors.New(usage)
	}
	source, err := netip.ParseAddr(*address)
	if err != nil || !wgconfig.IsClientAddress(source) {
		return errors.New("invalid registered VPN address for LuCI")
	}
	state, err := readLuCIFile(*planPath, 64*1024)
	if err != nil || state.Mode != 0600 {
		return errors.New("LuCI provisioning requires an active WireGuard plan")
	}
	plan, err := wgconfig.ReadPlan(bytes.NewReader(state.Data))
	if err != nil || plan.Role != wgconfig.Client ||
		plan.Address != netip.PrefixFrom(source, 32).String() || !wgconfig.IsJobPort(plan.JobPort) {
		return errors.New("active WireGuard plan does not match the LuCI registration")
	}
	key, err := readWireGuardKey(*keyPath)
	if err != nil || base64.StdEncoding.EncodeToString(key.PublicKey().Bytes()) != *public {
		return errors.New("WireGuard key does not match the LuCI registration")
	}
	ca, err := readLuCIFile(*caPath, 32*1024)
	roots := x509.NewCertPool()
	if err != nil || (ca.Mode != 0600 && ca.Mode != 0644) || !roots.AppendCertsFromPEM(ca.Data) {
		return errors.New("missing or invalid CA for LuCI provisioning")
	}
	client, err := jobclient.New(source, plan.JobPort, ca.Data, *mac, key)
	if err != nil {
		return err
	}
	defer client.Close()
	device := luciTLSDevice{
		dir: luciDir, config: luciConfig, command: runLuCICommand,
		probe: probeLuCICertificate, issue: client.IssueLuCI,
	}
	return device.ensure(ctx, source, roots, time.Now())
}

func newLuCICredential(ctx context.Context, source netip.Addr, roots *x509.CertPool, now time.Time,
	previousKey *ecdsa.PrivateKey, issue func(context.Context, string) (string, error)) ([]byte, []byte, error) {
	key := previousKey
	if key == nil {
		var err error
		key, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			return nil, nil, err
		}
	}
	csrDER, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		IPAddresses: []net.IP{source.AsSlice()},
	}, key)
	if err != nil {
		return nil, nil, err
	}
	csr := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csrDER})
	reply, err := issue(ctx, string(csr))
	if err != nil {
		return nil, nil, err
	}
	certPEM := []byte(reply)
	block, remaining := pem.Decode(certPEM)
	if block == nil || block.Type != "CERTIFICATE" || len(bytes.TrimSpace(remaining)) != 0 {
		return nil, nil, errors.New("BPI did not return one LuCI certificate")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	certKey, _ := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil || !bytes.Equal(cert.RawSubjectPublicKeyInfo, certKey) ||
		!onlyLuCISAN(cert, source) ||
		len(cert.UnknownExtKeyUsage) != 0 || len(cert.ExtKeyUsage) != 1 ||
		cert.ExtKeyUsage[0] != x509.ExtKeyUsageServerAuth ||
		cert.KeyUsage != x509.KeyUsageDigitalSignature || cert.IsCA {
		return nil, nil, errors.New("BPI returned a LuCI certificate with an unexpected key, usage or address")
	}
	if !trustedLuCICert(cert, source, roots, now) || cert.NotAfter.Sub(now) < 24*time.Hour {
		return nil, nil, errors.New("BPI returned an expired, short-lived or untrusted LuCI certificate")
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return nil, nil, err
	}
	defer clear(keyDER)
	return pem.EncodeToMemory(block), pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}), nil
}

func onlyLuCISAN(cert *x509.Certificate, source netip.Addr) bool {
	sanOID := asn1.ObjectIdentifier{2, 5, 29, 17}
	for _, extension := range cert.Extensions {
		if !extension.Id.Equal(sanOID) {
			continue
		}
		var names []asn1.RawValue
		rest, err := asn1.Unmarshal(extension.Value, &names)
		return err == nil && len(rest) == 0 && len(names) == 1 &&
			names[0].Class == asn1.ClassContextSpecific && names[0].Tag == 7 &&
			!names[0].IsCompound && bytes.Equal(names[0].Bytes, source.AsSlice())
	}
	return false
}

func trustedLuCICert(cert *x509.Certificate, source netip.Addr, roots *x509.CertPool, now time.Time) bool {
	if cert.IsCA {
		return false
	}
	_, err := cert.Verify(x509.VerifyOptions{
		Roots: roots, DNSName: source.String(), CurrentTime: now,
		KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	})
	return err == nil
}

func parseLuCILeaf(data []byte) *x509.Certificate {
	block, _ := pem.Decode(data)
	if block != nil && block.Type == "CERTIFICATE" {
		data = block.Bytes
	}
	cert, _ := x509.ParseCertificate(data)
	return cert
}

func installedLuCICredential(cert, key []byte) (*x509.Certificate, *ecdsa.PrivateKey) {
	pair, err := tls.X509KeyPair(cert, key)
	if err != nil {
		return nil, nil
	}
	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		return nil, nil
	}
	ec, ok := pair.PrivateKey.(*ecdsa.PrivateKey)
	if !ok || ec.Curve != elliptic.P256() {
		return leaf, nil
	}
	return leaf, ec
}

func probeLuCICertificate(ctx context.Context, source netip.Addr, roots *x509.CertPool, certPEM []byte) error {
	block, _ := pem.Decode(certPEM)
	if block == nil {
		return errors.New("invalid LuCI certificate after publication")
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	dialer := &tls.Dialer{
		NetDialer: &net.Dialer{Timeout: time.Second},
		Config:    &tls.Config{RootCAs: roots, ServerName: source.String(), MinVersion: tls.VersionTLS12},
	}
	for {
		conn, err := dialer.DialContext(ctx, "tcp4", netip.AddrPortFrom(source, 443).String())
		if err == nil {
			state := conn.(*tls.Conn).ConnectionState()
			conn.Close()
			if len(state.PeerCertificates) != 0 && bytes.Equal(state.PeerCertificates[0].Raw, block.Bytes) {
				return nil
			}
		}
		select {
		case <-ctx.Done():
			return errors.New("uhttpd did not serve the new trusted LuCI certificate")
		case <-time.After(250 * time.Millisecond):
		}
	}
}

// readLuCIFile refuses symlinks and caps all persistent input before parsing.
// A missing file has mode zero so callers can distinguish it from an empty file.
func readLuCIFile(path string, limit int64) (luciTLSFile, error) {
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return luciTLSFile{}, nil
	}
	if err != nil || !info.Mode().IsRegular() || info.Size() > limit {
		return luciTLSFile{}, errors.New("unexpected file used for LuCI provisioning")
	}
	file, err := os.Open(path)
	if err != nil {
		return luciTLSFile{}, err
	}
	defer file.Close()
	opened, err := file.Stat()
	if err != nil || !os.SameFile(info, opened) || info.Mode() != opened.Mode() {
		return luciTLSFile{}, errors.New("file changed while reading LuCI provisioning state")
	}
	data, err := io.ReadAll(io.LimitReader(file, limit+1))
	if err != nil || int64(len(data)) > limit {
		return luciTLSFile{}, errors.New("could not read bounded LuCI provisioning state")
	}
	return luciTLSFile{Data: data, Mode: opened.Mode()}, nil
}
