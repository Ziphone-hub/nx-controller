package main

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"time"

	"nx-controller/internal/regprotocol"
)

type publicEnrollmentProfile struct {
	Version       int    `json:"version"`
	ControllerURL string `json:"controller_url"`
	Endpoint      string `json:"endpoint"`
	ServerKey     string `json:"server_key"`
	CA            string `json:"ca_pem"`
}

type enrollmentProfile struct {
	publicEnrollmentProfile
	WANMAC       string    `json:"wan_mac"`
	WireGuardKey string    `json:"wireguard_key"`
	Token        string    `json:"token"`
	ExpiresAt    time.Time `json:"expires_at"`
}

func readPublicEnrollment(origin, endpoint, serverKey, caFile string, now, validUntil time.Time) (publicEnrollmentProfile, *ecdh.PublicKey, error) {
	var profile publicEnrollmentProfile
	web, err := url.Parse(origin)
	if err != nil || web.Scheme != "https" || web.Hostname() == "" || web.User != nil ||
		web.Path != "" || web.RawQuery != "" || web.ForceQuery || web.Fragment != "" || web.Opaque != "" {
		return profile, nil, errors.New("enrollment URL must be an HTTPS origin")
	}
	peerEndpoint, err := netip.ParseAddrPort(endpoint)
	if err != nil || !peerEndpoint.Addr().Is4() || !peerEndpoint.Addr().IsGlobalUnicast() || peerEndpoint.Port() == 0 {
		return profile, nil, errors.New("supply the numeric IPv4 WireGuard endpoint with port")
	}
	server, err := regprotocol.ParsePublicKey(serverKey)
	if err != nil {
		return profile, nil, errors.New("invalid server WireGuard public key")
	}
	ca, err := os.ReadFile(caFile)
	if err != nil {
		return profile, nil, fmt.Errorf("read public issuing CA: %w", err)
	}
	block, rest := pem.Decode(ca)
	if block == nil || block.Type != "CERTIFICATE" || len(bytes.TrimSpace(rest)) != 0 {
		return profile, nil, errors.New("supply a single PEM CA certificate")
	}
	certificate, err := x509.ParseCertificate(block.Bytes)
	if err != nil || !certificate.IsCA || now.Before(certificate.NotBefore) || !validUntil.Before(certificate.NotAfter) {
		return profile, nil, errors.New("issuing CA is invalid or expires too soon")
	}
	return publicEnrollmentProfile{
		Version: 1, ControllerURL: web.String(), Endpoint: peerEndpoint.String(),
		ServerKey: serverKey, CA: string(pem.EncodeToMemory(block)),
	}, server, nil
}

func runDiscoveryProfile(args []string, out io.Writer) error {
	flags := flag.NewFlagSet("discovery-profile", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	origin := flags.String("url", "", "public discovery HTTPS origin")
	endpoint := flags.String("endpoint", "", "public IPv4 WireGuard endpoint")
	serverKey := flags.String("server-key", "", "server WireGuard public key")
	caFile := flags.String("ca-file", "", "public issuing CA certificate")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if flags.NArg() != 0 {
		return errors.New("supply the public discovery URL, WireGuard endpoint and server key, and CA file")
	}
	now := time.Now().UTC()
	profile, _, err := readPublicEnrollment(*origin, *endpoint, *serverKey, *caFile, now, now)
	if err != nil {
		return err
	}
	return json.NewEncoder(out).Encode(profile)
}

func runIssueEnrollment(ctx context.Context, args []string, out io.Writer) error {
	flags := flag.NewFlagSet("issue-enrollment", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	database := flags.String("database", "", "existing registry database")
	mac := flags.String("mac", "", "Netis WAN MAC")
	origin := flags.String("url", "", "public enrollment HTTPS origin")
	endpoint := flags.String("endpoint", "", "public IPv4 WireGuard endpoint")
	serverKey := flags.String("server-key", "", "server WireGuard public key")
	caFile := flags.String("ca-file", "", "public issuing CA certificate")
	output := flags.String("output", "", "new private profile file")
	ttl := flags.Duration("valid-for", 7*24*time.Hour, "validity, up to 30 days")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if flags.NArg() != 0 || *database == "" || *output == "" || *ttl < time.Minute || *ttl > 30*24*time.Hour {
		return errors.New("supply an existing database, a new private output file and validity between one minute and 30 days")
	}
	canonicalMAC, err := regprotocol.CanonicalMAC(*mac)
	if err != nil {
		return err
	}
	now := time.Now().UTC().Truncate(time.Second)
	publicProfile, server, err := readPublicEnrollment(*origin, *endpoint, *serverKey, *caFile, now, now.Add(*ttl))
	if err != nil {
		return err
	}
	var key, token [32]byte
	if _, err := rand.Read(key[:]); err != nil {
		return err
	}
	if _, err := rand.Read(token[:]); err != nil {
		return err
	}
	defer clear(key[:])
	defer clear(token[:])
	key[0] &= 248
	key[31] &= 127
	key[31] |= 64
	private, err := ecdh.X25519().NewPrivateKey(key[:])
	if err != nil {
		return err
	}
	if _, err := private.ECDH(server); err != nil {
		return errors.New("invalid server WireGuard peer")
	}
	profile := enrollmentProfile{
		publicEnrollmentProfile: publicProfile, WANMAC: canonicalMAC,
		WireGuardKey: base64.StdEncoding.EncodeToString(key[:]),
		Token:        base64.RawURLEncoding.EncodeToString(token[:]),
		ExpiresAt:    now.Add(*ttl),
	}
	store, err := openExistingRegistry(ctx, *database)
	if err != nil {
		return err
	}
	defer store.Close()
	dir, err := os.Lstat(filepath.Dir(*output))
	if err != nil || !dir.IsDir() || runtime.GOOS != "windows" && dir.Mode().Perm()&0o077 != 0 {
		return errors.New("profile output must be in a private directory")
	}
	file, err := os.OpenFile(*output, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	issued := false
	defer func() {
		_ = file.Close()
		if !issued {
			_ = os.Remove(*output)
		}
	}()
	if err := json.NewEncoder(file).Encode(profile); err != nil {
		return err
	}
	if err := file.Sync(); err != nil {
		return err
	}
	if err := file.Close(); err != nil {
		return err
	}
	public := base64.StdEncoding.EncodeToString(private.PublicKey().Bytes())
	if err := store.IssueEnrollment(ctx, canonicalMAC, public, sha256.Sum256(token[:]), profile.ExpiresAt, now); err != nil {
		return err
	}
	issued = true
	_, err = fmt.Fprintf(out, "Enrollment profile issued for %s through %s\n", canonicalMAC, profile.ExpiresAt.Format(time.RFC3339))
	return err
}
