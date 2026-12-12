package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"time"
)

func runEnrollmentCertificate(args []string, out io.Writer) error {
	flags := flag.NewFlagSet("enrollment-certificate", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	caFile := flags.String("ca-file", "", "issuing CA certificate")
	caKey := flags.String("ca-key", "", "local issuing CA private key file")
	address := flags.String("ip", "", "public IPv4 of enrollment HTTPS service")
	output := flags.String("output-directory", "", "new private directory for the certificate and key")
	if err := flags.Parse(args); err != nil {
		return err
	}
	ip, err := netip.ParseAddr(*address)
	if err != nil || !ip.Is4() || !ip.IsGlobalUnicast() || flags.NArg() != 0 || *output == "" {
		return errors.New("supply a public IPv4 address and a new private output directory")
	}
	if !privateFile(*caKey) || !privateDirectory(filepath.Dir(*output)) {
		return errors.New("the local CA key and output parent must be private")
	}
	ca, err := tls.LoadX509KeyPair(*caFile, *caKey)
	if err != nil {
		return fmt.Errorf("read enrollment issuing CA: %w", err)
	}
	issuer, err := x509.ParseCertificate(ca.Certificate[0])
	now := time.Now().UTC()
	if err != nil || !issuer.IsCA || now.Before(issuer.NotBefore) || issuer.NotAfter.Before(now.Add(24*time.Hour)) {
		return errors.New("issuing CA is invalid or expires too soon")
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return err
	}
	serial.Add(serial, big.NewInt(1))
	notBefore, notAfter := now.Add(-5*time.Minute), now.Add(365*24*time.Hour)
	if issuer.NotBefore.After(notBefore) {
		notBefore = issuer.NotBefore
	}
	if issuer.NotAfter.Before(notAfter) {
		notAfter = issuer.NotAfter
	}
	template := &x509.Certificate{
		SerialNumber: serial, Subject: pkix.Name{CommonName: "NX Controller device enrollment"},
		NotBefore: notBefore, NotAfter: notAfter,
		IPAddresses: []net.IP{net.IP(ip.AsSlice())},
		KeyUsage:    x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, issuer, &key.PublicKey, ca.PrivateKey)
	if err != nil {
		return err
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return err
	}
	defer clear(keyDER)
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
	defer clear(keyPEM)

	if err := os.Mkdir(*output, 0o700); err != nil {
		return err
	}
	certPath, keyPath := filepath.Join(*output, "https.pem"), filepath.Join(*output, "https.key")
	written := false
	defer func() {
		if !written {
			_ = os.Remove(certPath)
			_ = os.Remove(keyPath)
			_ = os.Remove(*output)
		}
	}()
	if err := os.WriteFile(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
		return err
	}
	if err := os.WriteFile(keyPath, keyPEM, 0o600); err != nil {
		return err
	}
	written = true
	_, err = fmt.Fprintln(out, "Enrollment HTTPS certificate issued for", ip)
	return err
}

func privateFile(path string) bool {
	info, err := os.Lstat(path)
	return err == nil && info.Mode().IsRegular() && info.Mode().Perm()&0o077 == 0
}

func privateDirectory(path string) bool {
	info, err := os.Lstat(path)
	return err == nil && info.IsDir() && info.Mode().Perm()&0o077 == 0
}
