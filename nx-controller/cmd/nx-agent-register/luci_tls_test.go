package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"math/big"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

var testLuCIAddress = netip.MustParseAddr("10.250.0.2")

func testLuCICA(t *testing.T, now time.Time) (*x509.Certificate, *ecdsa.PrivateKey, *x509.CertPool) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ca := &x509.Certificate{
		SerialNumber: big.NewInt(1), NotBefore: now.Add(-time.Hour), NotAfter: now.Add(100 * 24 * time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, ca, ca, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	ca, err = x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(ca)
	return ca, key, pool
}

func testLuCILeaf(t *testing.T, ca *x509.Certificate, key *ecdsa.PrivateKey, now time.Time, lifetime time.Duration,
	change func(*x509.Certificate, *any)) func(context.Context, string) (string, error) {
	t.Helper()
	return func(_ context.Context, data string) (string, error) {
		block, rest := pem.Decode([]byte(data))
		if block == nil || block.Type != "CERTIFICATE REQUEST" || len(rest) != 0 {
			t.Fatal("invalid CSR PEM")
		}
		csr, err := x509.ParseCertificateRequest(block.Bytes)
		if err != nil || csr.CheckSignature() != nil {
			t.Fatal("invalid CSR signature", err)
		}
		public, ok := csr.PublicKey.(*ecdsa.PublicKey)
		if !ok || public.Curve != elliptic.P256() || len(csr.IPAddresses) != 1 ||
			!csr.IPAddresses[0].Equal(testLuCIAddress.AsSlice()) || len(csr.DNSNames) != 0 {
			t.Fatal("CSR does not limit the P-256 key to the approved service IP")
		}
		leaf := &x509.Certificate{
			SerialNumber: big.NewInt(2), NotBefore: now.Add(-time.Minute), NotAfter: now.Add(lifetime),
			IPAddresses: csr.IPAddresses, KeyUsage: x509.KeyUsageDigitalSignature,
			ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		}
		leafKey := csr.PublicKey
		if change != nil {
			change(leaf, &leafKey)
		}
		der, err := x509.CreateCertificate(rand.Reader, leaf, ca, leafKey, key)
		if err != nil {
			t.Fatal(err)
		}
		return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})), nil
	}
}

func TestLuCIRejectsMismatchedCertificate(t *testing.T) {
	now := time.Now().Truncate(time.Second)
	ca, caKey, roots := testLuCICA(t, now)
	for name, change := range map[string]func(*x509.Certificate, *any){
		"extra IP": func(cert *x509.Certificate, _ *any) {
			cert.IPAddresses = append(cert.IPAddresses, net.ParseIP("192.168.11.1"))
		},
		"other key": func(_ *x509.Certificate, public *any) { *public = &caKey.PublicKey },
		"unexpected EKU": func(cert *x509.Certificate, _ *any) {
			cert.ExtKeyUsage = append(cert.ExtKeyUsage, x509.ExtKeyUsageClientAuth)
		},
		"short validity": func(cert *x509.Certificate, _ *any) { cert.NotAfter = now.Add(time.Hour) },
		"wrong IP":       func(cert *x509.Certificate, _ *any) { cert.IPAddresses = []net.IP{net.ParseIP("10.250.0.3")} },
	} {
		t.Run(name, func(t *testing.T) {
			sign := testLuCILeaf(t, ca, caKey, now, 30*24*time.Hour, change)
			if _, _, err := newLuCICredential(t.Context(), testLuCIAddress, roots, now, nil, sign); err == nil {
				t.Fatal("accepted a certificate outside the approved purpose")
			}
		})
	}
	foreignCA, foreignKey, _ := testLuCICA(t, now)
	if _, _, err := newLuCICredential(t.Context(), testLuCIAddress, roots, now, nil,
		testLuCILeaf(t, foreignCA, foreignKey, now, 30*24*time.Hour, nil)); err == nil {
		t.Fatal("accepted a certificate from another CA")
	}
}

func TestLuCIRenewalRollbackAndInterruptedUpdate(t *testing.T) {
	now := time.Now().Truncate(time.Second)
	ca, caKey, roots := testLuCICA(t, now)
	ctx := t.Context()
	dir := t.TempDir()
	stateDir := filepath.Join(dir, "tls")
	if err := os.Mkdir(stateDir, 0700); err != nil {
		t.Fatal(err)
	}
	certPath, keyPath := filepath.Join(stateDir, "luci.pem"), filepath.Join(stateDir, "luci.key")
	journal := filepath.Join(stateDir, ".rollback.json")
	config := filepath.Join(dir, "uhttpd")
	oldCert, oldKey, err := newLuCICredential(ctx, testLuCIAddress, roots, now, nil,
		testLuCILeaf(t, ca, caKey, now, 7*24*time.Hour, nil))
	if err != nil {
		t.Fatal(err)
	}
	before := luciTLSRollback{
		Config: luciTLSFile{Data: []byte("the original config"), Mode: 0644},
		Cert:   luciTLSFile{Data: oldCert, Mode: 0644},
		Key:    luciTLSFile{Data: oldKey, Mode: 0600},
	}
	for path, state := range map[string]luciTLSFile{certPath: before.Cert, keyPath: before.Key, config: before.Config} {
		if err := publishLuCIFile(path, state); err != nil {
			t.Fatal(err)
		}
	}
	restarts, issues, probes := 0, 0, 0
	probeErr := errors.New("uhttpd is still serving a different certificate")
	issuer := testLuCILeaf(t, ca, caKey, now, 90*24*time.Hour, nil)
	device := luciTLSDevice{
		dir: stateDir, config: config,
		issue: func(ctx context.Context, csr string) (string, error) {
			issues++
			return issuer(ctx, csr)
		},
		probe: func(_ context.Context, address netip.Addr, _ *x509.CertPool, leaf []byte) error {
			probes++
			if address != testLuCIAddress || parseLuCILeaf(leaf) == nil {
				t.Fatal("wrong TLS activation probe")
			}
			return probeErr
		},
		command: func(_ context.Context, input string, args ...string) (string, error) {
			if input != "" {
				t.Fatal("renewing a managed pair must not rewrite uhttpd options")
			}
			switch strings.Join(args, " ") {
			case "/sbin/uci -q get uhttpd.main":
				return "uhttpd", nil
			case "/sbin/uci -q get uhttpd.main.listen_https":
				return "0.0.0.0:443", nil
			case "/sbin/uci -q get uhttpd.main.cert":
				return certPath, nil
			case "/sbin/uci -q get uhttpd.main.key":
				return keyPath, nil
			case "/sbin/uci -q changes uhttpd", "/sbin/uci -q revert uhttpd":
				return "", nil
			case "/etc/init.d/uhttpd restart":
				restarts++
				return "", nil
			default:
				t.Fatal("unexpected command", args)
				return "", nil
			}
		},
	}
	if err := device.ensure(ctx, testLuCIAddress, roots, now); !errors.Is(err, probeErr) {
		t.Fatal("activation failure was not reported", err)
	}
	restored, err := device.snapshot(certPath, keyPath)
	if err != nil || !before.equal(restored) || restarts != 2 || issues != 1 || probes != 1 {
		t.Fatal("failed activation did not restore the previous files and restart once", err)
	}
	if _, err := os.Stat(journal); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("completed rollback left a journal", err)
	}
	probeErr = nil
	if err := device.ensure(ctx, testLuCIAddress, roots, now); err != nil {
		t.Fatal(err)
	}
	good, err := device.snapshot(certPath, keyPath)
	if err != nil || good.Key.Mode != 0600 || !bytes.Equal(good.Key.Data, oldKey) ||
		bytes.Equal(good.Cert.Data, oldCert) || !bytes.Equal(good.Config.Data, before.Config.Data) {
		t.Fatal("renewal did not preserve the locally generated key and uhttpd configuration", err)
	}
	// Interrupt the next update between replacing the key and publishing the cert.
	data, err := json.Marshal(good)
	if err != nil {
		t.Fatal(err)
	}
	if err := publishLuCIFile(journal, luciTLSFile{Data: data, Mode: 0600}); err != nil {
		t.Fatal(err)
	}
	if err := publishLuCIFile(keyPath, luciTLSFile{Data: []byte("incomplete replacement"), Mode: 0600}); err != nil {
		t.Fatal(err)
	}
	if err := device.ensure(ctx, testLuCIAddress, roots, now); err != nil {
		t.Fatal(err)
	}
	recovered, err := device.snapshot(certPath, keyPath)
	if err != nil || !reflect.DeepEqual(good, recovered) || restarts != 4 || issues != 2 || probes != 2 {
		t.Fatal("restart did not recover healthy files without requesting another certificate", err)
	}
	if err := device.ensure(ctx, testLuCIAddress, roots, now); err != nil || issues != 2 || restarts != 4 {
		t.Fatal("healthy existing pair was not kept", err)
	}
}
