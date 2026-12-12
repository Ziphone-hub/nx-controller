package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"math/big"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"nx-controller/internal/wgconfig"
)

func TestPhoneFirewallFindsPersistedUCINameBeforeOtherOptions(t *testing.T) {
	const persisted = `firewall.nx_phone_zone=zone
firewall.nx_phone_zone.name='nx_admin'
firewall.nx_phone_zone.network='nx_admin'
firewall.nx_phone_zone.input='REJECT'
firewall.nx_phone_zone.output='ACCEPT'
firewall.nx_phone_zone.forward='REJECT'`
	get := func(section string) string {
		switch section {
		case "firewall.nx_phone_zone", "firewall.second_zone":
			return "zone"
		default:
			return ""
		}
	}
	section, err := findPhoneFirewallZone(persisted, get)
	if err != nil || section != "firewall.nx_phone_zone" {
		t.Fatalf("the existing phone zone was not recognized: %q, %v", section, err)
	}
	if _, err := findPhoneFirewallZone(persisted+"\n"+strings.ReplaceAll(persisted, "nx_phone_zone", "second_zone"), get); err == nil {
		t.Fatal("duplicate phone zones were not rejected")
	}
}

func TestPhoneManagementKeepsExistingLAN(t *testing.T) {
	baseline := wgconfig.Plan{
		Version: wgconfig.Version, Role: wgconfig.Server, Address: wgconfig.ServerAddress,
		ListenPort: wgconfig.DefaultPort,
		Management: &wgconfig.Management{RegistryPolicy: true, Sources: []wgconfig.ManagementSource{
			{Kind: wgconfig.ManagementLAN, Interface: "br-lan", Network: "192.168.5.0/24"},
		}},
	}
	next, err := phoneManagementPlan(baseline)
	if err != nil {
		t.Fatal(err)
	}
	if len(baseline.Management.Sources) != 1 || len(next.Management.Sources) != 2 ||
		next.Management.Sources[0] != baseline.Management.Sources[0] ||
		next.Management.Sources[1] != (wgconfig.ManagementSource{
			Kind: wgconfig.ManagementAdminWireGuard, Interface: "nx_admin", Network: wgconfig.AdminSubnet,
		}) ||
		!next.Management.RegistryPolicy {
		t.Fatalf("unexpected phone management policy: %+v", next.Management)
	}
	again, err := phoneManagementPlan(next)
	if err != nil || !reflect.DeepEqual(next, again) {
		t.Fatal("configured phone management is not idempotent", err)
	}
	next.Management.Sources[1].Interface = "wg-user"
	if _, err := phoneManagementPlan(next); err == nil {
		t.Fatal("accepted replacing a different administrative interface")
	}
	baseline.Management.RegistryPolicy = false
	if _, err := phoneManagementPlan(baseline); err == nil {
		t.Fatal("accepted overriding an existing static management policy")
	}
}

func TestPhonePanelCertificateMatchesPairedCAAndPrivateIP(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	caCert := x509.Certificate{
		SerialNumber: big.NewInt(1), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
	}
	caDER, err := x509.CreateCertificate(rand.Reader, &caCert, &caCert, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	leaf := x509.Certificate{
		SerialNumber: big.NewInt(2), IPAddresses: []net.IP{net.ParseIP("192.168.5.1")},
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, &leaf, &caCert, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	certPath, keyPath := filepath.Join(dir, "leaf.pem"), filepath.Join(dir, "leaf.key")
	for path, entry := range map[string]pem.Block{
		certPath: {Type: "CERTIFICATE", Bytes: leafDER},
		keyPath:  {Type: "PRIVATE KEY", Bytes: keyDER},
	} {
		if err := os.WriteFile(path, pem.EncodeToMemory(&entry), 0600); err != nil {
			t.Fatal(err)
		}
	}
	ca := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}))
	address, err := phonePanelAddress("127.0.0.1:9443 192.168.5.1:9443", certPath, keyPath, ca)
	if err != nil || address != netip.MustParseAddrPort("192.168.5.1:9443") {
		t.Fatalf("the paired admin listener was not selected: %v, %v", address, err)
	}
	if _, err := phonePanelAddress("192.168.5.2:9443", certPath, keyPath, ca); err == nil {
		t.Fatal("accepted a private listener without an IP SAN")
	}
	if _, err := phonePanelAddress("192.168.5.1:9443", certPath, keyPath, "invalid"); err == nil {
		t.Fatal("accepted an invalid paired CA")
	}
}
