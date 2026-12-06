package wgconfig

import (
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"strings"
	"testing"
)

func testIdentity(t *testing.T) (string, string) {
	t.Helper()
	key, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return base64.StdEncoding.EncodeToString(key.Bytes()), base64.StdEncoding.EncodeToString(key.PublicKey().Bytes())
}

func TestClientPlanUsesOnlyServerRoute(t *testing.T) {
	local, localPub := testIdentity(t)
	_, serverPub := testIdentity(t)
	plan, err := NewClient("10.250.0.2", serverPub, "198.18.0.1:51820")
	if err != nil {
		t.Fatal(err)
	}
	config, err := plan.KernelConfig(local)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(config)
	for _, line := range []string{"FwMark = " + Mark, "AllowedIPs = " + ServerAddress, "PersistentKeepalive = 25"} {
		if !strings.Contains(string(config), line+"\n") {
			t.Errorf("missing WireGuard line %q", line)
		}
	}
	plan.Peers[0].PublicKey = localPub
	if _, err := plan.KernelConfig(local); err == nil {
		t.Fatal("local public key accepted as remote peer")
	}
	plan.Peers[0].PublicKey = serverPub
	plan.Peers[0].AllowedIP = ServiceSubnet
	if err := plan.Validate(); err == nil {
		t.Fatal("client accepted route outside the service server")
	}
}

func TestInvalidClientInput(t *testing.T) {
	_, serverPub := testIdentity(t)
	for _, address := range []string{"10.250.0.0", "10.250.0.1", "10.250.15.255", "10.251.0.2", "2001:db8::2"} {
		if _, err := NewClient(address, serverPub, "198.18.0.1:51820"); err == nil {
			t.Errorf("client accepted invalid address %q", address)
		}
	}
	for _, endpoint := range []string{"10.250.0.4:51820", "198.18.0.1:0", "[::1]:51820", "host.test:51820", "198.18.0.1:51820\nListenPort=22"} {
		if _, err := NewClient("10.250.0.2", serverPub, endpoint); err == nil {
			t.Errorf("client accepted invalid endpoint %q", endpoint)
		}
	}
}

func TestServerPeerValidation(t *testing.T) {
	_, clientPub := testIdentity(t)
	_, otherPub := testIdentity(t)
	plan := Plan{Version: Version, Role: Server, Address: ServerAddress, ListenPort: DefaultPort,
		Peers: []Peer{{PublicKey: clientPub, AllowedIP: "10.250.0.2/32", Blocked: true}}}
	if err := plan.Validate(); err != nil {
		t.Fatal(err)
	}
	plan.Peers = append(plan.Peers, Peer{PublicKey: otherPub, AllowedIP: "10.250.0.2/32"})
	if err := plan.Validate(); err == nil {
		t.Fatal("duplicate peer route accepted")
	}
	plan.Peers[1] = Peer{PublicKey: clientPub, AllowedIP: "10.250.0.3/32"}
	if err := plan.Validate(); err == nil {
		t.Fatal("duplicate peer key accepted")
	}
}
