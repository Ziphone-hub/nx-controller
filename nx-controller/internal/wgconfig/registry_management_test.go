package wgconfig

import (
	"slices"
	"strings"
	"testing"
)

func TestRegistryManagementUsesOneFailClosedSet(t *testing.T) {
	_, key := testIdentity(t)
	plan := Plan{
		Version: Version, Role: Server, Address: ServerAddress, ListenPort: DefaultPort, JobPort: 8444,
		Peers: []Peer{{PublicKey: key, AllowedIP: "10.250.0.3/32", Blocked: true}},
		Management: &Management{RegistryPolicy: true, Sources: []ManagementSource{
			{Kind: ManagementLAN, Interface: "lan0", Network: "192.168.11.0/24"},
		}},
	}
	mirror, err := RenderFirewall4(plan, "wan0")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(mirror), "set nx_registry_managed { type ipv4_addr; flags timeout; timeout 20s; }") ||
		!strings.Contains(string(mirror), "ip daddr @nx_registry_managed tcp dport { 22, 443 }") ||
		!strings.Contains(string(mirror), `oifname "nxsvc" tcp dport { 22, 443 } drop`) {
		t.Fatal("fw4 must also enforce the empty-by-default registry set")
	}
	firewall := string(Firewall(plan))
	if !strings.Contains(firewall, "set nx_registry_managed { type ipv4_addr; flags timeout; timeout 20s; }") ||
		strings.Count(firewall, "@nx_registry_managed") != 5 {
		t.Fatal("an initially empty, expiring set must guard local input/output, forwarding and SNAT")
	}
	for line := range strings.SplitSeq(firewall, "\n") {
		if strings.Contains(line, "10.250.0.3") && !strings.Contains(line, "8444") {
			t.Fatalf("found a static allowance outside the job API: %s", line)
		}
	}
}

func TestRegistryManagementDeniesAnAddressReusedByAnotherKey(t *testing.T) {
	_, keyA := testIdentity(t)
	_, keyB := testIdentity(t)
	_, newKey := testIdentity(t)
	a := Peer{PublicKey: keyA, AllowedIP: "10.250.0.2/32"}
	b := Peer{PublicKey: keyB, AllowedIP: "10.250.0.3/32"}
	plan := Plan{Peers: []Peer{a, b}}
	live := keyA + "\t10.250.0.2/32\n" + keyB + "\t10.250.0.3/32\n"
	a.Blocked = true
	if got := registryManagementAddresses(plan, []Peer{a, b}, live); !slices.Equal(got, []string{"10.250.0.3"}) {
		t.Fatalf("blocked peer was not revoked: %v", got)
	}
	a.Blocked = false
	a.PublicKey = newKey
	if got := registryManagementAddresses(plan, []Peer{a, b}, live); !slices.Equal(got, []string{"10.250.0.3"}) {
		t.Fatalf("the old peer regained access to the reused address: %v", got)
	}
	plan.Peers[0].PublicKey = newKey
	if got := registryManagementAddresses(plan, []Peer{a, b}, live); !slices.Equal(got, []string{"10.250.0.3"}) {
		t.Fatalf("the plan alone renewed a peer absent from the kernel: %v", got)
	}
	live = strings.Replace(live, keyA, newKey, 1)
	if got := registryManagementAddresses(plan, []Peer{a, b}, live); !slices.Equal(got, []string{"10.250.0.2", "10.250.0.3"}) {
		t.Fatalf("the current identities did not get access: %v", got)
	}
}
