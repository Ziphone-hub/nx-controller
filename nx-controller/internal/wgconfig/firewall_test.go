package wgconfig

import (
	"strings"
	"testing"
)

func TestServerFirewallPolicyChangesWhenPeerIsBlocked(t *testing.T) {
	_, key := testIdentity(t)
	plan := Plan{
		Version: Version, Role: Server, Address: ServerAddress, ListenPort: DefaultPort,
		Peers: []Peer{{PublicKey: key, AllowedIP: "10.250.0.2/32"}},
		Management: &Management{Sources: []ManagementSource{
			{Kind: ManagementLAN, Interface: "lan0", Network: "192.168.11.0/24"},
		}},
	}
	if err := plan.Validate(); err != nil {
		t.Fatal(err)
	}
	allowed, err := RenderFirewall4(plan, "wan0")
	if err != nil {
		t.Fatal(err)
	}
	native := string(Firewall(plan))
	if !strings.Contains(native, "snat ip to 10.250.0.1") ||
		!strings.Contains(native, `iifname "lan0" oifname "nxsvc" ip saddr 192.168.11.0/24`) {
		t.Fatal("management rules are missing LAN provenance or SNAT")
	}
	oldMarkers := policyMarkers(string(allowed))
	plan.Peers[0].Blocked = true
	blocked, err := RenderFirewall4(plan, "wan0")
	if err != nil {
		t.Fatal(err)
	}
	newMarkers := policyMarkers(string(blocked))
	if len(oldMarkers) != 2 || len(newMarkers) != 2 || newMarkers[0] == oldMarkers[0] || newMarkers[1] == oldMarkers[1] {
		t.Fatal("a stale policy could still match the active policy markers")
	}
	for _, rules := range []string{string(blocked), string(Firewall(plan))} {
		if strings.Contains(rules, "10.250.0.2") || !strings.Contains(rules, "icmp type { echo-request, echo-reply }") {
			t.Fatal("blocked peer has a management allowance or cannot use the service probe")
		}
	}
}

func TestServerJobFirewallOnlyAllowsRegisteredServiceFlows(t *testing.T) {
	_, unblocked := testIdentity(t)
	_, blocked := testIdentity(t)
	plan := Plan{
		Version: Version, Role: Server, Address: ServerAddress, ListenPort: DefaultPort, JobPort: 8444,
		Peers: []Peer{
			{PublicKey: unblocked, AllowedIP: "10.250.0.2/32"},
			{PublicKey: blocked, AllowedIP: "10.250.0.3/32", Blocked: true},
		},
		Management: &Management{Sources: []ManagementSource{
			{Kind: ManagementLAN, Interface: "lan0", Network: "192.168.11.0/24"},
		}},
	}
	fw4, err := RenderFirewall4(plan, "wan0")
	if err != nil {
		t.Fatal(err)
	}
	request := `iifname "nxsvc" ip saddr { 10.250.0.2, 10.250.0.3 } ip daddr 10.250.0.1 tcp dport 8444 ct direction original ct state { new, established } accept`
	reply := `oifname "nxsvc" ip saddr 10.250.0.1 ip daddr { 10.250.0.2, 10.250.0.3 } tcp sport 8444 ct direction reply ct state established accept`
	for _, rendered := range []struct {
		firewall      string
		input, output string
	}{
		{string(fw4), "nxsvc_input", "nxsvc_output"},
		{string(Firewall(plan)), "input", "output"},
	} {
		input := chainBody(t, rendered.firewall, rendered.input)
		output := chainBody(t, rendered.firewall, rendered.output)
		if !strings.Contains(input, request) || !strings.Contains(output, reply) ||
			strings.Count(rendered.firewall, " 8444 ct") != 2 {
			t.Fatalf("job API is missing its exact request/response scope:\n%s", rendered.firewall)
		}
		for line := range strings.SplitSeq(rendered.firewall, "\n") {
			if strings.Contains(line, "10.250.0.3") && !strings.Contains(line, "8444") {
				t.Fatalf("blocked peer has a non-job allowance: %s", line)
			}
		}
	}
	plan.JobPort = 0
	disabled, err := RenderFirewall4(plan, "wan0")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(disabled), " 8444 ct") || strings.Contains(string(Firewall(plan)), " 8444 ct") ||
		strings.TrimSpace(chainBody(t, string(disabled), "nxsvc_output")) != "" {
		t.Fatal("job access remained enabled with port zero")
	}
}

func TestClientJobFirewallDoesNotForwardOrLoseManagementReplies(t *testing.T) {
	private, _ := testIdentity(t)
	_, peer := testIdentity(t)
	plan, err := NewClient("10.250.0.4", peer, "198.51.100.1:51820")
	if err != nil {
		t.Fatal(err)
	}
	plan.JobPort = 8444
	plan.Management = &Management{}
	fw4, err := RenderFirewall4(plan, "")
	if err != nil {
		t.Fatal(err)
	}
	native := string(Firewall(plan))
	request := `oifname "nxsvc" ip saddr 10.250.0.4/32 ip daddr 10.250.0.1 tcp dport 8444 ct direction original ct state { new, established } accept`
	reply := `iifname "nxsvc" ip saddr 10.250.0.1 ip daddr 10.250.0.4/32 tcp sport 8444 ct direction reply ct state established accept`
	for _, rendered := range []struct {
		firewall      string
		input, output string
	}{
		{string(fw4), "nxsvc_input", "nxsvc_output"},
		{native, "input", "output"},
	} {
		if !strings.Contains(chainBody(t, rendered.firewall, rendered.output), request) ||
			!strings.Contains(chainBody(t, rendered.firewall, rendered.input), reply) ||
			strings.Count(rendered.firewall, " 8444 ct") != 2 {
			t.Fatalf("unexpected client job rules:\n%s", rendered.firewall)
		}
	}
	if !strings.Contains(chainBody(t, native, "output"),
		`oifname "nxsvc" ip saddr 10.250.0.4/32 ip daddr 10.250.0.1 tcp sport { 22, 443 } ct direction reply ct state established accept`) {
		t.Fatal("enabling jobs removed established SSH and LuCI responses")
	}
	original, err := plan.KernelConfig(private)
	if err != nil {
		t.Fatal(err)
	}
	plan.JobVersion = 2
	updated, err := plan.KernelConfig(private)
	if err != nil {
		t.Fatal(err)
	}
	if string(original) != string(updated) {
		t.Fatal("job version changed the native WireGuard configuration")
	}
	plan.JobVersion = -1
	if err := plan.Validate(); err == nil {
		t.Fatal("negative job version accepted")
	}
	plan.JobVersion = 0
	for _, port := range []uint16{22, 80, 443} {
		plan.JobPort = port
		if err := plan.Validate(); err == nil {
			t.Fatalf("standard management port %d accepted for jobs", port)
		}
	}
}

func chainBody(t *testing.T, rules, name string) string {
	t.Helper()
	_, rest, found := strings.Cut(rules, "chain "+name+" {\n")
	if !found {
		t.Fatalf("no %s chain in:\n%s", name, rules)
	}
	if strings.HasPrefix(rest, "}") {
		return ""
	}
	body, _, _ := strings.Cut(rest, "\n}")
	return body
}

func policyMarkers(rules string) []string {
	var markers []string
	for line := range strings.SplitSeq(rules, "\n") {
		if _, marker, ok := strings.Cut(line, " ["); ok {
			markers = append(markers, marker)
		}
	}
	return markers
}
