package wgconfig

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"net/netip"
	"strings"
)

const administrationPorts = "{ 22, 443 }"
const registryManagementSet = "nx_registry_managed"
const registryManagementTimeout = "20s"

func peerAddresses(plan Plan, includeBlocked bool) string {
	var addresses []string
	for _, peer := range plan.Peers {
		if includeBlocked || !peer.Blocked {
			// A validated server plan only contains canonical IPv4 /32 routes.
			addresses = append(addresses, netip.MustParsePrefix(peer.AllowedIP).Addr().String())
		}
	}
	if len(addresses) == 0 {
		return ""
	}
	return "{ " + strings.Join(addresses, ", ") + " }"
}

func jobRules(plan Plan) (input, output string) {
	if plan.JobPort == 0 {
		return "", ""
	}
	if plan.Role == Client {
		return fmt.Sprintf(`iifname "nxsvc" ip saddr 10.250.0.1 ip daddr %s tcp sport %d ct direction reply ct state established accept comment "nx-wireguard: client job return"`,
				plan.Address, plan.JobPort),
			fmt.Sprintf(`oifname "nxsvc" ip saddr %s ip daddr 10.250.0.1 tcp dport %d ct direction original ct state { new, established } accept comment "nx-wireguard: client job request"`,
				plan.Address, plan.JobPort)
	}

	// Blocked peers can still finish a previously issued job at the API.
	peers := peerAddresses(plan, true)
	if peers == "" {
		return "", ""
	}
	return fmt.Sprintf(`iifname "nxsvc" ip saddr %s ip daddr 10.250.0.1 tcp dport %d ct direction original ct state { new, established } accept comment "nx-wireguard: server job request"`,
			peers, plan.JobPort),
		fmt.Sprintf(`oifname "nxsvc" ip saddr 10.250.0.1 ip daddr %s tcp sport %d ct direction reply ct state established accept comment "nx-wireguard: server job return"`,
			peers, plan.JobPort)
}

func inputRules(plan Plan, peers, jobInput string) []string {
	rules := []string{
		`iifname "nxsvc" ip saddr 10.250.0.0/20 icmp type { echo-request, echo-reply } ct state != invalid accept comment "nx-wireguard: input probe"`,
	}
	if plan.Management != nil {
		if plan.Role == Client {
			rules = append(rules, fmt.Sprintf(`iifname "nxsvc" ip saddr 10.250.0.1 ip daddr %s tcp dport %s ct direction original ct state { new, established } accept comment "nx-wireguard: client management"`, plan.Address, administrationPorts))
		} else if peers != "" {
			rules = append(rules, fmt.Sprintf(`iifname "nxsvc" ip saddr %s ip daddr 10.250.0.1 tcp sport %s ct direction reply ct state established accept comment "nx-wireguard: server management return"`, peers, administrationPorts))
		}
	}
	if jobInput != "" {
		rules = append(rules, jobInput)
	}
	return append(rules, `iifname "nxsvc" drop comment "nx-wireguard: input isolation"`)
}

func forwardRules(plan Plan, peers string) []string {
	var rules []string
	if plan.Role == Server && plan.Management != nil && peers != "" {
		for _, source := range plan.Management.Sources {
			rules = append(rules,
				fmt.Sprintf(`%s ct state { new, established } accept comment "nx-wireguard: %s management"`, managementRequest(source, peers), source.Kind),
				fmt.Sprintf(`iifname "nxsvc" oifname %q ip saddr %s ip daddr %s tcp sport %s ct direction reply ct status snat ct state established accept comment "nx-wireguard: %s management return"`,
					source.Interface, peers, source.Network, administrationPorts, source.Kind))
		}
	}
	return append(rules,
		`iifname "nxsvc" drop comment "nx-wireguard: forward from isolation"`,
		`oifname "nxsvc" drop comment "nx-wireguard: forward to isolation"`)
}

func serverManagementOutput(peers string) string {
	return fmt.Sprintf(`oifname "nxsvc" ip saddr 10.250.0.1 ip daddr %s tcp dport %s ct direction original ct state { new, established } accept`,
		peers, administrationPorts)
}

func registryManagementPolicy(plan Plan) bool {
	return plan.Role == Server && plan.Management != nil && plan.Management.RegistryPolicy
}

func registryManagementSetDefinition(out *strings.Builder) {
	fmt.Fprintf(out, "set %s { type ipv4_addr; flags timeout; timeout %s; }\n",
		registryManagementSet, registryManagementTimeout)
}

func managementRequest(source ManagementSource, peers string) string {
	return fmt.Sprintf(`iifname %q oifname "nxsvc" ip saddr %s ip daddr %s tcp dport %s ct direction original`,
		source.Interface, source.Network, peers, administrationPorts)
}

func chain(out *strings.Builder, name, hook string, rules []string) {
	fmt.Fprintf(out, "chain %s {\n", name)
	if hook != "" {
		fmt.Fprintf(out, "\t%s; policy accept;\n", hook)
	}
	for _, rule := range rules {
		fmt.Fprintf(out, "\t%s\n", rule)
	}
	out.WriteString("}\n")
}

// Firewall builds the early, independent guard for the validated service plan.
// The firewall4 mirror allows the same traffic through its later base chains.
func Firewall(plan Plan) []byte {
	var out strings.Builder
	peers := peerAddresses(plan, false)
	jobInput, jobOutput := jobRules(plan)
	out.WriteString("create table inet nxsvc\ntable inet nxsvc {\n")
	if registryManagementPolicy(plan) {
		// The controller renews only the permissions proved by the live
		// registry and peer mapping. Boot and a lost controller deny by default.
		registryManagementSetDefinition(&out)
		peers = "@" + registryManagementSet
	}
	chain(&out, "input", "type filter hook input priority -10", inputRules(plan, peers, jobInput))
	chain(&out, "forward", "type filter hook forward priority -10", forwardRules(plan, peers))
	if plan.Role == Server {
		output := []string{
			`oifname "nxsvc" ip saddr 10.250.0.1 ip daddr 10.250.0.0/20 icmp type { echo-request, echo-reply } ct state != invalid accept`,
		}
		if plan.Management != nil && peers != "" {
			output = append(output, serverManagementOutput(peers))
			var nat []string
			for _, source := range plan.Management.Sources {
				nat = append(nat, managementRequest(source, peers)+" snat ip to 10.250.0.1")
			}
			chain(&out, "management_snat", "type nat hook postrouting priority 95", nat)
		}
		if jobOutput != "" {
			output = append(output, jobOutput)
		}
		chain(&out, "output", "type filter hook output priority -10", append(output, `oifname "nxsvc" drop`))
	} else if jobOutput != "" {
		output := []string{
			fmt.Sprintf(`oifname "nxsvc" ip saddr %s ip daddr 10.250.0.1 icmp type { echo-request, echo-reply } ct state != invalid accept`, plan.Address),
			jobOutput,
		}
		if plan.Management != nil {
			output = append(output, fmt.Sprintf(`oifname "nxsvc" ip saddr %s ip daddr 10.250.0.1 tcp sport %s ct direction reply ct state established accept`, plan.Address, administrationPorts))
		}
		chain(&out, "output", "type filter hook output priority -10", append(output, `oifname "nxsvc" drop`))
	}
	out.WriteString("}\n")
	return []byte(out.String())
}

func RenderFirewall4(plan Plan, wan string) ([]byte, error) {
	if err := plan.Validate(); err != nil {
		return nil, err
	}
	peers := peerAddresses(plan, false)
	registryManaged := registryManagementPolicy(plan)
	if registryManaged {
		peers = "@" + registryManagementSet
	}
	jobInput, jobOutput := jobRules(plan)
	input := inputRules(plan, peers, jobInput)
	if plan.Role == Server {
		if !interfaceName.MatchString(wan) || wan == "lo" || wan == Interface {
			return nil, errors.New("specify a safe WAN interface for the server firewall")
		}
		if plan.Management != nil {
			for _, source := range plan.Management.Sources {
				if source.Interface == wan {
					return nil, errors.New("the WAN interface cannot also authorize management")
				}
			}
		}
		input = append(input, fmt.Sprintf(`iifname %q meta nfproto ipv4 udp dport %d ct state != invalid accept comment "nx-wireguard: listener %s %d"`,
			wan, plan.ListenPort, wan, plan.ListenPort))
	} else if wan != "" {
		return nil, errors.New("client firewall does not open a WAN listener")
	}
	forward := forwardRules(plan, peers)
	var output []string
	if jobOutput != "" {
		output = append(output, jobOutput)
	}
	if registryManaged {
		output = append(output, serverManagementOutput(peers),
			`oifname "nxsvc" tcp dport `+administrationPorts+` drop comment "nx-wireguard: output management isolation"`)
	}
	material := strings.Join(input, "\n") + "\n" + strings.Join(forward, "\n")
	if len(output) != 0 {
		material += "\n" + strings.Join(output, "\n")
	}
	digest := sha256.Sum256([]byte(material))
	suffix := fmt.Sprintf(" [%x]\"", digest[:12])
	input[0] = strings.TrimSuffix(input[0], "\"") + suffix
	forward[0] = strings.TrimSuffix(forward[0], "\"") + suffix
	var out strings.Builder
	if registryManaged {
		registryManagementSetDefinition(&out)
	}
	chain(&out, "nxsvc_input", "", input)
	chain(&out, "nxsvc_forward", "", forward)
	for i, rule := range output {
		if strings.Contains(rule, `comment "nx-wireguard: `) {
			output[i] = strings.TrimSuffix(rule, "\"") + suffix
		}
	}
	chain(&out, "nxsvc_output", "", output)
	return []byte(out.String()), nil
}
