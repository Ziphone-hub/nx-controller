package wgconfig

import (
	"errors"
	"net/netip"
	"strings"
)

const (
	AdminSubnet              = "10.251.0.0/24"
	ManagementLAN            = "lan"
	ManagementAdminWireGuard = "admin_wireguard"
)

var adminSubnet = netip.MustParsePrefix(AdminSubnet)

type Management struct {
	Sources        []ManagementSource `json:"sources,omitempty"`
	RegistryPolicy bool               `json:"registry_policy,omitempty"`
}

type ManagementSource struct {
	Kind      string `json:"kind"`
	Interface string `json:"interface"`
	Network   string `json:"network"`
}

func (plan Plan) validateManagement() error {
	if plan.Management == nil {
		return nil
	}
	sources := plan.Management.Sources
	if plan.Role == Client {
		if len(sources) != 0 || plan.Management.RegistryPolicy {
			return errors.New("client management does not accept source networks")
		}
		return nil
	}
	if len(sources) < 1 || len(sources) > 2 {
		return errors.New("server management requires one or two sources")
	}
	kinds := make(map[string]bool, len(sources))
	interfaces := make(map[string]bool, len(sources))
	for _, source := range sources {
		if !isManagementInterface(source.Interface) {
			return errors.New("invalid or reserved management source interface")
		}
		if kinds[source.Kind] || interfaces[source.Interface] {
			return errors.New("management source kinds and interfaces must be unique")
		}
		network, err := netip.ParsePrefix(source.Network)
		if err != nil || !network.Addr().Is4() || network.Masked().String() != source.Network ||
			!network.Addr().IsGlobalUnicast() || network.Overlaps(serviceSubnet) {
			return errors.New("management source requires a canonical IPv4 unicast network outside the service subnet")
		}
		switch source.Kind {
		case ManagementLAN:
			if network.Bits() < 8 || network.Overlaps(adminSubnet) {
				return errors.New("LAN management network must be /8 or more specific and outside the administrative subnet")
			}
		case ManagementAdminWireGuard:
			if network != adminSubnet {
				return errors.New("administrative WireGuard management network must be " + AdminSubnet)
			}
		default:
			return errors.New("unknown management source kind")
		}
		kinds[source.Kind] = true
		interfaces[source.Interface] = true
	}
	return nil
}

func isManagementInterface(name string) bool {
	lower := strings.ToLower(name)
	return interfaceName.MatchString(name) && lower != Interface && lower != "lo" &&
		!strings.HasPrefix(lower, "wan") && !strings.HasPrefix(lower, "wwan") &&
		!strings.HasPrefix(lower, "pppoe-wan")
}
