// Package wgconfig describes the isolated NX Controller service tunnel.
package wgconfig

import (
	"bytes"
	"errors"
	"fmt"
	"net/netip"

	"nx-controller/internal/regprotocol"
)

const (
	Version       = 1
	Server        = "server"
	Client        = "client"
	ServerAddress = "10.250.0.1/32"
	ServiceSubnet = "10.250.0.0/20"
	DefaultPort   = 51820
	Keepalive     = 25
)

var (
	serviceSubnet = netip.MustParsePrefix(ServiceSubnet)
	serviceServer = netip.MustParsePrefix(ServerAddress).Addr()
)

type Plan struct {
	Version    int         `json:"version"`
	Role       string      `json:"role"`
	Address    string      `json:"address"`
	ListenPort uint16      `json:"listen_port,omitempty"`
	JobPort    uint16      `json:"job_port,omitempty"`
	JobVersion int         `json:"job_version,omitempty"`
	Peers      []Peer      `json:"peers"`
	Management *Management `json:"management,omitempty"`
}

type Peer struct {
	PublicKey           string `json:"public_key"`
	AllowedIP           string `json:"allowed_ip"`
	Endpoint            string `json:"endpoint,omitempty"`
	PersistentKeepalive int    `json:"persistent_keepalive,omitempty"`
	Blocked             bool   `json:"blocked,omitempty"`
}

func NewClient(address, serverKey, endpoint string) (Plan, error) {
	addr, err := netip.ParseAddr(address)
	if err != nil || !IsClientAddress(addr) {
		return Plan{}, errors.New("client address must be an assigned IPv4 address in " + ServiceSubnet)
	}
	plan := Plan{
		Version: Version, Role: Client, Address: netip.PrefixFrom(addr, 32).String(),
		Peers: []Peer{{PublicKey: serverKey, AllowedIP: ServerAddress, Endpoint: endpoint, PersistentKeepalive: Keepalive}},
	}
	return plan, plan.Validate()
}

// IsClientAddress reports whether the address can be assigned to a service peer.
func IsClientAddress(addr netip.Addr) bool {
	return addr.Is4() && serviceSubnet.Contains(addr) && addr.Compare(serviceServer) > 0 &&
		addr != netip.AddrFrom4([4]byte{10, 250, 15, 255})
}

// IsJobPort reserves the standard SSH and LuCI ports for their own policies.
func IsJobPort(port uint16) bool {
	return port != 0 && port != 22 && port != 80 && port != 443
}

func ParseEndpoint(value string) (netip.AddrPort, error) {
	endpoint, err := netip.ParseAddrPort(value)
	if err != nil || !endpoint.Addr().Is4() || !endpoint.Addr().IsGlobalUnicast() ||
		serviceSubnet.Contains(endpoint.Addr()) || endpoint.Port() == 0 || endpoint.String() != value {
		return netip.AddrPort{}, errors.New("endpoint must be a canonical underlay IPv4 address and UDP port")
	}
	return endpoint, nil
}

func (plan Plan) Validate() error {
	if plan.Version != Version {
		return errors.New("unsupported WireGuard plan version")
	}
	local, err := netip.ParsePrefix(plan.Address)
	if err != nil || local.Bits() != 32 || local.String() != plan.Address {
		return errors.New("local WireGuard address must be a canonical IPv4 /32")
	}
	if plan.JobPort != 0 && !IsJobPort(plan.JobPort) {
		return errors.New("the private job port cannot be a standard SSH or LuCI port")
	}
	if plan.JobVersion < 0 || (plan.Role != Client && plan.JobVersion != 0) {
		return errors.New("only a client can carry a nonnegative job configuration version")
	}
	switch plan.Role {
	case Server:
		if plan.Address != ServerAddress || plan.ListenPort == 0 || len(plan.Peers) > 500 {
			return errors.New("invalid server address, listen port or number of peers")
		}
	case Client:
		if !IsClientAddress(local.Addr()) || plan.ListenPort != 0 || len(plan.Peers) != 1 {
			return errors.New("invalid client address, listen port or number of peers")
		}
	default:
		return errors.New("unknown WireGuard role")
	}
	keys := make(map[string]bool, len(plan.Peers))
	routes := make(map[string]bool, len(plan.Peers))
	for _, peer := range plan.Peers {
		key, err := regprotocol.ParsePublicKey(peer.PublicKey)
		if err != nil || bytes.Equal(key.Bytes(), make([]byte, 32)) || keys[peer.PublicKey] {
			return errors.New("invalid or duplicate WireGuard public key")
		}
		allowed, err := netip.ParsePrefix(peer.AllowedIP)
		if err != nil || allowed.Bits() != 32 || allowed.String() != peer.AllowedIP || routes[peer.AllowedIP] {
			return errors.New("invalid or duplicate WireGuard peer route")
		}
		if plan.Role == Server {
			if !IsClientAddress(allowed.Addr()) || peer.Endpoint != "" || peer.PersistentKeepalive != 0 {
				return errors.New("server peers require an assigned client /32 and learn the returning endpoint")
			}
		} else {
			if peer.AllowedIP != ServerAddress || peer.PersistentKeepalive != Keepalive || peer.Blocked {
				return errors.New("client peer requires only the service server /32 and 25-second keepalive")
			}
			if _, err := ParseEndpoint(peer.Endpoint); err != nil {
				return err
			}
		}
		keys[peer.PublicKey], routes[peer.AllowedIP] = true, true
	}
	return plan.validateManagement()
}

// KernelConfig formats arguments for wg setconf. The caller keeps this byte
// slice in memory and passes it through stdin, including the private key.
func (plan Plan) KernelConfig(privateKey string) ([]byte, error) {
	if err := plan.Validate(); err != nil {
		return nil, err
	}
	identity, err := regprotocol.ParsePrivateKey(privateKey)
	if err != nil {
		return nil, errors.New("invalid local WireGuard private key")
	}
	for _, peer := range plan.Peers {
		public, _ := regprotocol.ParsePublicKey(peer.PublicKey)
		if identity.PublicKey().Equal(public) {
			return nil, errors.New("local WireGuard key cannot also be a peer")
		}
		shared, err := identity.ECDH(public)
		if err != nil {
			return nil, errors.New("invalid WireGuard peer point")
		}
		clear(shared)
	}

	var config bytes.Buffer
	fmt.Fprintf(&config, "[Interface]\nPrivateKey = %s\n", privateKey)
	if plan.Role == Server {
		fmt.Fprintf(&config, "ListenPort = %d\n", plan.ListenPort)
	} else {
		fmt.Fprintf(&config, "FwMark = %s\n", Mark)
	}
	for _, peer := range plan.Peers {
		fmt.Fprintf(&config, "\n[Peer]\nPublicKey = %s\nAllowedIPs = %s\n", peer.PublicKey, peer.AllowedIP)
		if peer.Endpoint != "" {
			fmt.Fprintf(&config, "Endpoint = %s\nPersistentKeepalive = %d\n", peer.Endpoint, peer.PersistentKeepalive)
		}
	}
	return config.Bytes(), nil
}
