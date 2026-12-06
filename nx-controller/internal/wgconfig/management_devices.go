package wgconfig

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"strings"

	"nx-controller/internal/regprotocol"
)

func validateManagementDevices(ctx context.Context, plan Plan) error {
	if plan.Role != Server || plan.Management == nil {
		return nil
	}
	for _, source := range plan.Management.Sources {
		device, err := net.InterfaceByName(source.Interface)
		if err != nil || device.Flags&net.FlagUp == 0 || device.Flags&net.FlagLoopback != 0 {
			return fmt.Errorf("management interface %q is unavailable or down", source.Interface)
		}
		if err := checkManagementAddress(device, source); err != nil {
			return err
		}
		if source.Kind == ManagementAdminWireGuard {
			data, err := run(ctx, networkCommand{"wg", []string{"show", source.Interface, "public-key"}}, nil)
			if err != nil {
				return fmt.Errorf("management interface %q must be an existing WireGuard interface", source.Interface)
			}
			if _, err := regprotocol.ParsePublicKey(strings.TrimSpace(string(data))); err != nil {
				return fmt.Errorf("management interface %q has no configured WireGuard identity", source.Interface)
			}
		}
	}
	return nil
}

func checkManagementAddress(device *net.Interface, source ManagementSource) error {
	addresses, err := device.Addrs()
	if err != nil {
		return fmt.Errorf("read addresses for management interface %q: %w", source.Interface, err)
	}
	prefix := netip.MustParsePrefix(source.Network)
	for _, address := range addresses {
		current, err := netip.ParsePrefix(address.String())
		if err != nil || current.Masked() != prefix {
			continue
		}
		if source.Kind != ManagementAdminWireGuard || current.Addr() == netip.MustParseAddr("10.251.0.1") {
			return nil
		}
	}
	return fmt.Errorf("management interface %q does not have the selected %s network address", source.Interface, prefix)
}
