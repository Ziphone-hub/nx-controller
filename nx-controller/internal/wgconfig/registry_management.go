package wgconfig

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"strings"
)

// RenewRegistryManagement atomically updates the permissions in the two
// firewall tables. Reading the registry while holding the service lock keeps
// concurrent publishers ordered with each other and with service reloads.
func RenewRegistryManagement(ctx context.Context, plan Plan, readRegistry func(context.Context) ([]Peer, error)) error {
	if !registryManagementPolicy(plan) {
		return errors.New("the active WireGuard plan does not use registry management")
	}
	guard, err := lock()
	if err != nil {
		return err
	}
	defer guard.Close()
	if err := status(ctx, plan, Underlay{}, false); err != nil {
		return err
	}
	var allowed []string
	var stateErr error
	if readRegistry != nil {
		var active []byte
		active, stateErr = run(ctx, networkCommand{"wg", []string{"show", Interface, "allowed-ips"}}, nil)
		if stateErr == nil {
			var registered []Peer
			registered, stateErr = readRegistry(ctx)
			if stateErr == nil {
				allowed = registryManagementAddresses(plan, registered, string(active))
			}
		}
	}
	tables := []string{Interface, "fw4"}
	var transaction strings.Builder
	for _, table := range tables {
		fmt.Fprintf(&transaction, "flush set inet %s %s\n", table, registryManagementSet)
		if len(allowed) != 0 {
			fmt.Fprintf(&transaction, "add element inet %s %s { %s }\n",
				table, registryManagementSet, strings.Join(allowed, ", "))
		}
	}
	err = mutate(ctx, networkCommand{"nft", []string{"-f", "-"}}, []byte(transaction.String()))
	if err != nil {
		// If a layer disappeared, revoke any grants in the other one.
		// Never renew a single layer. Expiry covers failure to reach nft.
		for _, table := range tables {
			_ = mutate(ctx, networkCommand{"nft", []string{"flush", "set", "inet", table, registryManagementSet}}, nil)
		}
	}
	return errors.Join(stateErr, err)
}

func registryManagementAddresses(plan Plan, registered []Peer, active string) []string {
	livePeers := make(map[string]string)
	for line := range strings.SplitSeq(active, "\n") {
		fields := strings.Fields(line)
		if len(fields) == 2 {
			livePeers[fields[0]] = fields[1]
		}
	}
	registry := make(map[string]string, len(registered))
	for _, peer := range registered {
		if !peer.Blocked {
			registry[peer.PublicKey] = peer.AllowedIP
		}
	}
	var allowed []string
	for _, peer := range plan.Peers {
		if registry[peer.PublicKey] == peer.AllowedIP && livePeers[peer.PublicKey] == peer.AllowedIP {
			// Status has validated all entries in the active plan as IPv4 /32.
			allowed = append(allowed, netip.MustParsePrefix(peer.AllowedIP).Addr().String())
		}
	}
	return allowed
}
