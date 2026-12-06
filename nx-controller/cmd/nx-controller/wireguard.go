package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"

	"nx-controller/internal/registry"
	"nx-controller/internal/wgconfig"
)

func runWireGuardPlan(ctx context.Context, args []string, out io.Writer) error {
	flags := flag.NewFlagSet("wireguard-plan", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	path := flags.String("database", "", "existing registry database")
	port := flags.Uint("listen-port", wgconfig.DefaultPort, "service WireGuard UDP port")
	jobPort := flags.Uint("job-port", 0, "private WireGuard job API TCP port (0 disables access)")
	lanInterface := flags.String("lan-interface", "", "management LAN interface")
	lanSubnet := flags.String("lan-subnet", "", "management LAN IPv4 network")
	adminInterface := flags.String("admin-interface", "", "administrative WireGuard interface")
	registryPolicy := flags.Bool("registry-management", false, "let the local registry control direct SSH and LuCI")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if flags.NArg() != 0 || *path == "" || *port == 0 || *port > 65535 {
		return errors.New("supply -database PATH and optionally -listen-port 1–65535")
	}
	if *jobPort > 65535 || (*jobPort != 0 && !wgconfig.IsJobPort(uint16(*jobPort))) {
		return errors.New("supply a valid private -job-port outside standard SSH and LuCI ports")
	}
	if (*lanInterface == "") != (*lanSubnet == "") {
		return errors.New("supply -lan-interface and -lan-subnet together")
	}
	if *registryPolicy && *lanInterface == "" && *adminInterface == "" {
		return errors.New("-registry-management requires a configured management source")
	}
	store, err := openExistingRegistry(ctx, *path)
	if err != nil {
		return err
	}
	defer store.Close()
	peers, err := store.WireGuardPeers(ctx)
	if err != nil {
		return err
	}
	plan := wgconfig.Plan{
		Version: wgconfig.Version, Role: wgconfig.Server, Address: wgconfig.ServerAddress,
		ListenPort: uint16(*port), JobPort: uint16(*jobPort), Peers: make([]wgconfig.Peer, 0, len(peers)),
	}
	for _, peer := range peers {
		plan.Peers = append(plan.Peers, wgconfig.Peer{PublicKey: peer.PublicKey, AllowedIP: peer.Address + "/32", Blocked: peer.Blocked})
	}
	if *lanInterface != "" || *adminInterface != "" {
		plan.Management = &wgconfig.Management{RegistryPolicy: *registryPolicy}
		if *lanInterface != "" {
			plan.Management.Sources = append(plan.Management.Sources, wgconfig.ManagementSource{
				Kind: wgconfig.ManagementLAN, Interface: *lanInterface, Network: *lanSubnet,
			})
		}
		if *adminInterface != "" {
			plan.Management.Sources = append(plan.Management.Sources, wgconfig.ManagementSource{
				Kind: wgconfig.ManagementAdminWireGuard, Interface: *adminInterface, Network: wgconfig.AdminSubnet,
			})
		}
	}
	if err := plan.Validate(); err != nil {
		return err
	}
	return json.NewEncoder(out).Encode(plan)
}

func runSetDeviceBlocked(ctx context.Context, args []string, out io.Writer) error {
	flags := flag.NewFlagSet("set-device-blocked", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	path := flags.String("database", "", "existing registry database")
	mac := flags.String("mac", "", "device WAN MAC address")
	value := flags.String("blocked", "", "true to block remote management or false to allow it")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if flags.NArg() != 0 || *path == "" || *mac == "" || (*value != "true" && *value != "false") {
		return errors.New("supply -database PATH -mac MAC -blocked true|false")
	}
	store, err := openExistingRegistry(ctx, *path)
	if err != nil {
		return err
	}
	defer store.Close()
	blocked := *value == "true"
	if err := store.SetDeviceBlocked(ctx, *mac, blocked); err != nil {
		return err
	}
	return json.NewEncoder(out).Encode(struct {
		Blocked bool `json:"blocked"`
	}{Blocked: blocked})
}

func openExistingRegistry(ctx context.Context, path string) (*registry.Store, error) {
	file, err := os.Lstat(path)
	if err != nil {
		return nil, fmt.Errorf("open existing registry: %w", err)
	}
	if !file.Mode().IsRegular() {
		return nil, errors.New("registry must be a regular file")
	}
	return registry.Open(ctx, path)
}
