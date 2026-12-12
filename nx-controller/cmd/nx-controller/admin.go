package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"os"
	"time"
	"unicode/utf8"

	"nx-controller/internal/adminauth"
	"nx-controller/internal/adminpanel"
	"nx-controller/internal/registry"
	"nx-controller/internal/wgconfig"
)

var privateAdminNetworks = []netip.Prefix{
	netip.MustParsePrefix("127.0.0.0/8"), netip.MustParsePrefix("10.0.0.0/8"),
	netip.MustParsePrefix("172.16.0.0/12"), netip.MustParsePrefix("192.168.0.0/16"),
	netip.MustParsePrefix("::1/128"), netip.MustParsePrefix("fc00::/7"),
}

var serviceWireGuardNetwork = netip.MustParsePrefix(wgconfig.ServiceSubnet)

func runAdmin(ctx context.Context, args []string, in io.Reader, out io.Writer) error {
	flags := flag.NewFlagSet(args[0], flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	path := flags.String("database", "", "existing registry database")
	var binds []netip.AddrPort
	var allowed []netip.Prefix
	var cert, key, sshHostKeys string
	var luciZone, luciCA, wireGuardQREndpoint string
	var probe, wireGuardQRDevices bool
	if args[0] == "serve-admin" {
		flags.Func("listen", "private HTTPS IP:PORT (repeatable)", func(value string) error {
			bind, err := netip.ParseAddrPort(value)
			if err != nil || bind.Port() == 0 || bind.Addr().Zone() != "" || bind.Addr().Is4In6() {
				return errors.New("use a literal private IP and a nonzero port")
			}
			binds = append(binds, bind)
			return nil
		})
		flags.Func("allow-from", "private administrator network CIDR (repeatable)", func(value string) error {
			network, err := netip.ParsePrefix(value)
			if err != nil || !isAdminNetwork(network) {
				return errors.New("use a canonical private or loopback CIDR outside the service WireGuard network")
			}
			allowed = append(allowed, network)
			return nil
		})
		flags.StringVar(&cert, "tls-cert", "", "PEM certificate chain")
		flags.StringVar(&key, "tls-key", "", "PEM private key")
		flags.StringVar(&sshHostKeys, "ssh-host-keys", "", "trusted Netis SSH host-key fingerprints (JSON)")
		flags.StringVar(&luciZone, "luci-zone", "", "private DNS zone for separate LuCI origins")
		flags.StringVar(&luciCA, "luci-router-ca", "", "trusted CA bundle for Netis LuCI HTTPS")
		flags.StringVar(&wireGuardQREndpoint, "wireguard-qr-endpoint", "", "public host:port of the separate nx_admin tunnel used for phone QR enrollment")
		flags.BoolVar(&wireGuardQRDevices, "wireguard-qr-device-access", false, "include the NX service route in phone profiles for LuCI access")
		flags.BoolVar(&probe, "probe-wireguard", false, "probe registered service addresses through nxsvc")
	}
	if err := flags.Parse(args[1:]); err != nil {
		return err
	}
	if *path == "" || flags.NArg() != 0 {
		return errors.New("supply exactly one database with -database PATH")
	}
	if args[0] == "set-admin-password" {
		return setAdminPassword(ctx, *path, in, out)
	}
	if len(binds) == 0 || len(allowed) == 0 || cert == "" || key == "" {
		return errors.New("supply -listen, -allow-from, -tls-cert and -tls-key")
	}
	for _, bind := range binds {
		if !inAdminNetworks(bind.Addr(), allowed) {
			return fmt.Errorf("listen address %s must belong to an allowed private network", bind.Addr())
		}
	}
	pair, err := tls.LoadX509KeyPair(cert, key)
	if err != nil {
		return fmt.Errorf("load administration TLS certificate: %w", err)
	}
	openCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	store, err := openExistingRegistry(openCtx, *path)
	if err != nil {
		return err
	}
	defer store.Close()
	credential, err := store.AdminCredential(openCtx)
	if errors.Is(err, registry.ErrNotFound) || (err == nil && credential == "") {
		return errors.New("configure an administrator password with set-admin-password first")
	}
	if err != nil {
		return err
	}
	cancel()
	var check adminpanel.Probe
	if probe {
		check = adminpanel.WireGuardProbe
	}
	sessionCtx, stopSessions := context.WithCancel(ctx)
	defer stopSessions()
	terminal, err := readAdminTerminal(sessionCtx, sshHostKeys)
	if err != nil {
		return err
	}
	luci, err := readAdminLuci(sessionCtx, luciZone, luciCA, binds, pair)
	if err != nil {
		return err
	}
	var phoneWireGuard *adminpanel.AdminWireGuard
	if wireGuardQREndpoint != "" {
		if !inAdminNetworks(netip.MustParseAddr("10.251.0.2"), allowed) {
			return errors.New("WireGuard QR requires 10.251.0.2 in -allow-from")
		}
		var panelAddress netip.AddrPort
		for _, bind := range binds {
			if bind.Addr().Is4() && !bind.Addr().IsLoopback() {
				panelAddress = bind
				break
			}
		}
		phoneWireGuard, err = adminpanel.NewAdminWireGuard(wireGuardQREndpoint, panelAddress, wireGuardQRDevices)
		if err != nil {
			return err
		}
	}
	return serveAdmin(ctx, binds, pair, adminpanel.NewWithAdminWireGuard(store, allowed, check, terminal, luci, phoneWireGuard))
}

func readAdminLuci(ctx context.Context, zone, caPath string, binds []netip.AddrPort, tlsPair tls.Certificate) (*adminpanel.LuciProxy, error) {
	if zone == "" && caPath == "" {
		return nil, nil
	}
	if zone == "" || caPath == "" {
		return nil, errors.New("supply both -luci-zone and -luci-router-ca")
	}
	file, err := os.Open(caPath)
	if err != nil {
		return nil, fmt.Errorf("open LuCI router CA file: %w", err)
	}
	defer file.Close()
	const maxCABytes = 1024 * 1024
	data, err := io.ReadAll(io.LimitReader(file, maxCABytes+1))
	if err != nil {
		return nil, fmt.Errorf("read LuCI router CA file: %w", err)
	}
	if len(data) > maxCABytes {
		return nil, errors.New("LuCI router CA file is too large")
	}
	ports := make([]uint16, 0, len(binds))
	for _, bind := range binds {
		ports = append(ports, bind.Port())
	}
	proxy, err := adminpanel.NewLuciProxy(ctx, zone, ports, data)
	if err != nil {
		return nil, err
	}
	leaf := tlsPair.Leaf
	if leaf == nil && len(tlsPair.Certificate) != 0 {
		leaf, err = x509.ParseCertificate(tlsPair.Certificate[0])
		if err != nil {
			return nil, err
		}
	}
	if err := proxy.CheckCertificate(leaf); err != nil {
		return nil, err
	}
	return proxy, nil
}

func readAdminTerminal(ctx context.Context, path string) (*adminpanel.Terminal, error) {
	if path == "" {
		return nil, nil
	}
	info, err := os.Lstat(path)
	if err != nil {
		return nil, fmt.Errorf("open SSH host-key file: %w", err)
	}
	if !info.Mode().IsRegular() {
		return nil, errors.New("SSH host-key file must be a regular file")
	}
	file, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("open SSH host-key file: %w", err)
	}
	defer file.Close()
	return adminpanel.ReadTerminal(ctx, file)
}

func isAdminNetwork(network netip.Prefix) bool {
	if network != network.Masked() || serviceWireGuardNetwork.Overlaps(network) {
		return false
	}
	for _, private := range privateAdminNetworks {
		if network.Bits() >= private.Bits() && private.Contains(network.Addr()) {
			return true
		}
	}
	return false
}

func inAdminNetworks(address netip.Addr, networks []netip.Prefix) bool {
	for _, network := range networks {
		if network.Contains(address) {
			return true
		}
	}
	return false
}

func setAdminPassword(ctx context.Context, path string, in io.Reader, out io.Writer) error {
	value, err := io.ReadAll(io.LimitReader(in, 259))
	defer clear(value)
	if err != nil {
		return errors.New("read administrator password from stdin")
	}
	if bytes.HasSuffix(value, []byte("\n")) {
		value = bytes.TrimSuffix(bytes.TrimSuffix(value, []byte("\n")), []byte("\r"))
	}
	if bytes.ContainsAny(value, "\r\n\x00") || !utf8.Valid(value) {
		return errors.New("supply one UTF-8 password on stdin")
	}
	credential, err := adminauth.HashPassword(string(value))
	if err != nil {
		return err
	}
	store, err := openExistingRegistry(ctx, path)
	if err != nil {
		return err
	}
	defer store.Close()
	if err := store.SetAdminCredential(ctx, credential); err != nil {
		return err
	}
	return json.NewEncoder(out).Encode(map[string]string{"status": "updated"})
}

func serveAdmin(ctx context.Context, binds []netip.AddrPort, pair tls.Certificate, handler http.Handler) error {
	listeners := make([]net.Listener, 0, len(binds))
	var config net.ListenConfig
	for _, bind := range binds {
		listener, err := config.Listen(ctx, "tcp", bind.String())
		if err != nil {
			return fmt.Errorf("bind administration HTTPS on %s: %w", bind, err)
		}
		defer listener.Close()
		listeners = append(listeners, listener)
	}
	server := &http.Server{
		Handler: handler, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 10 * time.Second,
		WriteTimeout: 55 * time.Second, IdleTimeout: 60 * time.Second, MaxHeaderBytes: 8192,
		TLSConfig: &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{pair}},
		ErrorLog:  log.New(io.Discard, "", 0),
	}
	defer server.Close()
	done := make(chan error, len(listeners))
	for _, listener := range listeners {
		go func() { done <- server.ServeTLS(listener, "", "") }()
	}
	select {
	case err := <-done:
		return err
	case <-ctx.Done():
		shutdown, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		return server.Shutdown(shutdown)
	}
}
