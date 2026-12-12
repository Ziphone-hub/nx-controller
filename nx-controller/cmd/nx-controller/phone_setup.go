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
	"net"
	"net/netip"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"time"

	"nx-controller/internal/regprotocol"
	"nx-controller/internal/wgconfig"
)

const (
	phoneInterface = "nx_admin"
	phoneServerIP  = "10.251.0.1"
	phonePeerIP    = "10.251.0.2"
	phonePort      = "51821"
	phoneGuard     = "/etc/nftables.d/42-nx-phone-luci.nft"
	phoneTemplate  = "/usr/share/nx-controller/admin-wireguard-device-access.nft.example"
)

type phoneCommand func(string, string, ...string) (string, error)

func runPhoneSetup(ctx context.Context, args []string) error {
	flags := flag.NewFlagSet("setup-phone-wireguard", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	profilePath := flags.String("profile", "", "embedded paired BPI public profile")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if flags.NArg() != 0 || !filepath.IsAbs(*profilePath) {
		return errors.New("supply the absolute embedded BPI profile path")
	}
	ctx, cancel := context.WithTimeout(ctx, 55*time.Second)
	defer cancel()
	run := func(input, program string, arguments ...string) (string, error) {
		command := exec.CommandContext(ctx, program, arguments...)
		command.Stdin = strings.NewReader(input)
		result, err := command.Output()
		return strings.TrimSpace(string(result)), err
	}
	return setupPhoneWireGuard(ctx, *profilePath, run)
}

func setupPhoneWireGuard(ctx context.Context, profilePath string, run phoneCommand) error {
	get := func(option string) string {
		value, _ := run("", "uci", "-q", "get", option)
		return value
	}
	if get("nx_controller.admin.enabled") != "1" || get("nx_controller.admin.wireguard_phone_auto") == "0" {
		return nil
	}
	pairing, err := readPhonePairing(profilePath)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	panel, err := phonePanelAddress(get("nx_controller.admin.listen"),
		get("nx_controller.admin.tls_cert"), get("nx_controller.admin.tls_key"), pairing.CA)
	if err != nil {
		return err
	}
	allowed := get("nx_controller.admin.allow_from")
	if !phoneAddressAllowed(allowed, panel.Addr()) {
		return errors.New("the private panel address is outside its configured administrator networks")
	}
	planPath := get("nx_wireguard.main.plan_file")
	if planPath == "" {
		planPath = "/etc/nx-wireguard/plan.json"
	}
	baseline, err := readActiveManagementPlan(planPath)
	if err != nil {
		return err
	}
	if baseline.ListenPort != pairing.Port() {
		return errors.New("the active service and the published discovery endpoint use different ports")
	}
	next, err := phoneManagementPlan(baseline)
	if err != nil {
		return err
	}

	port := phonePort
	if pairing.Port() == 51821 {
		port = "51822"
	}
	endpoint := get("nx_controller.admin.wireguard_qr_endpoint")
	if endpoint != "" {
		_, configuredPort, err := net.SplitHostPort(endpoint)
		if err != nil {
			return errors.New("invalid configured phone QR endpoint")
		}
		port = configuredPort
	}
	switch get("network." + phoneInterface) {
	case "":
		if _, err := run("", "ip", "link", "show", "dev", phoneInterface); err == nil {
			return errors.New("the phone WireGuard interface name is already in use")
		}
		if err := validatePhonePort(port, pairing.Port()); err != nil {
			return err
		}
		key, err := run("", "wg", "genkey")
		if _, keyErr := regprotocol.ParsePublicKey(key); err != nil || keyErr != nil {
			return errors.New("could not create the BPI phone WireGuard identity")
		}
		batch := fmt.Sprintf("set network.%s=interface\nset network.%s.proto=wireguard\nset network.%s.listen_port=%s\nset network.%s.private_key='%s'\nadd_list network.%s.addresses='%s/24'\n",
			phoneInterface, phoneInterface, phoneInterface, port, phoneInterface, key, phoneInterface, phoneServerIP)
		if err := phoneUCI(run, "network", batch); err != nil {
			return err
		}
		if _, err := run("", "ubus", "call", "network", "reload"); err != nil {
			return errors.New("could not reload the new phone interface")
		}
	case "interface":
		port = get("network." + phoneInterface + ".listen_port")
		if get("network."+phoneInterface+".proto") != "wireguard" ||
			!slices.Contains(strings.Fields(get("network."+phoneInterface+".addresses")), phoneServerIP+"/24") ||
			get("network."+phoneInterface+".auto") == "0" {
			return errors.New("the existing phone interface conflicts with the paired profile")
		}
	default:
		return errors.New("the phone interface section conflicts with an existing network section")
	}
	if err := validatePhonePort(port, pairing.Port()); err != nil {
		return err
	}
	if endpoint == "" {
		endpoint = net.JoinHostPort(pairing.Addr().String(), port)
	}
	if _, configuredPort, err := net.SplitHostPort(endpoint); err != nil || configuredPort != port {
		return errors.New("the configured phone QR endpoint port does not match the phone interface")
	}
	if err := waitPhoneWireGuard(ctx, run, port); err != nil {
		return err
	}
	if err := setupPhoneFirewall(run, get, panel, port); err != nil {
		return err
	}
	if err := activatePhoneManagement(run, planPath, baseline, next); err != nil {
		return err
	}

	var adminBatch strings.Builder
	if !phoneAddressAllowed(allowed, netip.MustParseAddr(phonePeerIP)) {
		fmt.Fprintf(&adminBatch, "add_list nx_controller.admin.allow_from='%s/32'\n", phonePeerIP)
	}
	if get("nx_controller.admin.wireguard_qr_endpoint") == "" {
		fmt.Fprintf(&adminBatch, "set nx_controller.admin.wireguard_qr_endpoint='%s'\n", endpoint)
	}
	if get("nx_controller.admin.wireguard_qr_device_access") != "1" {
		adminBatch.WriteString("set nx_controller.admin.wireguard_qr_device_access=1\n")
	}
	if get("nx_controller.main.sync_wireguard_management") != "1" {
		adminBatch.WriteString("set nx_controller.main.sync_wireguard_management=1\n")
	}
	return phoneUCI(run, "nx_controller", adminBatch.String())
}

func validatePhonePort(value string, servicePort uint16) error {
	number, err := strconv.ParseUint(value, 10, 16)
	if err != nil || number == 0 || uint16(number) == servicePort || strconv.FormatUint(number, 10) != value {
		return errors.New("the phone interface has an invalid or conflicting UDP port")
	}
	return nil
}

func readPhonePairing(path string) (struct {
	netip.AddrPort
	CA string
}, error) {
	var result struct {
		netip.AddrPort
		CA string
	}
	file, err := os.Open(path)
	if err != nil {
		return result, err
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() > 32768 {
		return result, errors.New("invalid embedded paired BPI profile file")
	}
	var profile publicEnrollmentProfile
	decoder := json.NewDecoder(io.LimitReader(file, 32769))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&profile); err != nil || decoder.Decode(new(any)) != io.EOF || profile.Version != 1 {
		return result, errors.New("invalid embedded paired BPI public profile")
	}
	web, webErr := url.Parse(profile.ControllerURL)
	endpoint, endpointErr := netip.ParseAddrPort(profile.Endpoint)
	_, keyErr := regprotocol.ParsePublicKey(profile.ServerKey)
	if webErr != nil || web.Scheme != "https" || web.Hostname() == "" || web.User != nil ||
		(web.Path != "" && web.Path != "/") || web.RawQuery != "" || web.ForceQuery || web.Fragment != "" ||
		endpointErr != nil || !endpoint.Addr().Is4() || !endpoint.Addr().IsGlobalUnicast() || endpoint.Port() == 0 || keyErr != nil {
		return result, errors.New("invalid paired BPI controller or WireGuard endpoint")
	}
	result.AddrPort, result.CA = endpoint, profile.CA
	return result, nil
}

func phonePanelAddress(listeners, certPath, keyPath, ca string) (netip.AddrPort, error) {
	var address netip.AddrPort
	for _, listen := range strings.Fields(listeners) {
		bind, err := netip.ParseAddrPort(listen)
		if err == nil && bind.Addr().Is4() && bind.Addr().IsPrivate() && bind.Port() != 0 {
			address = bind
			break
		}
	}
	if !address.IsValid() {
		return address, errors.New("the paired BPI does not have a private IPv4 panel listener")
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM([]byte(ca)) {
		return address, errors.New("invalid paired BPI CA")
	}
	pair, err := tls.LoadX509KeyPair(certPath, keyPath)
	if err != nil || pair.Leaf == nil {
		return address, errors.New("could not load the paired BPI panel certificate")
	}
	intermediates := x509.NewCertPool()
	for _, der := range pair.Certificate[1:] {
		if certificate, err := x509.ParseCertificate(der); err == nil {
			intermediates.AddCert(certificate)
		}
	}
	if _, err := pair.Leaf.Verify(x509.VerifyOptions{
		Roots: roots, Intermediates: intermediates, DNSName: address.Addr().String(),
	}); err != nil {
		return address, errors.New("the panel certificate does not cover its private IP under the paired BPI CA")
	}
	return address, nil
}

func phoneAddressAllowed(allowed string, address netip.Addr) bool {
	for _, entry := range strings.Fields(allowed) {
		if prefix, err := netip.ParsePrefix(entry); err == nil && prefix.Contains(address) {
			return true
		}
	}
	return false
}

func phoneManagementPlan(plan wgconfig.Plan) (wgconfig.Plan, error) {
	if plan.Role != wgconfig.Server {
		return plan, errors.New("the paired BPI needs a WireGuard server plan")
	}
	if plan.Management == nil {
		plan.Management = &wgconfig.Management{RegistryPolicy: true}
	} else {
		management := *plan.Management
		management.Sources = slices.Clone(management.Sources)
		plan.Management = &management
		if !management.RegistryPolicy {
			return plan, errors.New("phone access requires registry-managed device destinations")
		}
	}
	for _, source := range plan.Management.Sources {
		if source.Kind == wgconfig.ManagementAdminWireGuard {
			if source.Interface != phoneInterface {
				return plan, errors.New("a different administrative WireGuard interface already manages devices")
			}
			return plan, plan.Validate()
		}
	}
	plan.Management.Sources = append(plan.Management.Sources, wgconfig.ManagementSource{
		Kind: wgconfig.ManagementAdminWireGuard, Interface: phoneInterface, Network: wgconfig.AdminSubnet,
	})
	return plan, plan.Validate()
}

func waitPhoneWireGuard(ctx context.Context, run phoneCommand, port string) error {
	for attempt := 0; attempt < 12; attempt++ {
		live, _ := run("", "wg", "show", phoneInterface, "listen-port")
		addresses, _ := run("", "ip", "-4", "-o", "address", "show", "dev", phoneInterface)
		if live == port && slices.Contains(strings.Fields(addresses), phoneServerIP+"/24") {
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(time.Second):
		}
	}
	return errors.New("the configured phone WireGuard interface did not start")
}

func setupPhoneFirewall(run phoneCommand, get func(string) string, panel netip.AddrPort, port string) error {
	firewall, err := run("", "uci", "-X", "show", "firewall")
	if err != nil {
		return errors.New("could not read the BPI firewall zones")
	}
	section, err := findPhoneFirewallZone(firewall, get)
	if err != nil {
		return err
	}
	var batch strings.Builder
	if section == "" {
		section = "firewall.nx_phone_zone"
		if get(section) != "" {
			return errors.New("the managed phone firewall zone name is already in use")
		}
		fmt.Fprintf(&batch, "set %[1]s=zone\nset %[1]s.name=nx_admin\nadd_list %[1]s.network=nx_admin\nset %[1]s.input=REJECT\nset %[1]s.output=ACCEPT\nset %[1]s.forward=REJECT\n", section)
	} else if get(section+".network") != phoneInterface || get(section+".input") != "REJECT" ||
		get(section+".forward") != "REJECT" {
		return errors.New("the existing phone firewall zone must restrict input and forwarding")
	}
	type option struct{ name, value string }
	type rule struct {
		section string
		options []option
	}
	for _, item := range []rule{
		{"firewall.nx_phone_handshake", []option{{"name", "Allow NX phone WireGuard"}, {"src", "wan"},
			{"family", "ipv4"}, {"proto", "udp"}, {"dest_port", port}, {"target", "ACCEPT"}}},
		{"firewall.nx_phone_panel", []option{{"name", "Allow NX panel from phone"}, {"src", "nx_admin"},
			{"family", "ipv4"}, {"src_ip", phonePeerIP + "/32"}, {"proto", "tcp"},
			{"dest_ip", panel.Addr().String()}, {"dest_port", strconv.Itoa(int(panel.Port()))}, {"target", "ACCEPT"}}},
	} {
		current := get(item.section)
		if current != "" && current != "rule" {
			return errors.New("a managed phone firewall rule name conflicts with the current configuration")
		}
		if current != "" && (get(item.section+".name") != item.options[0].value || get(item.section+".enabled") == "0") {
			return errors.New("a customized phone firewall rule must be managed manually")
		}
		var changes strings.Builder
		for _, field := range item.options {
			if get(item.section+"."+field.name) != field.value {
				fmt.Fprintf(&changes, "set %s.%s='%s'\n", item.section, field.name, field.value)
			}
		}
		if current == "" {
			fmt.Fprintf(&batch, "set %s=rule\n", item.section)
		}
		batch.WriteString(changes.String())
	}
	template, err := os.ReadFile(phoneTemplate)
	if err != nil {
		return errors.New("could not read the shipped phone isolation rules")
	}
	guard, err := os.ReadFile(phoneGuard)
	newGuard := errors.Is(err, os.ErrNotExist)
	if !newGuard && (err != nil || !bytes.Equal(guard, template)) {
		return errors.New("an existing custom phone isolation include must be preserved")
	}
	if newGuard {
		file, err := os.OpenFile(phoneGuard, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0644)
		if err != nil {
			return err
		}
		if _, err := file.Write(template); err != nil {
			_ = file.Close()
			_ = os.Remove(phoneGuard)
			return err
		}
		if err := file.Close(); err != nil {
			_ = os.Remove(phoneGuard)
			return err
		}
	}
	if err := phoneUCI(run, "firewall", batch.String()); err != nil {
		return err
	}
	ready := func() bool {
		guard, _ := run("", "nft", "list", "chain", "inet", "fw4", "nx_phone_luci_guard")
		wan, _ := run("", "nft", "list", "chain", "inet", "fw4", "input_wan")
		phone, _ := run("", "nft", "list", "chain", "inet", "fw4", "input_nx_admin")
		return strings.Contains(guard, "NX iPhone service access boundary") &&
			strings.Contains(wan, "Allow NX phone WireGuard") && strings.Contains(phone, "Allow NX panel from phone")
	}
	if newGuard || batch.Len() != 0 || !ready() {
		if _, err := run("", "/etc/init.d/firewall", "reload"); err != nil {
			return errors.New("could not reload phone firewall policy")
		}
		if !ready() {
			return errors.New("phone restrictions and input rules are not active")
		}
	}
	return nil
}

func findPhoneFirewallZone(firewall string, get func(string) string) (string, error) {
	var section string
	for line := range strings.Lines(firewall) {
		name, value, ok := strings.Cut(strings.TrimSpace(line), "=")
		if !ok || value != "'nx_admin'" || !strings.HasSuffix(name, ".name") {
			continue
		}
		candidate := strings.TrimSuffix(name, ".name")
		if get(candidate) != "zone" {
			continue
		}
		if section != "" {
			return "", errors.New("duplicate phone firewall zones")
		}
		section = candidate
	}
	return section, nil
}

func phoneUCI(run phoneCommand, config, batch string) error {
	if batch == "" {
		return nil
	}
	pending, err := run("", "uci", "changes", config)
	if err != nil || pending != "" {
		return fmt.Errorf("uncommitted %s settings prevent automatic phone setup", config)
	}
	delta, err := os.MkdirTemp("", "nx-phone-uci-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(delta)
	if _, err := run(batch, "uci", "-P", delta, "batch"); err != nil {
		return fmt.Errorf("could not stage phone %s settings", config)
	}
	if _, err := run("", "uci", "-p", delta, "commit", config); err != nil {
		return fmt.Errorf("could not save phone %s settings", config)
	}
	return nil
}

func activatePhoneManagement(run phoneCommand, path string, baseline, next wgconfig.Plan) error {
	active, _ := readActiveManagementPlan(enrollmentActivePlan)
	if reflect.DeepEqual(active, next) {
		return nil
	}
	changed := !reflect.DeepEqual(baseline, next)
	if changed {
		guard, err := net.Listen("unix", "@nx-controller-enrollment-peers-v1")
		if err != nil {
			return errors.New("phone setup is waiting for the enrollment peer writer")
		}
		defer guard.Close()
		if err := publishEnrollmentPlan(path, baseline, next); err != nil {
			return err
		}
	}
	if _, err := run("", "/etc/init.d/nx-wireguard", "reload"); err != nil {
		if changed {
			return errors.Join(errors.New("could not activate the phone management route"), publishEnrollmentPlan(path, next, baseline))
		}
		return errors.New("could not restore the phone management route")
	}
	return nil
}
