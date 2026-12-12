package wgconfig

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os/exec"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"time"
)

const (
	Interface = "nxsvc"
	// Keep Podkop's routing bit (0x00100000) clear.
	Mark           = "0x4e480007"
	underlayTable  = "250"
	overlayTable   = "251"
	underlayRule   = "10"
	overlayRule    = "11"
	interfaceOwner = "nx-controller-wireguard/v1/"
)

type Underlay struct {
	Interface string
	Gateway   string
}

type networkCommand struct {
	tool string
	args []string
}

type change struct {
	apply networkCommand
	undo  networkCommand
	match policyObject
}

type policyObject struct {
	table, destination, device, source, gateway, kind string
	priority, mark                                    string
}

type observedPolicy struct {
	rules, routes []map[string]json.RawMessage
}

type linkInfo struct {
	Name  string   `json:"ifname"`
	Alias string   `json:"ifalias"`
	Flags []string `json:"flags"`
}

type routingRule struct {
	Priority int             `json:"priority"`
	Table    json.RawMessage `json:"table"`
	FwMark   string          `json:"fwmark"`
	FwMask   string          `json:"fwmask"`
}

type routeInfo struct {
	Destination string          `json:"dst"`
	Table       json.RawMessage `json:"table"`
}

var interfaceName = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.-]{0,14}$`)

var (
	ErrLinkNotFound = errors.New("the service WireGuard interface is absent")
	ErrLinkMismatch = errors.New("the service WireGuard interface is down or belongs to a different plan or WAN")
)

func validateUnderlayArguments(plan Plan, wan Underlay) error {
	if plan.Role == Server {
		if wan != (Underlay{}) {
			return errors.New("WAN arguments apply to the client only")
		}
		return nil
	}
	if !interfaceName.MatchString(wan.Interface) || wan.Interface == Interface {
		return errors.New("specify a physical WAN interface with -wan-if")
	}
	if wan.Gateway != "" {
		gateway, err := netip.ParseAddr(wan.Gateway)
		if err != nil || !gateway.Is4() || !gateway.IsGlobalUnicast() || serviceSubnet.Contains(gateway) {
			return errors.New("WAN gateway must be an IPv4 underlay address")
		}
	}
	return nil
}

func validateUnderlay(plan Plan, wan Underlay) error {
	if err := validateUnderlayArguments(plan, wan); err != nil || plan.Role == Server {
		return err
	}
	device, err := net.InterfaceByName(wan.Interface)
	if err != nil || device.Flags&net.FlagLoopback != 0 || device.Flags&net.FlagUp == 0 {
		return errors.New("WAN interface is unavailable, down or loopback")
	}
	return nil
}

func ip(args ...string) networkCommand {
	return networkCommand{"ip", args}
}

func run(ctx context.Context, call networkCommand, input []byte) ([]byte, error) {
	command := exec.CommandContext(ctx, call.tool, call.args...)
	if input != nil {
		command.Stdin = bytes.NewReader(input)
	}
	out, err := command.CombinedOutput()
	if err != nil {
		if call.tool == "wg" && len(call.args) > 0 && call.args[0] == "setconf" {
			return nil, fmt.Errorf("wg setconf failed: %w", err)
		}
		return nil, fmt.Errorf("%s %s: %w: %s", call.tool, strings.Join(call.args, " "), err, strings.TrimSpace(string(out)))
	}
	return out, nil
}

func jsonCommand[T any](ctx context.Context, call networkCommand) ([]T, error) {
	output, err := run(ctx, call, nil)
	if err != nil {
		return nil, err
	}
	var result []T
	if err := json.Unmarshal(output, &result); err != nil {
		return nil, fmt.Errorf("invalid output from %s: %w", call.tool, err)
	}
	return result, nil
}

func checks(ctx context.Context, client, verifyRoundTrip bool) error {
	for _, tool := range []string{"ip", "wg", "nft"} {
		if _, err := exec.LookPath(tool); err != nil {
			return fmt.Errorf("missing required command %s", tool)
		}
	}
	if client && verifyRoundTrip {
		if _, err := exec.LookPath("ping"); err != nil {
			return errors.New("missing ping for authenticated tunnel check")
		}
	}
	if present, err := serviceFirewallPresent(ctx); err != nil {
		return err
	} else if present {
		return errors.New("the reserved service WireGuard firewall table already exists")
	}
	rules, err := jsonCommand[routingRule](ctx, ip("-j", "-N", "-4", "rule", "show"))
	if err != nil {
		return err
	}
	for _, rule := range rules {
		if (rule.Priority > 0 && rule.Priority <= 11) ||
			reservedTable(rule.Table, overlayTable) ||
			(client && (reservedTable(rule.Table, underlayTable) || overlapsMark(rule))) {
			return fmt.Errorf("existing routing rule %d overlaps the service policy", rule.Priority)
		}
	}
	routes, err := jsonCommand[routeInfo](ctx, ip("-j", "-N", "-4", "route", "show", "table", "all"))
	if err != nil {
		return err
	}
	for _, route := range routes {
		if reservedTable(route.Table, overlayTable) || (client && reservedTable(route.Table, underlayTable)) {
			return errors.New("a reserved WireGuard routing table already contains routes")
		}
		network, err := netip.ParsePrefix(route.Destination)
		if err != nil {
			if address, err := netip.ParseAddr(route.Destination); err == nil && serviceSubnet.Contains(address) {
				return fmt.Errorf("existing route %s overlaps the service network", route.Destination)
			}
		} else if network.Bits() != 0 && network.Overlaps(serviceSubnet) {
			return fmt.Errorf("existing route %s overlaps the service network", route.Destination)
		}
	}
	return nil
}

func reservedTable(value json.RawMessage, id string) bool {
	return strings.Trim(string(value), `"`) == id
}

func overlapsMark(rule routingRule) bool {
	if rule.FwMark == "" {
		return false
	}
	value, err := strconv.ParseUint(rule.FwMark, 0, 32)
	if err != nil {
		return true
	}
	var mask uint64 = 0xffffffff
	if rule.FwMask != "" {
		mask, err = strconv.ParseUint(rule.FwMask, 0, 32)
		if err != nil {
			return true
		}
	}
	serviceMark, _ := strconv.ParseUint(Mark, 0, 32)
	return value&mask == serviceMark&mask
}

func owner(plan Plan, wan Underlay) string {
	data, _ := json.Marshal(struct {
		Plan Plan
		WAN  Underlay
	}{plan, wan})
	return fmt.Sprintf("%s%x", interfaceOwner, sha256.Sum256(data))
}

// Status checks the service interface and its ownership fingerprint without
// changing any network configuration.
func Status(ctx context.Context, plan Plan, wan Underlay) error {
	return status(ctx, plan, wan, true)
}

func status(ctx context.Context, plan Plan, wan Underlay, requireFirewall bool) error {
	if runtime.GOOS != "linux" {
		return errors.New("status requires Linux")
	}
	if err := plan.Validate(); err != nil {
		return err
	}
	if err := validateUnderlayArguments(plan, wan); err != nil {
		return err
	}
	links, err := jsonCommand[linkInfo](ctx, ip("-j", "link", "show"))
	if err != nil {
		return err
	}
	if links == nil {
		return errors.New("invalid link list from ip")
	}
	for _, link := range links {
		if link.Name != Interface {
			continue
		}
		if link.Alias != owner(plan, wan) || !slices.Contains(link.Flags, "UP") {
			return ErrLinkMismatch
		}
		if err := validateManagementDevices(ctx, plan); err != nil {
			return errors.Join(ErrLinkMismatch, err)
		}
		policy, err := readPolicy(ctx)
		if err != nil {
			return errors.Join(ErrLinkMismatch, err)
		}
		for _, changes := range [][]change{overlayChanges(plan), underlayChanges(plan, wan)} {
			for _, step := range changes {
				if !step.match.exists(policy) {
					return ErrLinkMismatch
				}
			}
		}
		if requireFirewall && registryManagementPolicy(plan) {
			present, err := serviceFirewallPresent(ctx)
			if err != nil || !present {
				return errors.Join(ErrLinkMismatch, err)
			}
		}
		return nil
	}
	return ErrLinkNotFound
}

func overlayChanges(plan Plan) []change {
	local := netip.MustParsePrefix(plan.Address)
	destination := ServiceSubnet
	if plan.Role == Client {
		destination = ServerAddress
	}
	route := []string{destination, "dev", Interface, "src", local.Addr().String(), "table", overlayTable}
	rule := []string{"priority", overlayRule, "to", destination, "lookup", overlayTable}
	return []change{
		{apply: ip(append([]string{"-4", "route", "add"}, route...)...), undo: ip(append([]string{"-4", "route", "del"}, route...)...),
			match: policyObject{table: overlayTable, destination: destination, device: Interface, source: local.Addr().String()}},
		{apply: ip(append([]string{"-4", "rule", "add"}, rule...)...), undo: ip(append([]string{"-4", "rule", "del"}, rule...)...),
			match: policyObject{table: overlayTable, priority: overlayRule, destination: destination}},
	}
}

func underlayChanges(plan Plan, wan Underlay) []change {
	if plan.Role != Client {
		return nil
	}
	endpoint, _ := ParseEndpoint(plan.Peers[0].Endpoint)
	route := []string{netip.PrefixFrom(endpoint.Addr(), 32).String()}
	if wan.Gateway != "" {
		route = append(route, "via", wan.Gateway)
	}
	route = append(route, "dev", wan.Interface, "table", underlayTable)
	return []change{
		{apply: ip(append([]string{"-4", "route", "add"}, route...)...), undo: ip(append([]string{"-4", "route", "del"}, route...)...),
			match: policyObject{table: underlayTable, destination: route[0], device: wan.Interface, gateway: wan.Gateway}},
		{apply: ip("-4", "route", "add", "unreachable", "default", "table", underlayTable), undo: ip("-4", "route", "del", "unreachable", "default", "table", underlayTable),
			match: policyObject{table: underlayTable, destination: "default", kind: "7"}},
		{apply: ip("-4", "rule", "add", "priority", underlayRule, "fwmark", Mark+"/0xffffffff", "lookup", underlayTable),
			undo:  ip("-4", "rule", "del", "priority", underlayRule, "fwmark", Mark+"/0xffffffff", "lookup", underlayTable),
			match: policyObject{table: underlayTable, priority: underlayRule, mark: Mark}},
	}
}

func readPolicy(ctx context.Context) (observedPolicy, error) {
	rules, err := jsonCommand[map[string]json.RawMessage](ctx, ip("-j", "-N", "-4", "rule", "show"))
	if err != nil {
		return observedPolicy{}, err
	}
	routes, err := jsonCommand[map[string]json.RawMessage](ctx, ip("-j", "-N", "-4", "route", "show", "table", "all"))
	return observedPolicy{rules: rules, routes: routes}, err
}

func field(entry map[string]json.RawMessage, key string) string {
	return strings.Trim(string(entry[key]), `"`)
}

func samePolicyDestination(entry map[string]json.RawMessage, wanted string) bool {
	destination := field(entry, "dst")
	if _, split := entry["dstlen"]; split {
		// iproute2 can emit a prefix as a bare address and a separate length.
		addr, addrErr := netip.ParseAddr(destination)
		bits, bitsErr := strconv.Atoi(field(entry, "dstlen"))
		if addrErr != nil || !addr.Is4() || bitsErr != nil || bits < 0 || bits > 32 {
			return false
		}
		destination = netip.PrefixFrom(addr, bits).String()
	}
	return strings.TrimSuffix(destination, "/32") == strings.TrimSuffix(wanted, "/32")
}

// Multiple objects at the reserved priority or destination are ambiguous.
// In that case neither status nor removal treats them as our configuration.
func (wanted policyObject) exists(policy observedPolicy) bool {
	var found map[string]json.RawMessage
	if wanted.priority != "" {
		for _, rule := range policy.rules {
			if field(rule, "priority") != wanted.priority {
				continue
			}
			if found != nil {
				return false
			}
			found = rule
		}
		if found == nil || field(found, "table") != wanted.table || field(found, "src") != "all" ||
			!samePolicyDestination(found, wanted.destination) || field(found, "fwmark") != wanted.mark ||
			(wanted.mark == "" && field(found, "fwmask") != "") ||
			(wanted.mark != "" && field(found, "fwmask") != "" && field(found, "fwmask") != "0xffffffff") {
			return false
		}
		for key := range found {
			switch key {
			case "priority", "table", "src", "dst", "dstlen", "fwmark", "fwmask":
			default:
				return false
			}
		}
		return true
	}
	for _, route := range policy.routes {
		if field(route, "table") != wanted.table || !samePolicyDestination(route, wanted.destination) {
			continue
		}
		if found != nil {
			return false
		}
		found = route
	}
	if found == nil || field(found, "dev") != wanted.device || field(found, "prefsrc") != wanted.source ||
		field(found, "gateway") != wanted.gateway || field(found, "type") != wanted.kind {
		return false
	}
	for key := range found {
		switch key {
		case "dst", "dstlen", "table", "dev", "prefsrc", "gateway", "type":
		case "flags":
			if field(found, key) != "[]" {
				return false
			}
		case "scope":
			if wanted.device == "" || wanted.gateway != "" || field(found, key) != "253" {
				return false
			}
		default:
			return false
		}
	}
	return true
}

func firewallRemove() networkCommand {
	return networkCommand{"nft", []string{"delete", "table", "inet", Interface}}
}

func serviceFirewallPresent(ctx context.Context) (bool, error) {
	output, err := run(ctx, networkCommand{"nft", []string{"-j", "list", "tables"}}, nil)
	if err != nil {
		return false, err
	}
	var result struct {
		Tables []struct {
			Table struct {
				Family string `json:"family"`
				Name   string `json:"name"`
			} `json:"table"`
		} `json:"nftables"`
	}
	if err := json.Unmarshal(output, &result); err != nil || result.Tables == nil {
		return false, errors.New("invalid nft table inventory")
	}
	for _, entry := range result.Tables {
		if entry.Table.Family == "inet" && entry.Table.Name == Interface {
			return true, nil
		}
	}
	return false, nil
}

// Linux abstract Unix sockets are scoped to the current network namespace.
// Closing the listener also releases the lock after process termination.
func lock() (net.Listener, error) {
	listener, err := net.Listen("unix", "@nx-controller-wireguard-v1")
	if err != nil {
		return nil, fmt.Errorf("cannot acquire service WireGuard lock: %w", err)
	}
	return listener, nil
}

func mutate(ctx context.Context, call networkCommand, input []byte) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	// Record a completed kernel operation before honoring a caller cancellation.
	step, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
	defer cancel()
	_, err := run(step, call, input)
	return err
}

// Apply starts a fresh service link. Until the client verifies a round trip
// through the authenticated peer, every successful change has a rollback.
func Apply(ctx context.Context, plan Plan, wan Underlay, privateKey string, timeout time.Duration) error {
	return apply(ctx, plan, wan, privateKey, timeout, true)
}

// RestoreConfirmedClient reinstalls an already confirmed snapshot after a failed
// endpoint transition. The caller must hold the OpenWrt service lock and must
// only supply the previous snapshot, which can still be unreachable.
func RestoreConfirmedClient(ctx context.Context, plan Plan, wan Underlay, privateKey string) error {
	if plan.Role != Client {
		return errors.New("the confirmed snapshot must be a client WireGuard plan")
	}
	return apply(ctx, plan, wan, privateKey, 0, false)
}

func apply(ctx context.Context, plan Plan, wan Underlay, privateKey string, timeout time.Duration, verifyRoundTrip bool) (failure error) {
	if runtime.GOOS != "linux" {
		return errors.New("activation requires Linux")
	}
	config, err := plan.KernelConfig(privateKey)
	if err != nil {
		return err
	}
	defer clear(config)
	if err := validateUnderlay(plan, wan); err != nil {
		return err
	}
	guard, err := lock()
	if err != nil {
		return err
	}
	defer guard.Close()
	if err := checks(ctx, plan.Role == Client, verifyRoundTrip); err != nil {
		return err
	}
	if err := validateManagementDevices(ctx, plan); err != nil {
		return err
	}
	if verifyRoundTrip && (timeout <= 0 || timeout > 180*time.Second) {
		return errors.New("verification timeout must be greater than zero and at most 180 seconds")
	}

	// Linux iproute2 may accept "alias" at link creation without setting it.
	// Give the still-down interface its ownership before publishing nxsvc.
	var tag [6]byte
	if _, err := rand.Read(tag[:]); err != nil {
		return err
	}
	link := fmt.Sprintf("nxt%x", tag)
	if err := mutate(ctx, ip("link", "add", "dev", link, "type", "wireguard"), nil); err != nil {
		return err
	}
	var overlayUndo, underlayUndo []networkCommand
	firewallCreated := false
	defer func() {
		if failure != nil {
			rollback, cancel := context.WithTimeout(context.Background(), 15*time.Second)
			defer cancel()
			failure = errors.Join(failure, cleanup(rollback, link, overlayUndo, underlayUndo, firewallCreated))
		}
	}()
	if err := mutate(ctx, ip("link", "set", "dev", link, "alias", owner(plan, wan)), nil); err != nil {
		return err
	}
	if err := mutate(ctx, ip("link", "set", "dev", link, "name", Interface), nil); err != nil {
		return err
	}
	link = Interface
	if err := mutate(ctx, networkCommand{"nft", []string{"-f", "-"}}, Firewall(plan)); err != nil {
		return err
	}
	firewallCreated = true
	if err := mutate(ctx, networkCommand{"wg", []string{"setconf", Interface, "/dev/stdin"}}, config); err != nil {
		return err
	}
	if err := mutate(ctx, ip("-4", "addr", "add", plan.Address, "dev", Interface), nil); err != nil {
		return err
	}
	if underlayUndo, err = applyChanges(ctx, underlayChanges(plan, wan)); err != nil {
		return err
	}
	if err := mutate(ctx, ip("link", "set", "dev", Interface, "up"), nil); err != nil {
		return err
	}
	if overlayUndo, err = applyChanges(ctx, overlayChanges(plan)); err != nil {
		return err
	}
	if plan.Role == Client && verifyRoundTrip {
		probe, cancel := context.WithTimeout(ctx, timeout)
		defer cancel()
		return verifyClient(probe, plan.Peers[0].PublicKey)
	}
	return ctx.Err()
}

func applyChanges(ctx context.Context, changes []change) ([]networkCommand, error) {
	applied := make([]networkCommand, 0, len(changes))
	for _, step := range changes {
		if err := mutate(ctx, step.apply, nil); err != nil {
			return applied, err
		}
		applied = append(applied, step.undo)
	}
	return applied, nil
}

func verifyClient(ctx context.Context, expectedPeer string) error {
	for {
		ping := networkCommand{"ping", []string{"-4", "-n", "-c", "1", "-w", "1", "-I", Interface, serviceServer.String()}}
		if _, err := run(ctx, ping, nil); err == nil {
			handshake, err := run(ctx, networkCommand{"wg", []string{"show", Interface, "latest-handshakes"}}, nil)
			if err != nil {
				return err
			}
			fields := strings.Fields(string(handshake))
			if len(fields) == 2 && fields[0] == expectedPeer {
				if timestamp, err := strconv.ParseInt(fields[1], 10, 64); err == nil && timestamp > 0 {
					return nil
				}
			}
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("authenticated service WireGuard probe did not succeed: %w", ctx.Err())
		case <-time.After(time.Second):
		}
	}
}

func undoChanges(ctx context.Context, operations []networkCommand) error {
	var result error
	for i := len(operations) - 1; i >= 0; i-- {
		if _, err := run(ctx, operations[i], nil); err != nil {
			result = errors.Join(result, err)
		}
	}
	return result
}

func cleanup(ctx context.Context, link string, overlay, underlay []networkCommand, firewallCreated bool) error {
	result := undoChanges(ctx, overlay)
	if _, err := run(ctx, ip("link", "del", "dev", link), nil); err != nil {
		// Preserve the WAN pin and isolation while the service link exists.
		return errors.Join(result, err)
	}
	result = errors.Join(result, undoChanges(ctx, underlay))
	if firewallCreated {
		_, err := run(ctx, firewallRemove(), nil)
		result = errors.Join(result, err)
	}
	return result
}

// Remove only operates on the interface carrying the ownership fingerprint
// of the supplied plan and its original WAN arguments.
func Remove(ctx context.Context, plan Plan, wan Underlay) error {
	if runtime.GOOS != "linux" {
		return errors.New("removal requires Linux")
	}
	if err := plan.Validate(); err != nil {
		return err
	}
	guard, err := lock()
	if err != nil {
		return err
	}
	defer guard.Close()
	links, err := jsonCommand[linkInfo](ctx, ip("-j", "link", "show", "dev", Interface))
	if err != nil {
		return err
	}
	if len(links) != 1 || links[0].Alias != owner(plan, wan) {
		return errors.New("the service interface does not belong to this WireGuard plan and WAN")
	}
	shutdown, cancel := context.WithTimeout(context.WithoutCancel(ctx), 15*time.Second)
	defer cancel()
	policy, err := readPolicy(shutdown)
	if err != nil {
		return err
	}
	firewallCreated, err := serviceFirewallPresent(shutdown)
	if err != nil {
		return err
	}
	undos := func(changes []change) []networkCommand {
		operations := make([]networkCommand, 0, len(changes))
		for _, step := range changes {
			if step.match.exists(policy) {
				operations = append(operations, step.undo)
			}
		}
		return operations
	}
	return cleanup(shutdown, Interface, undos(overlayChanges(plan)), undos(underlayChanges(plan, wan)), firewallCreated)
}
