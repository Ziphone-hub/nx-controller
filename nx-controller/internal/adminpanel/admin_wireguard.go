package adminpanel

import (
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"time"

	"nx-controller/internal/adminauth"
	"nx-controller/internal/wgconfig"
)

const (
	adminWireGuardInterface = "nx_admin"
	adminPhoneSection       = "network.nx_admin_phone"
	adminPhoneSectionType   = "wireguard_nx_admin"
	adminPhoneDescription   = "NX Controller phone"
)

var (
	adminPhoneAddress = netip.MustParsePrefix("10.251.0.2/32")
	errAdminWGBusy    = errors.New("pending network configuration changes")
)

type AdminWireGuard struct {
	endpoint string
	port     string
	panel    netip.AddrPort
	routes   []string
	mu       sync.Mutex
	run      func(context.Context, string, string, ...string) (string, error)
}

func NewAdminWireGuard(endpoint string, panel netip.AddrPort, deviceAccess bool) (*AdminWireGuard, error) {
	host, port, err := net.SplitHostPort(endpoint)
	n, portErr := strconv.ParseUint(port, 10, 16)
	if err != nil || portErr != nil || n == 0 || !validAdminWGHost(host) {
		return nil, errors.New("WireGuard QR endpoint must be a host or IP with a nonzero port")
	}
	if !panel.Addr().Is4() || panel.Addr().IsLoopback() || panel.Port() == 0 {
		return nil, errors.New("WireGuard QR requires a private IPv4 panel listener")
	}
	port = strconv.FormatUint(n, 10)
	routes := []string{netip.PrefixFrom(panel.Addr(), 32).String()}
	if deviceAccess {
		routes = append(routes, wgconfig.ServiceSubnet)
	}
	return &AdminWireGuard{endpoint: net.JoinHostPort(host, port), port: port, panel: panel, routes: routes, run: runAdminWGCommand}, nil
}

func validAdminWGHost(host string) bool {
	if addr, err := netip.ParseAddr(host); err == nil {
		return addr.Zone() == "" && !addr.IsUnspecified() && !addr.IsMulticast()
	}
	if len(host) == 0 || len(host) > 253 {
		return false
	}
	for _, label := range strings.Split(strings.TrimSuffix(host, "."), ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, c := range strings.ToLower(label) {
			if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-') {
				return false
			}
		}
	}
	return true
}

func runAdminWGCommand(ctx context.Context, input, name string, args ...string) (string, error) {
	command := exec.CommandContext(ctx, name, args...)
	if input != "" {
		command.Stdin = strings.NewReader(input)
	}
	output, err := command.Output()
	return strings.TrimSpace(string(output)), err
}

type adminWGState struct {
	state       string
	serverKey   string
	phoneKey    string
	phoneActive bool
}

type adminWGStatus struct {
	Available  bool     `json:"available"`
	State      string   `json:"state"`
	Endpoint   string   `json:"endpoint,omitempty"`
	PanelURL   string   `json:"panel_url,omitempty"`
	CanChange  bool     `json:"can_change"`
	AllowedIPs []string `json:"allowed_ips,omitempty"`
}

func (a *AdminWireGuard) status(w http.ResponseWriter, r *http.Request, _ string, _ adminauth.Session) {
	reply := adminWGStatus{State: "unavailable"}
	if a != nil {
		ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
		defer cancel()
		a.mu.Lock()
		defer a.mu.Unlock()
		if state, err := a.inspect(ctx); err == nil {
			reply = adminWGStatus{
				Available: true, State: state.state, Endpoint: a.endpoint, PanelURL: "https://" + a.panel.String() + "/",
				CanChange: canChangeAdminWireGuard(r), AllowedIPs: a.routes,
			}
		}
	}
	writeJSON(w, http.StatusOK, reply)
}

func canChangeAdminWireGuard(r *http.Request) bool {
	addr, ok := remoteIP(r.RemoteAddr)
	return ok && addr != adminPhoneAddress.Addr()
}

func (a *AdminWireGuard) create(w http.ResponseWriter, r *http.Request, _ string, _ adminauth.Session) {
	if !a.canMutate(w, r) {
		return
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), 8*time.Second)
	defer cancel()
	state, err := a.inspect(ctx)
	if err != nil {
		adminWGFailure(w, err)
		return
	}
	if state.state != "ready" {
		failure(w, http.StatusConflict, "wireguard_peer_exists")
		return
	}
	var private [32]byte
	if _, err := rand.Read(private[:]); err != nil {
		adminWGFailure(w, err)
		return
	}
	private[0] &= 248
	private[31] = private[31]&127 | 64
	key, err := ecdh.X25519().NewPrivateKey(private[:])
	if err != nil {
		adminWGFailure(w, err)
		return
	}
	publicKey := base64.StdEncoding.EncodeToString(key.PublicKey().Bytes())
	profile := a.profile(base64.StdEncoding.EncodeToString(private[:]), state.serverKey)
	png, err := encodeWireGuardQR(profile)
	if err != nil {
		adminWGFailure(w, err)
		return
	}
	if err := a.activate(ctx, publicKey); err != nil {
		adminWGFailure(w, err)
		return
	}
	batch := fmt.Sprintf("set %s=%s\nset %s.description='%s'\nset %s.public_key='%s'\nadd_list %s.allowed_ips='%s'\nset %s.route_allowed_ips=0\n",
		adminPhoneSection, adminPhoneSectionType, adminPhoneSection, adminPhoneDescription,
		adminPhoneSection, publicKey, adminPhoneSection, adminPhoneAddress, adminPhoneSection)
	if err := a.save(ctx, batch, publicKey); err != nil {
		a.compensate(func(ctx context.Context) error { return a.deactivate(ctx, publicKey) })
		adminWGFailure(w, err)
		return
	}
	w.Header().Set("Content-Type", "image/png")
	_, _ = w.Write(png)
}

func (a *AdminWireGuard) profile(privateKey, serverKey string) string {
	return fmt.Sprintf("[Interface]\nPrivateKey = %s\nAddress = %s\n\n[Peer]\nPublicKey = %s\nAllowedIPs = %s\nEndpoint = %s\nPersistentKeepalive = 25\n",
		privateKey, adminPhoneAddress, serverKey, strings.Join(a.routes, ", "), a.endpoint)
}

func (a *AdminWireGuard) revoke(w http.ResponseWriter, r *http.Request, _ string, _ adminauth.Session) {
	if !a.canMutate(w, r) {
		return
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), 8*time.Second)
	defer cancel()
	state, err := a.inspect(ctx)
	if err != nil {
		adminWGFailure(w, err)
		return
	}
	if state.state != "managed" {
		failure(w, http.StatusConflict, "wireguard_peer_unchanged")
		return
	}
	if state.phoneActive {
		if err := a.deactivate(ctx, state.phoneKey); err != nil {
			adminWGFailure(w, err)
			return
		}
	}
	if err := a.save(ctx, "delete "+adminPhoneSection+"\n", ""); err != nil {
		if state.phoneActive {
			a.compensate(func(ctx context.Context) error { return a.activate(ctx, state.phoneKey) })
		}
		adminWGFailure(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (a *AdminWireGuard) canMutate(w http.ResponseWriter, r *http.Request) bool {
	if a == nil {
		failure(w, http.StatusServiceUnavailable, "wireguard_unavailable")
		return false
	}
	if !canChangeAdminWireGuard(r) {
		failure(w, http.StatusForbidden, "wireguard_change_from_phone")
		return false
	}
	return true
}

func adminWGFailure(w http.ResponseWriter, err error) {
	if errors.Is(err, errAdminWGBusy) {
		failure(w, http.StatusConflict, "wireguard_busy")
		return
	}
	failure(w, http.StatusServiceUnavailable, "wireguard_unavailable")
}

func (a *AdminWireGuard) activate(ctx context.Context, key string) error {
	_, err := a.run(ctx, "", "wg", "set", adminWireGuardInterface, "peer", key, "allowed-ips", adminPhoneAddress.String())
	return err
}

func (a *AdminWireGuard) deactivate(ctx context.Context, key string) error {
	_, err := a.run(ctx, "", "wg", "set", adminWireGuardInterface, "peer", key, "remove")
	return err
}

func (a *AdminWireGuard) compensate(action func(context.Context) error) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	// If compensation fails, the live peer still blocks a second issue until network reconciliation.
	_ = action(ctx)
}

func (a *AdminWireGuard) save(ctx context.Context, batch, expectedKey string) error {
	changes, err := a.run(ctx, "", "uci", "changes", "network")
	if err != nil {
		return err
	}
	if changes != "" {
		return errAdminWGBusy
	}
	delta, err := os.MkdirTemp("", "nx-admin-wireguard-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(delta)
	if _, err = a.run(ctx, batch, "uci", "-P", delta, "batch"); err != nil {
		return err
	}
	// -P stages into a private directory. -p includes that delta in a normal commit.
	if _, err = a.run(ctx, "", "uci", "-p", delta, "commit", "network"); err != nil {
		return err
	}
	config, err := a.run(ctx, "", "uci", "-X", "show", "network")
	if err != nil {
		return err
	}
	state := inspectAdminPhone(config, "")
	if (expectedKey == "" && state.state != "ready") ||
		(expectedKey != "" && (state.state != "managed" || state.phoneKey != expectedKey)) {
		return errors.New("administrative WireGuard configuration was not saved")
	}
	return nil
}

func (a *AdminWireGuard) inspect(ctx context.Context) (adminWGState, error) {
	var state adminWGState
	publicKey, err := a.run(ctx, "", "wg", "show", adminWireGuardInterface, "public-key")
	if err != nil || !validAdminWGKey(publicKey) {
		return state, errors.New("administrative WireGuard is unavailable")
	}
	port, err := a.run(ctx, "", "wg", "show", adminWireGuardInterface, "listen-port")
	if err != nil || port != a.port {
		return state, errors.New("administrative WireGuard endpoint port does not match")
	}
	config, err := a.run(ctx, "", "uci", "-X", "show", "network")
	if err != nil {
		return state, err
	}
	live, err := a.run(ctx, "", "wg", "show", adminWireGuardInterface, "allowed-ips")
	if err != nil {
		return state, err
	}
	state = inspectAdminPhone(config, live)
	state.serverKey = publicKey
	return state, nil
}

func inspectAdminPhone(config, live string) adminWGState {
	settings := make(map[string]string)
	for line := range strings.Lines(config) {
		if name, value, ok := strings.Cut(strings.TrimSpace(line), "="); ok {
			settings[name] = strings.Trim(value, "'")
		}
	}
	state := adminWGState{state: "ready"}
	if _, exists := settings[adminPhoneSection]; exists {
		state.phoneKey = settings[adminPhoneSection+".public_key"]
		if settings[adminPhoneSection] != adminPhoneSectionType ||
			settings[adminPhoneSection+".description"] != adminPhoneDescription ||
			settings[adminPhoneSection+".allowed_ips"] != adminPhoneAddress.String() || !validAdminWGKey(state.phoneKey) {
			return adminWGState{state: "occupied"}
		}
		state.state = "managed"
	}
	for name, sectionType := range settings {
		if name != adminPhoneSection && sectionType == adminPhoneSectionType &&
			coversAdminPhone(settings[name+".allowed_ips"]) {
			return adminWGState{state: "occupied"}
		}
	}
	for line := range strings.Lines(live) {
		key, allowed, found := strings.Cut(strings.TrimSpace(line), "\t")
		if !found {
			continue
		}
		if state.phoneKey != "" && key == state.phoneKey {
			if allowed != adminPhoneAddress.String() {
				return adminWGState{state: "occupied"}
			}
			state.phoneActive = true
		} else if coversAdminPhone(allowed) {
			return adminWGState{state: "occupied"}
		}
	}
	return state
}

func coversAdminPhone(list string) bool {
	for _, value := range strings.FieldsFunc(list, func(c rune) bool {
		return c == ',' || c == '\'' || c == ' ' || c == '\t'
	}) {
		if prefix, err := netip.ParsePrefix(value); err == nil && prefix.Contains(adminPhoneAddress.Addr()) {
			return true
		}
	}
	return false
}

func validAdminWGKey(value string) bool {
	decoded, err := base64.StdEncoding.Strict().DecodeString(value)
	return err == nil && len(decoded) == 32 && base64.StdEncoding.EncodeToString(decoded) == value &&
		value != "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
}
