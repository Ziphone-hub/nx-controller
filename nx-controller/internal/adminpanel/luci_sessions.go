package adminpanel

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/x509"
	"encoding/base32"
	"encoding/base64"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"nx-controller/internal/luciproxy"
	"nx-controller/internal/registry"
	"nx-controller/internal/wgconfig"
)

const (
	luciBootstrapTTL = 30 * time.Second
	maxLuciSessions  = 12
	maxLuciPerLogin  = 4
	luciCookie       = "__Host-nx_luci"
)

var (
	luciLabel   = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)
	luciID      = regexp.MustCompile(`^p[a-z2-7]{26}$`)
	errLuciBusy = errors.New("LuCI session limit reached")
)

// LuciProxy manages separate browser origins and upstream sessions for LuCI.
type LuciProxy struct {
	lifetime  context.Context
	zone      string
	ports     map[uint16]bool
	newDevice func(netip.Addr) (http.Handler, error)
	mu        sync.Mutex
	sessions  map[string]*luciSession
}

type luciSession struct {
	id, authority, panelOrigin string
	adminToken                 string
	owner                      [sha256.Size]byte
	mac, publicKey             string
	address                    netip.Addr
	bootstrap, cookie          [sha256.Size]byte
	bootstrapExpiry            time.Time
	redeemed                   bool
	ctx                        context.Context
	cancel                     context.CancelFunc
	upstream                   http.Handler
}

// NewLuciProxy prepares the private LuCI host namespace and its router CA.
func NewLuciProxy(ctx context.Context, zone string, ports []uint16, ca []byte) (*LuciProxy, error) {
	labels := strings.Split(zone, ".")
	// Reserve room for the random label and ".luci." within the DNS name.
	if len(labels) < 3 || len(zone) > 220 || len(ports) == 0 {
		return nil, errors.New("LuCI requires a private DNS zone of at least three labels and an HTTPS port")
	}
	for _, label := range labels {
		if !luciLabel.MatchString(label) {
			return nil, errors.New("invalid LuCI DNS zone")
		}
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(ca) {
		return nil, errors.New("LuCI router CA file contains no PEM certificates")
	}
	proxy := &LuciProxy{
		lifetime: ctx,
		zone:     zone,
		ports:    make(map[uint16]bool, len(ports)),
		newDevice: func(address netip.Addr) (http.Handler, error) {
			return luciproxy.New(address, roots)
		},
		sessions: make(map[string]*luciSession),
	}
	for _, port := range ports {
		if port == 0 {
			return nil, errors.New("invalid LuCI HTTPS port")
		}
		proxy.ports[port] = true
	}
	return proxy, nil
}

// CheckCertificate verifies the leaf covers both panel and session hosts.
func (l *LuciProxy) CheckCertificate(leaf *x509.Certificate) error {
	now := time.Now()
	if leaf != nil && !now.Before(leaf.NotBefore) && !now.After(leaf.NotAfter) &&
		leaf.VerifyHostname("panel."+l.zone) == nil {
		for _, name := range leaf.DNSNames {
			if strings.EqualFold(name, "*.luci."+l.zone) {
				return nil
			}
		}
	}
	return errors.New("administration TLS certificate must cover panel and wildcard LuCI hosts in the configured zone")
}

func dnsAuthority(value string) (string, uint16, bool) {
	if !strings.ContainsRune(value, ':') {
		return strings.ToLower(value), 443, value != ""
	}
	host, portText, err := net.SplitHostPort(value)
	if err != nil {
		return "", 0, false
	}
	port, err := strconv.ParseUint(portText, 10, 16)
	if err != nil || port == 0 || strconv.FormatUint(port, 10) != portText {
		return "", 0, false
	}
	return strings.ToLower(host), uint16(port), host != ""
}

func withHTTPSPort(host string, port uint16) string {
	if port == 443 {
		return host
	}
	return net.JoinHostPort(host, strconv.FormatUint(uint64(port), 10))
}

func (l *LuciProxy) isNamespace(host string) bool {
	if l == nil {
		return false
	}
	host = strings.TrimSuffix(strings.ToLower(host), ".")
	return host == "luci."+l.zone || strings.HasSuffix(host, ".luci."+l.zone)
}

func (l *LuciProxy) panelPort(r *http.Request) (uint16, bool) {
	if l == nil || r.TLS == nil {
		return 0, false
	}
	host, port, ok := dnsAuthority(r.Host)
	return port, ok && l.ports[port] && host == "panel."+l.zone && strings.EqualFold(r.TLS.ServerName, host)
}

func (l *LuciProxy) frameSource(port uint16) string {
	return "https://" + withHTTPSPort("*.luci."+l.zone, port)
}

func luciClientAddress(device registry.Device) (netip.Addr, bool) {
	address, err := netip.ParseAddr(device.Address)
	return address, !device.Blocked && err == nil && wgconfig.IsClientAddress(address)
}

func (l *LuciProxy) issue(token string, device registry.Device, address netip.Addr, port uint16) (*luciSession, string, error) {
	var entropy [48]byte
	if _, err := rand.Read(entropy[:]); err != nil {
		return nil, "", err
	}
	id := "p" + strings.ToLower(base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(entropy[:16]))
	bootstrap := base64.RawURLEncoding.EncodeToString(entropy[16:])
	owner := sha256.Sum256([]byte(token))
	now := time.Now()
	l.mu.Lock()
	defer l.mu.Unlock()
	if err := l.lifetime.Err(); err != nil {
		return nil, "", err
	}
	active := 0
	for existing, session := range l.sessions {
		if session.ctx.Err() != nil || (!session.redeemed && !session.bootstrapExpiry.After(now)) {
			delete(l.sessions, existing)
			session.cancel()
		} else if session.owner == owner {
			active++
		}
	}
	if active >= maxLuciPerLogin || len(l.sessions) >= maxLuciSessions {
		return nil, "", errLuciBusy
	}
	handler, err := l.newDevice(address)
	if err != nil {
		return nil, "", err
	}
	sessionCtx, cancel := context.WithCancel(l.lifetime)
	closeSession := sync.OnceFunc(func() {
		cancel()
		if closer, ok := handler.(io.Closer); ok {
			_ = closer.Close()
		}
	})
	session := &luciSession{
		id: id, authority: withHTTPSPort(id+".luci."+l.zone, port),
		panelOrigin: "https://" + withHTTPSPort("panel."+l.zone, port),
		adminToken:  token, owner: owner,
		mac: device.MAC, publicKey: device.PublicKey, address: address,
		bootstrap: sha256.Sum256([]byte(bootstrap)), bootstrapExpiry: now.Add(luciBootstrapTTL),
		ctx: sessionCtx, cancel: closeSession, upstream: handler,
	}
	l.sessions[id] = session
	return session, bootstrap, nil
}

func (l *LuciProxy) atHost(host string, port uint16) *luciSession {
	id, ok := strings.CutSuffix(host, ".luci."+l.zone)
	if !ok || !luciID.MatchString(id) || !l.ports[port] {
		return nil
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	session := l.sessions[id]
	if session == nil || session.authority != withHTTPSPort(host, port) ||
		session.ctx.Err() != nil || (!session.redeemed && !session.bootstrapExpiry.After(time.Now())) {
		return nil
	}
	return session
}

func (l *LuciProxy) redeem(session *luciSession, ticket string) (string, bool) {
	if len(ticket) != base64.RawURLEncoding.EncodedLen(32) {
		return "", false
	}
	digest := sha256.Sum256([]byte(ticket))
	var random [32]byte
	if _, err := rand.Read(random[:]); err != nil {
		return "", false
	}
	value := base64.RawURLEncoding.EncodeToString(random[:])
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.sessions[session.id] != session || session.redeemed || session.ctx.Err() != nil ||
		!session.bootstrapExpiry.After(time.Now()) || subtle.ConstantTimeCompare(digest[:], session.bootstrap[:]) != 1 {
		return "", false
	}
	session.redeemed = true
	clear(session.bootstrap[:])
	session.cookie = sha256.Sum256([]byte(value))
	return value, true
}

func (l *LuciProxy) hasCookie(session *luciSession, value string) bool {
	if len(value) != base64.RawURLEncoding.EncodedLen(32) {
		return false
	}
	digest := sha256.Sum256([]byte(value))
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.sessions[session.id] == session && session.redeemed && session.ctx.Err() == nil &&
		subtle.ConstantTimeCompare(digest[:], session.cookie[:]) == 1
}

func (l *LuciProxy) live(session *luciSession) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.sessions[session.id] == session && session.ctx.Err() == nil &&
		(session.redeemed || session.bootstrapExpiry.After(time.Now()))
}

func (l *LuciProxy) close(id string, owner [sha256.Size]byte) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	session := l.sessions[id]
	if session == nil || session.owner != owner {
		return false
	}
	delete(l.sessions, id)
	session.cancel()
	return true
}

func (l *LuciProxy) revoke(token string) {
	if l == nil {
		return
	}
	owner := sha256.Sum256([]byte(token))
	l.mu.Lock()
	defer l.mu.Unlock()
	for id, session := range l.sessions {
		if session.owner == owner {
			delete(l.sessions, id)
			session.cancel()
		}
	}
}
