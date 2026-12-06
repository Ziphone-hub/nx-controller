// Package luciproxy forwards an authorized LuCI session to one HTTPS device.
package luciproxy

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"time"
	"unicode"

	"nx-controller/internal/wgconfig"
)

var requestHeaders = []string{
	"Accept", "Accept-Language", "Content-Type", "Content-Range", "If-Match",
	"If-Modified-Since", "If-None-Match", "If-Range", "If-Unmodified-Since", "Range",
	"User-Agent", "X-Requested-With",
}

var responseHeaders = []string{
	"Accept-Ranges", "Content-Disposition", "Content-Encoding", "Content-Language",
	"Content-Length", "Content-Range", "Content-Type", "ETag", "Last-Modified",
	"X-LuCI-Login-Required",
}

type deviceProxy struct {
	upstream  url.URL
	transport *http.Transport
	cookies   *cookiejar.Jar
}

// New creates a temporary proxy for one registered service address. The caller
// authenticates the browser, bounds its lifetime, and supplies response security
// headers and the CA that signs the target's HTTPS certificate.
func New(address netip.Addr, roots *x509.CertPool) (http.Handler, error) {
	if !wgconfig.IsClientAddress(address) || roots == nil {
		return nil, errors.New("LuCI proxy requires a client service address and certificate authority")
	}
	serviceAddr := netip.MustParsePrefix(wgconfig.ServerAddress).Addr()
	dialer := &net.Dialer{
		Timeout:   5 * time.Second,
		LocalAddr: &net.TCPAddr{IP: serviceAddr.AsSlice()},
	}
	transport := &http.Transport{
		DialContext: dialer.DialContext,
		TLSClientConfig: &tls.Config{
			RootCAs:    roots.Clone(),
			ServerName: address.String(),
			MinVersion: tls.VersionTLS12,
		},
		TLSHandshakeTimeout:    6 * time.Second,
		ResponseHeaderTimeout:  40 * time.Second,
		IdleConnTimeout:        10 * time.Second,
		MaxIdleConnsPerHost:    4,
		MaxConnsPerHost:        8,
		MaxResponseHeaderBytes: 32 * 1024,
	}
	jar, err := cookiejar.New(nil)
	if err != nil {
		return nil, err
	}
	return &deviceProxy{
		upstream:  url.URL{Scheme: "https", Host: address.String()},
		transport: transport,
		cookies:   jar,
	}, nil
}

// Close releases the idle HTTPS connections. In-flight requests use the
// caller's LuCI session context and terminate when that context is canceled.
func (p *deviceProxy) Close() error {
	p.transport.CloseIdleConnections()
	return nil
}

func (p *deviceProxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	u := r.URL
	if u.IsAbs() || u.Host != "" || u.User != nil || u.Opaque != "" || !validPath(u) {
		http.Error(w, "Invalid LuCI path", http.StatusBadRequest)
		return
	}
	methods := allowedMethods(u.Path)
	if len(methods) == 0 {
		http.NotFound(w, r)
		return
	}
	if !slices.Contains(methods, r.Method) {
		w.Header().Set("Allow", strings.Join(methods, ", "))
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if r.Header.Get("Upgrade") != "" {
		http.Error(w, "LuCI does not support protocol upgrades", http.StatusBadRequest)
		return
	}
	if u.Path == "/" {
		http.Redirect(w, r, "/cgi-bin/luci/", http.StatusSeeOther)
		return
	}
	out := p.upstreamRequest(r)
	res, err := p.transport.RoundTrip(out)
	if err != nil {
		http.Error(w, "LuCI HTTPS upstream is unavailable", http.StatusBadGateway)
		return
	}
	defer res.Body.Close()
	if res.StatusCode < http.StatusOK {
		http.Error(w, "Invalid LuCI response", http.StatusBadGateway)
		return
	}
	location, ok := p.redirectLocation(res, out.URL)
	if !ok {
		http.Error(w, "LuCI redirect leaves the device session", http.StatusBadGateway)
		return
	}
	p.saveCookies(out.URL, res.Cookies())
	copyHeaders(w.Header(), res.Header, responseHeaders)
	if location != "" {
		w.Header().Set("Location", location)
	}
	w.WriteHeader(res.StatusCode)
	if _, err := io.Copy(w, res.Body); err != nil {
		panic(http.ErrAbortHandler)
	}
}

func validPath(u *url.URL) bool {
	if !strings.HasPrefix(u.Path, "/") || strings.HasPrefix(u.Path, "//") ||
		strings.ContainsAny(u.Path, "\\%") || strings.ContainsFunc(u.Path, unicode.IsControl) {
		return false
	}
	escaped := strings.ToLower(u.EscapedPath())
	if strings.Contains(escaped, "%2f") || strings.Contains(escaped, "%5c") {
		return false
	}
	for part := range strings.SplitSeq(u.Path, "/") {
		if part == "." || part == ".." {
			return false
		}
	}
	return true
}

func allowedMethods(path string) []string {
	switch {
	case path == "/" || path == "/luci-static" || strings.HasPrefix(path, "/luci-static/"):
		return []string{http.MethodGet, http.MethodHead}
	case path == "/cgi-bin/luci" || strings.HasPrefix(path, "/cgi-bin/luci/"):
		return []string{http.MethodGet, http.MethodHead, http.MethodPost}
	case path == "/ubus" || strings.HasPrefix(path, "/ubus/"):
		return []string{http.MethodGet, http.MethodPost}
	case path == "/cgi-bin/cgi-backup" || path == "/cgi-bin/cgi-download" ||
		path == "/cgi-bin/cgi-upload" || path == "/cgi-bin/cgi-exec":
		return []string{http.MethodPost}
	default:
		return nil
	}
}

func (p *deviceProxy) upstreamRequest(r *http.Request) *http.Request {
	out := r.Clone(r.Context())
	out.Header = make(http.Header)
	copyHeaders(out.Header, r.Header, requestHeaders)
	out.RequestURI = ""
	out.Host = p.upstream.Host
	out.URL.Scheme = p.upstream.Scheme
	out.URL.Host = p.upstream.Host
	out.Trailer = nil
	out.TransferEncoding = nil
	out.Close = false
	for _, cookie := range p.cookies.Cookies(out.URL) {
		out.AddCookie(cookie)
	}
	origin := "https://" + r.Host
	if values := r.Header.Values("Origin"); len(values) == 1 && values[0] == origin {
		out.Header.Set("Origin", p.upstream.String())
	}
	if referer, err := url.Parse(r.Referer()); err == nil && referer.Scheme == "https" &&
		referer.Host == r.Host && referer.User == nil && validPath(referer) && len(allowedMethods(referer.Path)) > 0 {
		referer.Host = p.upstream.Host
		referer.RawQuery, referer.Fragment, referer.RawFragment = "", "", ""
		referer.ForceQuery = false
		out.Header.Set("Referer", referer.String())
	}
	return out
}

func (p *deviceProxy) saveCookies(requestURL *url.URL, cookies []*http.Cookie) {
	for _, cookie := range cookies {
		if cookie.Name != "sysauth" && cookie.Name != "sysauth_https" && cookie.Name != "sysauth_http" {
			continue
		}
		if cookie.Path == "" {
			cookie.Path = "/cgi-bin/luci"
		}
		if cookie.Domain == "" && len(cookie.Value) <= 256 &&
			(cookie.Path == "/" || cookie.Path == "/cgi-bin/luci" || cookie.Path == "/cgi-bin/luci/") {
			p.cookies.SetCookies(requestURL, []*http.Cookie{cookie})
		}
	}
}

func (p *deviceProxy) redirectLocation(res *http.Response, requestURL *url.URL) (string, bool) {
	switch res.StatusCode {
	case http.StatusMovedPermanently, http.StatusFound, http.StatusSeeOther,
		http.StatusTemporaryRedirect, http.StatusPermanentRedirect:
		values := res.Header.Values("Location")
		if len(values) != 1 {
			return "", false
		}
		reference, err := url.Parse(values[0])
		if err != nil || reference.User != nil || reference.Opaque != "" ||
			strings.Contains(values[0], "\\") || strings.ContainsFunc(values[0], unicode.IsControl) {
			return "", false
		}
		destination := requestURL.ResolveReference(reference)
		if destination.Path == "" {
			destination.Path = "/"
		}
		if destination.Scheme != "https" || (destination.Host != p.upstream.Host && destination.Host != p.upstream.Host+":443") ||
			!validPath(destination) || len(allowedMethods(destination.Path)) == 0 {
			return "", false
		}
		// An absolute-path redirect keeps the browser on its isolated proxy origin.
		destination.Scheme, destination.Host = "", ""
		return destination.String(), true
	default:
		return "", true
	}
}

func copyHeaders(to, from http.Header, names []string) {
	for _, name := range names {
		for _, value := range from.Values(name) {
			to.Add(name, value)
		}
	}
}
