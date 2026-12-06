package adminpanel

import (
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"nx-controller/internal/adminauth"
	"nx-controller/internal/registry"
)

func TestPanelRequiresTLSAndAllowedSource(t *testing.T) {
	handler := New(&registry.Store{}, []netip.Prefix{netip.MustParsePrefix("192.168.11.0/24")}, nil, nil, nil)
	for _, tt := range []struct {
		name, scheme, remote string
		want                 int
	}{
		{"cleartext", "http", "192.168.11.2:40000", http.StatusForbidden},
		{"service tunnel", "https", "10.250.0.2:40000", http.StatusForbidden},
		{"public source", "https", "198.51.100.2:40000", http.StatusForbidden},
		{"private TLS", "https", "192.168.11.2:40000", http.StatusOK},
	} {
		t.Run(tt.name, func(t *testing.T) {
			request := httptest.NewRequest(http.MethodGet, tt.scheme+"://controller.test/", nil)
			request.RemoteAddr = tt.remote
			request.Header.Set("X-Forwarded-For", "192.168.11.2")
			recorder := httptest.NewRecorder()
			handler.ServeHTTP(recorder, request)
			if recorder.Code != tt.want {
				t.Fatalf("status = %d, want %d", recorder.Code, tt.want)
			}
			if recorder.Code == http.StatusOK {
				if got := recorder.Header().Get("Content-Security-Policy"); !strings.Contains(got, "frame-ancestors 'none'") {
					t.Fatalf("missing frame protection in %q", got)
				}
				if got := recorder.Header().Get("Cache-Control"); got != "no-store" {
					t.Fatalf("Cache-Control = %q", got)
				}
			}
		})
	}
}

func TestPanelAdminSessionAndDevices(t *testing.T) {
	ctx := t.Context()
	store, err := registry.Open(ctx, filepath.Join(t.TempDir(), "nx.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })

	const password = "panel regression test password"
	credential, err := adminauth.HashPassword(password)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.SetAdminCredential(ctx, credential); err != nil {
		t.Fatal(err)
	}
	key, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	const mac = "02:00:00:00:00:01"
	device, err := store.RegisterVerified(ctx, mac, base64.StdEncoding.EncodeToString(key.PublicKey().Bytes()), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	address := netip.MustParseAddr(device.Address)
	var probes atomic.Int32
	var unexpectedProbe atomic.Bool
	handler := New(store, []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8")}, func(_ context.Context, addressToProbe netip.Addr) string {
		probes.Add(1)
		if addressToProbe != address {
			unexpectedProbe.Store(true)
		}
		return "online"
	}, nil, nil)
	server := httptest.NewTLSServer(handler)
	t.Cleanup(server.Close)
	client := server.Client()
	var cookie *http.Cookie
	call := func(method, path, body, csrf, origin string, want int) (*http.Response, []byte) {
		t.Helper()
		request, err := http.NewRequestWithContext(ctx, method, server.URL+path, strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		if body != "" {
			request.Header.Set("Content-Type", "application/json")
		}
		if cookie != nil {
			request.AddCookie(cookie)
		}
		if csrf != "" {
			request.Header.Set("X-NX-CSRF", csrf)
		}
		if origin != "" {
			request.Header.Set("Origin", origin)
		}
		response, err := client.Do(request)
		if err != nil {
			t.Fatal(err)
		}
		defer response.Body.Close()
		data, err := io.ReadAll(response.Body)
		if err != nil {
			t.Fatal(err)
		}
		if response.StatusCode != want {
			t.Fatalf("%s %s: status = %d, want %d, body = %s", method, path, response.StatusCode, want, data)
		}
		return response, data
	}
	decode := func(data []byte, value any) {
		t.Helper()
		if err := json.Unmarshal(data, value); err != nil {
			t.Fatal(err)
		}
	}

	call(http.MethodGet, "/api/devices", "", "", "", http.StatusUnauthorized)
	call(http.MethodGet, "/api/devices.csv", "", "", "", http.StatusUnauthorized)
	call(http.MethodGet, "/api/jobs", "", "", "", http.StatusUnauthorized)
	call(http.MethodGet, "/api/audit", "", "", "", http.StatusUnauthorized)
	const devicePath = "/api/devices/" + mac
	call(http.MethodGet, devicePath+"/management", "", "", "", http.StatusUnauthorized)
	login, data := call(http.MethodPost, "/api/login", fmt.Sprintf(`{"password":%q}`, password), "", server.URL, http.StatusOK)
	cookies := login.Cookies()
	if len(cookies) != 1 {
		t.Fatalf("login returned %d cookies, want 1", len(cookies))
	}
	cookie = cookies[0]
	if cookie.Name != "__Host-nx_admin" || cookie.Value == "" || !cookie.Secure || !cookie.HttpOnly ||
		cookie.SameSite != http.SameSiteStrictMode || cookie.Path != "/" || cookie.Domain != "" {
		t.Fatal("administrator cookie does not meet the host-only HTTPS policy")
	}
	var session sessionReply
	decode(data, &session)
	if session.CSRFToken == "" || session.CSRFToken == cookie.Value || time.Until(session.ExpiresAt) < 29*time.Minute ||
		time.Until(session.ExpiresAt) > 30*time.Minute {
		t.Fatal("incorrect CSRF token or session deadline")
	}

	const groupBody = `{"name":"Лаборатория"}`
	call(http.MethodPost, "/api/groups", groupBody, "", server.URL, http.StatusForbidden)
	call(http.MethodPost, "/api/groups", groupBody, session.CSRFToken, "https://foreign.example", http.StatusForbidden)
	_, data = call(http.MethodGet, "/api/groups", "", "", "", http.StatusOK)
	var groups []registry.Group
	decode(data, &groups)
	if len(groups) != 0 {
		t.Fatal("blocked write left a group in the registry")
	}
	_, data = call(http.MethodPost, "/api/groups", groupBody, session.CSRFToken, server.URL, http.StatusCreated)
	var group registry.Group
	decode(data, &group)
	if group.ID <= 0 || group.Name != "Лаборатория" {
		t.Fatalf("group = %+v", group)
	}

	const unknownMAC = "02:00:00:00:00:02"
	call(http.MethodGet, "/api/devices/"+unknownMAC+"/management?address="+device.Address, "", "", "", http.StatusNotFound)
	call(http.MethodGet, "/api/devices/invalid/management", "", "", "", http.StatusBadRequest)
	_, data = call(http.MethodGet, devicePath+"/management?address=192.0.2.1", "", "", "", http.StatusOK)
	var management struct {
		Address string `json:"address"`
	}
	decode(data, &management)
	if management.Address != device.Address {
		t.Fatalf("management address = %q, want registered address %q", management.Address, device.Address)
	}
	if err := store.SetDeviceBlocked(ctx, mac, true); err != nil {
		t.Fatal(err)
	}
	call(http.MethodGet, devicePath+"/management", "", "", "", http.StatusForbidden)
	if err := store.SetDeviceBlocked(ctx, mac, false); err != nil {
		t.Fatal(err)
	}
	call(http.MethodPut, devicePath+"/name", `{"name":"=Роутер"}`, session.CSRFToken, "", http.StatusOK)
	call(http.MethodPut, devicePath+"/group", fmt.Sprintf(`{"group_id":%d}`, group.ID), session.CSRFToken, "", http.StatusOK)
	call(http.MethodPut, devicePath+"/group", `{}`, session.CSRFToken, "", http.StatusBadRequest)
	query := fmt.Sprintf("?group=%d&q=%s&page=1&page_size=25", group.ID, url.QueryEscape("роутер"))
	_, data = call(http.MethodGet, "/api/devices"+query, "", "", "", http.StatusOK)
	var listed registry.DeviceList
	decode(data, &listed)
	if listed.Total != 1 || len(listed.Devices) != 1 || listed.Devices[0].MAC != mac ||
		listed.Devices[0].GroupID == nil || *listed.Devices[0].GroupID != group.ID {
		t.Fatalf("group filter and Unicode query returned %+v", listed)
	}
	csvResponse, data := call(http.MethodGet, "/api/devices.csv"+query, "", "", "", http.StatusOK)
	if got := csvResponse.Header.Get("Content-Disposition"); got != `attachment; filename="nx-devices.csv"` {
		t.Fatalf("CSV Content-Disposition = %q", got)
	}
	records, err := csv.NewReader(strings.NewReader(strings.TrimPrefix(string(data), "\uFEFF"))).ReadAll()
	if err != nil || len(records) != 2 || records[1][1] != "'=Роутер" {
		t.Fatalf("CSV formula protection returned %q, %v", records, err)
	}
	call(http.MethodPut, devicePath+"/group", `{"group_id":null}`, session.CSRFToken, "", http.StatusOK)
	_, data = call(http.MethodGet, "/api/devices?group=0", "", "", "", http.StatusOK)
	decode(data, &listed)
	if listed.Total != 1 || len(listed.Devices) != 1 || listed.Devices[0].GroupID != nil {
		t.Fatalf("ungrouped devices = %+v", listed)
	}

	_, data = call(http.MethodPost, "/api/availability", fmt.Sprintf(`{"macs":[%q,%q,%q]}`, mac, unknownMAC, mac),
		session.CSRFToken, "", http.StatusOK)
	var availability struct {
		Status map[string]string `json:"status"`
	}
	decode(data, &availability)
	if probes.Load() != 1 || unexpectedProbe.Load() || availability.Status[mac] != "online" || availability.Status[unknownMAC] != "unknown" {
		t.Fatalf("unexpected probe count %d or status %v", probes.Load(), availability.Status)
	}
	sessionResponse, data := call(http.MethodGet, "/api/session", "", "", "", http.StatusOK)
	var checked sessionReply
	decode(data, &checked)
	if !session.ExpiresAt.Equal(checked.ExpiresAt) || len(sessionResponse.Cookies()) != 0 {
		t.Fatal("reading data or checking availability renewed the session")
	}
	touched, data := call(http.MethodPost, "/api/session/activity", "{}", session.CSRFToken, "", http.StatusOK)
	decode(data, &checked)
	if !checked.ExpiresAt.After(session.ExpiresAt) || checked.CSRFToken != session.CSRFToken || len(touched.Cookies()) != 1 {
		t.Fatal("user activity did not renew the session")
	}
	peer, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	job := registry.WireGuardJobRequest{
		ID: "job-test", Mode: registry.WireGuardSerial,
		Payload: registry.WireGuardJobPayload{Endpoint: "192.0.2.12:51820", ServerPublicKey: base64.StdEncoding.EncodeToString(peer.PublicKey().Bytes())},
		Targets: []registry.WireGuardTargetSpec{{MAC: mac, ExpectedVersion: device.ConfigVersion}},
	}
	body, err := json.Marshal(job)
	if err != nil {
		t.Fatal(err)
	}
	call(http.MethodPost, "/api/jobs", string(body), "", server.URL, http.StatusForbidden)
	call(http.MethodPost, "/api/jobs", string(body), session.CSRFToken, "https://foreign.example", http.StatusForbidden)
	for range 2 {
		call(http.MethodPost, "/api/jobs", string(body), session.CSRFToken, server.URL, http.StatusCreated)
	}
	job.ID, job.Targets[0].ExpectedVersion = "outdated", device.ConfigVersion+1
	body, err = json.Marshal(job)
	if err != nil {
		t.Fatal(err)
	}
	_, data = call(http.MethodPost, "/api/jobs", string(body), session.CSRFToken, server.URL, http.StatusConflict)
	if !strings.Contains(string(data), "config_version_stale") {
		t.Fatalf("outdated configuration not diagnosed: %s", data)
	}
	_, data = call(http.MethodGet, "/api/jobs?state=active&limit=1", "", "", "", http.StatusOK)
	var jobs registry.WireGuardJobList
	decode(data, &jobs)
	if jobs.Total != 1 || len(jobs.Jobs) != 1 || jobs.Jobs[0].TargetCount != 1 ||
		jobs.Jobs[0].ID != "job-test" || jobs.Jobs[0].States[registry.WireGuardPending] != 1 {
		t.Fatalf("active jobs: %+v", jobs)
	}
	call(http.MethodGet, "/api/jobs?state=invalid", "", "", "", http.StatusBadRequest)
	call(http.MethodGet, "/api/jobs/job-test", "", "", "", http.StatusOK)
	call(http.MethodPost, "/api/jobs/job-test/cancel", "{}", "", "", http.StatusForbidden)
	for range 2 {
		call(http.MethodPost, "/api/jobs/job-test/cancel", "{}", session.CSRFToken, server.URL, http.StatusOK)
	}
	_, data = call(http.MethodGet, "/api/jobs?state=finished", "", "", "", http.StatusOK)
	decode(data, &jobs)
	if jobs.Total != 1 || len(jobs.Jobs) != 1 || jobs.Jobs[0].States[registry.WireGuardCancelled] != 1 {
		t.Fatalf("finished jobs: %+v", jobs)
	}

	bulkPath := "/api/devices/bulk"
	call(http.MethodPost, bulkPath, fmt.Sprintf(`{"operation":"delete","macs":[%q]}`, mac),
		session.CSRFToken, server.URL, http.StatusBadRequest)
	call(http.MethodPost, bulkPath, fmt.Sprintf(`{"operation":"block","macs":[%q,%q]}`, mac, unknownMAC),
		session.CSRFToken, server.URL, http.StatusNotFound)
	call(http.MethodGet, devicePath+"/management", "", "", "", http.StatusOK)
	for _, action := range []struct {
		operation  string
		management int
	}{{"block", http.StatusForbidden}, {"unblock", http.StatusOK}, {"delete", http.StatusNotFound}} {
		body := fmt.Sprintf(`{"operation":%q,"macs":[%q],"confirm_delete":%t}`, action.operation, mac, action.operation == "delete")
		_, data = call(http.MethodPost, bulkPath, body, session.CSRFToken, server.URL, http.StatusOK)
		var reply struct {
			Updated int  `json:"updated"`
			Plan    bool `json:"wireguard_plan_required"`
		}
		decode(data, &reply)
		if reply.Updated != 1 || !reply.Plan {
			t.Fatalf("bulk %s: %+v", action.operation, reply)
		}
		call(http.MethodGet, devicePath+"/management", "", "", "", action.management)
	}
	_, data = call(http.MethodGet, "/api/audit?limit=5", "", "", "", http.StatusOK)
	var audit registry.AdminAuditList
	decode(data, &audit)
	wantActions := []string{"devices_deleted", "devices_unblocked", "devices_blocked", "wireguard_job_cancelled", "wireguard_job_created"}
	if audit.Total < len(wantActions) || len(audit.Entries) != len(wantActions) {
		t.Fatalf("audit activity: %+v", audit)
	}
	for i, entry := range audit.Entries {
		if entry.Action != wantActions[i] || len(entry.MACs) != 1 || entry.MACs[0] != mac {
			t.Fatalf("audit entry %d: %+v", i, entry)
		}
	}
	logout, _ := call(http.MethodPost, "/api/logout", "{}", session.CSRFToken, "", http.StatusOK)
	if cookies := logout.Cookies(); len(cookies) != 1 || cookies[0].Name != cookie.Name || cookies[0].MaxAge != -1 {
		t.Fatal("logout did not remove the cookie")
	}
	call(http.MethodGet, "/api/session", "", "", "", http.StatusUnauthorized)
}
