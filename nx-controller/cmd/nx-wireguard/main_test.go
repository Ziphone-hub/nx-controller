package main

import (
	"bytes"
	"crypto/ecdh"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"testing"

	"nx-controller/internal/wgconfig"
)

func testIdentity(t *testing.T, label string) (string, string) {
	t.Helper()
	key := sha256.Sum256([]byte(label))
	identity, err := ecdh.X25519().NewPrivateKey(key[:])
	if err != nil {
		t.Fatal(err)
	}
	return base64.StdEncoding.EncodeToString(key[:]),
		base64.StdEncoding.EncodeToString(identity.PublicKey().Bytes())
}

func writeTestPlan(t *testing.T, publicKey string) (string, wgconfig.Plan) {
	t.Helper()
	plan, err := wgconfig.NewClient("10.250.0.2", publicKey, "192.0.2.20:51820")
	if err != nil {
		t.Fatal(err)
	}
	content, err := json.Marshal(plan)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "plan.json")
	if err := os.WriteFile(path, content, 0600); err != nil {
		t.Fatal(err)
	}
	return path, plan
}

func TestAlternateEndpointOnlyChangesTheInMemoryClientPeer(t *testing.T) {
	_, serverPublic := testIdentity(t, "server")
	path, plan := writeTestPlan(t, serverPublic)
	plan.JobVersion = 7
	plan.JobPort = 8444
	original, err := json.Marshal(plan)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, original, 0600); err != nil {
		t.Fatal(err)
	}
	const alternate = "192.0.2.21:51820"
	var out bytes.Buffer
	args := []string{"with-endpoint", "-plan", path, "-endpoint", alternate}
	if err := run(t.Context(), args, &out); err != nil {
		t.Fatal(err)
	}
	var got wgconfig.Plan
	if err := json.Unmarshal(out.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	plan.Peers[0].Endpoint = alternate
	if !reflect.DeepEqual(got, plan) {
		t.Fatalf("alternate plan = %+v, want %+v", got, plan)
	}
	current, err := os.ReadFile(path)
	if err != nil || !bytes.Equal(current, original) {
		t.Fatalf("confirmed plan changed, error: %v", err)
	}
	for _, invalid := range []string{"10.250.0.1:51820", "192.0.2.20:51820"} {
		args[4] = invalid
		out.Reset()
		if err := run(t.Context(), args, &out); err == nil || out.Len() != 0 {
			t.Fatalf("invalid alternate %q accepted, output %q, error %v", invalid, out.String(), err)
		}
	}
}

func TestValidateSummarizesAndChecksLocalIdentity(t *testing.T) {
	privateKey, _ := testIdentity(t, "client")
	serverPrivate, serverPublic := testIdentity(t, "server")
	path, _ := writeTestPlan(t, serverPublic)
	var out bytes.Buffer
	if err := run(t.Context(), []string{"validate", "-plan", path}, &out); err != nil {
		t.Fatal(err)
	}
	want := `{"role":"client","address":"10.250.0.2/32","listen_port":0}` + "\n"
	if got := out.String(); got != want {
		t.Fatalf("validation output %q; want %q", got, want)
	}
	if runtime.GOOS == "windows" {
		return // File-mode checks require Unix permissions.
	}
	keyFile := filepath.Join(t.TempDir(), "wireguard.key")
	if err := os.WriteFile(keyFile, []byte(privateKey+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	args := []string{"validate", "-plan", path, "-key-file", keyFile}
	if err := run(t.Context(), args, &out); err != nil || out.String() != want {
		t.Fatalf("validation with valid key: output %q, error %v", out.String(), err)
	}
	if err := os.WriteFile(keyFile, []byte(serverPrivate), 0600); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	if err := run(t.Context(), args, &out); exitCode(err) != 1 || out.Len() != 0 {
		t.Fatalf("validation with local peer key: output %q, error %v", out.String(), err)
	}
}

func TestStatusChecksOwnershipAndUpFlag(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("link status requires Linux")
	}
	_, serverPublic := testIdentity(t, "server")
	path, plan := writeTestPlan(t, serverPublic)
	wan := wgconfig.Underlay{Interface: "wan-test", Gateway: "192.0.2.1"}
	fingerprint, err := json.Marshal(struct {
		Plan wgconfig.Plan
		WAN  wgconfig.Underlay
	}{plan, wan})
	if err != nil {
		t.Fatal(err)
	}
	alias := fmt.Sprintf("nx-controller-wireguard/v1/%x", sha256.Sum256(fingerprint))
	binDir := t.TempDir()
	ip := `#!/bin/sh
case "$*" in
    '-j link show') printf '%s\n' "$TEST_LINKS" ;;
    '-j -N -4 rule show') printf '%s\n' "$TEST_RULES" ;;
    '-j -N -4 route show table all') printf '%s\n' '[{"type":"7","dst":"default","table":"250","flags":[]},{"dst":"192.0.2.20","gateway":"192.0.2.1","dev":"wan-test","table":"250","flags":[]},{"dst":"10.250.0.1","dev":"nxsvc","table":"251","scope":"253","prefsrc":"10.250.0.2","flags":[]}]' ;;
    *) exit 99 ;;
esac
`
	if err := os.WriteFile(filepath.Join(binDir, "ip"), []byte(ip), 0700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", binDir)
	allArgs := []string{"status", "-plan", path, "-wan-if", wan.Interface, "-wan-gateway", wan.Gateway}
	up := fmt.Sprintf(`[{"ifname":"nxsvc","ifalias":%q,"flags":["UP","LOWER_UP"]}]`, alias)
	tests := []struct {
		name        string
		links       string
		wanIf       string
		policyRules string
		code        int
	}{
		{"owned and up", up, wan.Interface, `[{"priority":10,"src":"all","fwmark":"0x4e580007","table":"250"},{"priority":11,"src":"all","dst":"10.250.0.1","table":"251"}]`, 0},
		{"missing own policy", up, wan.Interface, `[{"priority":10,"src":"all","fwmark":"0x4e580007","table":"250"}]`, 4},
		{"misleading priority", up, wan.Interface, `[{"priority":10,"src":"all","fwmark":"0x4e580007","table":"250"},{"priority":11,"src":"192.0.2.9","dst":"10.250.0.1","table":"251"}]`, 4},
		{"absent", `[{"ifname":"lo","flags":["UP"]}]`, wan.Interface, "", 3},
		{"foreign", `[{"ifname":"nxsvc","flags":["UP"]}]`, wan.Interface, "", 4},
		{"down", fmt.Sprintf(`[{"ifname":"nxsvc","ifalias":%q,"flags":["LOWER_UP"]}]`, alias), wan.Interface, "", 4},
		{"other WAN", up, "different-wan", "", 4},
		{"invalid JSON", "not-json", wan.Interface, "", 1},
		{"missing WAN", up, "", "", 1},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Setenv("TEST_LINKS", tt.links)
			t.Setenv("TEST_RULES", tt.policyRules)
			args := append([]string(nil), allArgs...)
			args[4] = tt.wanIf
			var out bytes.Buffer
			err := run(t.Context(), args, &out)
			if got := exitCode(err); got != tt.code {
				t.Fatalf("status = %d, error %v; want %d", got, err, tt.code)
			}
			if tt.code != 0 {
				if out.Len() != 0 {
					t.Fatalf("stdout on inactive status: %q", out.String())
				}
				return
			}
			want := `{"status":"active","interface":"nxsvc","role":"client","address":"10.250.0.2/32","listen_port":0}` + "\n"
			if got := out.String(); got != want {
				t.Fatalf("status output %q; want %q", got, want)
			}
		})
	}
}
