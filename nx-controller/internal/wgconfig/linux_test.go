package wgconfig

import (
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func TestRestoreConfirmedClientSkipsProbeWhileOrdinaryApplyFailsClosed(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("requires Linux link discovery")
	}
	interfaces, err := net.Interfaces()
	if err != nil {
		t.Fatal(err)
	}
	var wan Underlay
	for _, device := range interfaces {
		if device.Flags&net.FlagUp != 0 && device.Flags&net.FlagLoopback == 0 {
			wan.Interface = device.Name
			break
		}
	}
	if wan.Interface == "" {
		t.Skip("an up non-loopback interface is required")
	}
	privateKey, _ := testIdentity(t)
	_, serverKey := testIdentity(t)
	plan, err := NewClient("10.250.0.2", serverKey, "192.0.2.20:51820")
	if err != nil {
		t.Fatal(err)
	}
	bin := t.TempDir()
	for name, script := range map[string]string{
		"ip": `case "$*" in
            '-j -N -4 rule show') printf '%s\n' '[{"priority":105,"src":"all","fwmark":"0x100000","fwmask":"0x100000","table":"105"}]' ;;
            -j\ *) printf '[]\n' ;;
            *) printf '%s\n' "$*" >> "$NX_TEST_IP" ;;
        esac`,
		"nft":  "case \"$1\" in -j) printf '{\"nftables\":[]}\\n' ;; -f) /bin/cat >/dev/null ;; esac",
		"wg":   "/bin/cat >/dev/null",
		"ping": "printf 'called\\n' > \"$NX_TEST_PING\"; exit 1",
	} {
		if err := os.WriteFile(filepath.Join(bin, name), []byte("#!/bin/sh\n"+script+"\n"), 0700); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("PATH", bin)
	pingLog := filepath.Join(bin, "ping.log")
	ipLog := filepath.Join(bin, "ip.log")
	t.Setenv("NX_TEST_PING", pingLog)
	t.Setenv("NX_TEST_IP", ipLog)
	if err := RestoreConfirmedClient(t.Context(), plan, wan, privateKey); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(pingLog); !os.IsNotExist(err) {
		t.Fatalf("restoration unexpectedly probed the unreachable endpoint: %v", err)
	}
	if err := Apply(t.Context(), plan, wan, privateKey, 500*time.Millisecond); err == nil ||
		!strings.Contains(err.Error(), "authenticated service WireGuard probe did not succeed") {
		t.Fatalf("ordinary apply did not reject an unverified endpoint: %v", err)
	}
	if _, err := os.Stat(pingLog); err != nil {
		t.Fatalf("ordinary apply did not probe the candidate endpoint: %v", err)
	}
	commands, err := os.ReadFile(ipLog)
	if err != nil || !strings.Contains(string(commands), "link del dev nxsvc\n") {
		t.Fatalf("ordinary apply did not remove the failed client link: %v\n%s", err, commands)
	}
}

func TestServerPolicyDestination(t *testing.T) {
	changes := overlayChanges(Plan{Role: Server, Address: ServerAddress})
	tests := []struct {
		name  string
		rules string
		match bool
	}{
		{"split prefix from BPI", `[{"priority":11,"src":"all","dst":"10.250.0.0","dstlen":20,"table":"251"}]`, true},
		{"inline prefix", `[{"priority":11,"src":"all","dst":"10.250.0.0/20","table":"251"}]`, true},
		{"different length", `[{"priority":11,"src":"all","dst":"10.250.0.0","dstlen":21,"table":"251"}]`, false},
		{"bare address", `[{"priority":11,"src":"all","dst":"10.250.0.0","table":"251"}]`, false},
		{"conflicting lengths", `[{"priority":11,"src":"all","dst":"10.250.0.0/20","dstlen":21,"table":"251"}]`, false},
		{"foreign selector", `[{"priority":11,"src":"all","dst":"10.250.0.0","dstlen":20,"iif":"lan","table":"251"}]`, false},
		{"shared priority", `[{"priority":11,"src":"all","dst":"10.250.0.0","dstlen":20,"table":"251"},{"priority":11,"src":"all","table":"250"}]`, false},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			var state observedPolicy
			if err := json.Unmarshal([]byte(test.rules), &state.rules); err != nil {
				t.Fatal(err)
			}
			if got := changes[1].match.exists(state); got != test.match {
				t.Errorf("owned rule = %t, want %t", got, test.match)
			}
		})
	}
}

func TestServerPolicyRouteDestination(t *testing.T) {
	changes := overlayChanges(Plan{Role: Server, Address: ServerAddress})
	const inline = `{"dst":"10.250.0.0/20","dev":"nxsvc","table":"251","scope":"253","prefsrc":"10.250.0.1","flags":[]}`
	const split = `{"dst":"10.250.0.0","dstlen":20,"dev":"nxsvc","table":"251","scope":"253","prefsrc":"10.250.0.1","flags":[]}`
	tests := []struct {
		name   string
		routes string
		match  bool
	}{
		{"inline prefix", `[` + inline + `]`, true},
		{"split prefix", `[` + split + `]`, true},
		{"same destination on another device", `[{"dst":"10.250.0.0","dstlen":20,"dev":"tun0","table":"251","scope":"253","prefsrc":"10.250.0.1","flags":[]}]`, false},
		{"ambiguous destination", `[` + inline + `,` + split + `]`, false},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			var state observedPolicy
			if err := json.Unmarshal([]byte(test.routes), &state.routes); err != nil {
				t.Fatal(err)
			}
			if got := changes[0].match.exists(state); got != test.match {
				t.Errorf("owned route = %t, want %t", got, test.match)
			}
		})
	}
}
