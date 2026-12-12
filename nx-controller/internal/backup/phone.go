package backup

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"nx-controller/internal/regprotocol"
)

// This synthetic member contains only the two NX-owned sections. It is never
// sourced as a shell or UCI script and is not installed into the active etc tree.
const phonePath = "etc/nx-controller/phone-network.json"

type phoneState struct {
	Port       int    `json:"port"`
	PrivateKey string `json:"private_key"`
	PeerKey    string `json:"peer_public_key,omitempty"`
}

func (s phoneState) valid() bool {
	raw, err := base64.StdEncoding.Strict().DecodeString(s.PrivateKey)
	defer clear(raw)
	if err != nil || len(raw) != 32 || base64.StdEncoding.EncodeToString(raw) != s.PrivateKey ||
		bytes.Equal(raw, make([]byte, 32)) || s.Port < 1 || s.Port > 65535 {
		return false
	}
	if s.PeerKey != "" {
		_, err = regprotocol.ParsePublicKey(s.PeerKey)
	}
	return err == nil
}

func decodePhone(data []byte) (phoneState, error) {
	var s phoneState
	if len(data) < 512 && json.Unmarshal(data, &s) == nil && s.valid() {
		// Only the canonical representation is accepted. This also rejects
		// duplicate or unrecognized fields before using the recovered keys.
		encoded, err := json.Marshal(s)
		defer clear(encoded)
		if err == nil && bytes.Equal(data, encoded) {
			return s, nil
		}
	}
	return phoneState{}, errors.New("invalid phone WireGuard backup member")
}

type phoneUCI func(input string, args ...string) ([]byte, error)

func uciRunner(ctx context.Context, flags ...string) phoneUCI {
	return func(input string, args ...string) ([]byte, error) {
		cmd := exec.CommandContext(ctx, "uci", append(slices.Clone(flags), args...)...)
		cmd.Stdin = strings.NewReader(input)
		return cmd.Output()
	}
}

func phoneSection(run phoneUCI, section string) (map[string]string, error) {
	raw, err := run("", "-X", "show", section)
	if err != nil {
		// The package was parsed separately; UCI uses exit 1 for an absent section.
		var exit *exec.ExitError
		if errors.As(err, &exit) && exit.ExitCode() == 1 {
			return nil, nil
		}
		return nil, errors.New("could not read phone network section")
	}
	defer clear(raw)
	values := make(map[string]string)
	for line := range strings.Lines(string(raw)) {
		path, value, ok := strings.Cut(strings.TrimSuffix(line, "\n"), "=")
		suffix, match := strings.CutPrefix(path, section)
		if !ok || !match || (suffix != "" && !strings.HasPrefix(suffix, ".")) {
			return nil, errors.New("invalid phone network settings")
		}
		if _, exists := values[suffix]; exists {
			return nil, errors.New("duplicate phone network option")
		}
		value = strings.TrimPrefix(value, "'")
		values[suffix] = strings.TrimSuffix(value, "'")
	}
	return values, nil
}

func readPhone(run phoneUCI, pkg string) (phoneState, error) {
	// Validate the full package once so a damaged network file is distinguishable
	// from a valid unpaired device. Never include this output in diagnostics.
	b, err := run("", "show", pkg)
	clear(b)
	if err != nil {
		return phoneState{}, errors.New("could not parse network configuration")
	}
	iface, err := phoneSection(run, pkg+".nx_admin")
	if err != nil {
		return phoneState{}, err
	}
	peer, err := phoneSection(run, pkg+".nx_admin_phone")
	if err != nil {
		return phoneState{}, err
	}
	if iface == nil && peer == nil {
		return phoneState{}, nil
	}
	s := phoneState{PrivateKey: iface[".private_key"], PeerKey: peer[".public_key"]}
	s.Port, err = strconv.Atoi(iface[".listen_port"])
	if err != nil || !s.valid() || strconv.Itoa(s.Port) != iface[".listen_port"] ||
		len(iface) != 5 || iface[""] != "interface" || iface[".proto"] != "wireguard" || iface[".addresses"] != "10.251.0.1/24" {
		return phoneState{}, errors.New("unsupported NX phone interface configuration")
	}
	if peer != nil && (len(peer) != 5 || s.PeerKey == "" || peer[""] != "wireguard_nx_admin" ||
		peer[".description"] != "NX Controller phone" || peer[".allowed_ips"] != "10.251.0.2/32" || peer[".route_allowed_ips"] != "0") {
		return phoneState{}, errors.New("unsupported NX phone peer configuration")
	}
	return s, nil
}

func capturePhone(ctx context.Context, root, tmp string) ([]byte, error) {
	path, err := existingPath(filepath.Join(root, "etc", "config", "network"))
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	config, err := readRegular(path, 8<<20, false)
	if err != nil {
		return nil, err
	}
	defer clear(config)
	// The private alias makes every read see the same committed file, isolated
	// from live UCI deltas and concurrent replacements of the network config.
	pkg := "nx_phone_" + strings.TrimPrefix(filepath.Base(tmp), "nx-backup-snapshot-")
	if err := savePrivate(filepath.Join(tmp, pkg), config); err != nil {
		return nil, err
	}
	delta := filepath.Join(tmp, "delta")
	if err := os.Mkdir(delta, 0700); err != nil {
		return nil, err
	}
	run := uciRunner(ctx, "-q", "-c", tmp, "-P", delta)
	state, err := readPhone(run, pkg)
	if err != nil || state.PrivateKey == "" {
		return nil, err
	}
	return json.Marshal(state)
}

// RestorePhone checks or applies the authenticated, staged member before the NX
// database is published. Only the missing sections are written. A completed
// commit can be retried after power loss without rotating either identity.
func RestorePhone(ctx context.Context, path string, apply bool) error {
	path, err := existingPath(path)
	if err != nil {
		return err
	}
	data, err := readRegular(path, 512, true)
	if err != nil {
		return err
	}
	defer clear(data)
	saved, err := decodePhone(data)
	if err != nil {
		return err
	}
	run := uciRunner(ctx, "-q")
	changes, err := run("", "changes", "network")
	if err != nil || len(changes) != 0 {
		return errors.New("pending network changes prevent phone recovery")
	}
	current, err := readPhone(run, "network")
	if err != nil {
		return err
	}
	batch, err := phoneBatch(current, saved)
	if err != nil || !apply || batch == "" {
		return err
	}
	delta, err := os.MkdirTemp("", "nx-phone-delta-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(delta)
	if _, err := run(batch, "-P", delta, "batch"); err != nil {
		return errors.New("could not stage phone network recovery")
	}
	changes, err = run("", "changes", "network")
	if err != nil || len(changes) != 0 {
		return errors.New("network changed during phone recovery")
	}
	again, err := readPhone(run, "network")
	if err != nil || again != current {
		return errors.New("phone network changed during recovery")
	}
	if _, err := run("", "-p", delta, "commit", "network"); err != nil {
		return errors.New("could not commit phone network recovery")
	}
	again, err = readPhone(run, "network")
	if err != nil || again != saved {
		return errors.New("could not verify restored phone network")
	}
	return nil
}

func phoneBatch(current, saved phoneState) (string, error) {
	if current == saved {
		return "", nil
	}
	var batch strings.Builder
	if current.PrivateKey == "" {
		fmt.Fprintf(&batch, "set network.nx_admin=interface\nset network.nx_admin.proto=wireguard\nset network.nx_admin.private_key='%s'\nset network.nx_admin.listen_port=%d\nadd_list network.nx_admin.addresses='10.251.0.1/24'\n", saved.PrivateKey, saved.Port)
	} else if current.PrivateKey != saved.PrivateKey || current.Port != saved.Port || current.PeerKey != "" {
		return "", errors.New("existing phone network conflicts with the recovery archive")
	}
	if saved.PeerKey != "" {
		fmt.Fprintf(&batch, "set network.nx_admin_phone=wireguard_nx_admin\nset network.nx_admin_phone.description='NX Controller phone'\nset network.nx_admin_phone.public_key='%s'\nadd_list network.nx_admin_phone.allowed_ips='10.251.0.2/32'\nset network.nx_admin_phone.route_allowed_ips=0\n", saved.PeerKey)
	}
	return batch.String(), nil
}
