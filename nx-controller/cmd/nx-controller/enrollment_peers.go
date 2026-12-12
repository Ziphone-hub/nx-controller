package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"runtime"
	"slices"
	"time"

	"nx-controller/internal/registry"
	"nx-controller/internal/wgconfig"
)

const (
	enrollmentPeerInterval = 5 * time.Second
	enrollmentActivePlan   = "/var/run/nx-wireguard/active/plan.json"
)

func runEnrollmentPeers(ctx context.Context, args []string, out io.Writer) error {
	if runtime.GOOS != "linux" {
		return errors.New("enrollment peer reconciliation requires Linux")
	}
	flags := flag.NewFlagSet("serve-enrollment-peers", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	database := flags.String("database", "", "existing registry database")
	planPath := flags.String("plan", "/etc/nx-wireguard/plan.json", "persistent WireGuard server plan")
	once := flags.Bool("once", false, "reconcile once and report any failure")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if flags.NArg() != 0 || !filepath.IsAbs(*database) || !filepath.IsAbs(*planPath) {
		return errors.New("supply absolute paths for -database and -plan")
	}

	// Serialize this writer across procd restarts and explicit invocations.
	guard, err := net.Listen("unix", "@nx-controller-enrollment-peers-v1")
	if err != nil {
		return fmt.Errorf("acquire enrollment peer lock: %w", err)
	}
	defer guard.Close()
	if *once {
		return reconcileEnrollmentPeers(ctx, *database, *planPath)
	}
	ticker := time.NewTicker(enrollmentPeerInterval)
	defer ticker.Stop()
	var previousError string
	for {
		err := reconcileEnrollmentPeers(ctx, *database, *planPath)
		message := ""
		if err != nil {
			message = err.Error()
			if message != previousError && ctx.Err() == nil {
				fmt.Fprintln(out, message)
			}
		}
		previousError = message
		select {
		case <-ctx.Done():
			return nil
		case <-ticker.C:
		}
	}
}

func reconcileEnrollmentPeers(ctx context.Context, database, path string) error {
	active, err := readActiveManagementPlan(enrollmentActivePlan)
	if errors.Is(err, os.ErrNotExist) {
		// The ordinary WireGuard service restores its persistent plan when WAN
		// returns. Do not start a stopped service on behalf of enrollment.
		return nil
	}
	if err != nil {
		return err
	}
	if active.Role != wgconfig.Server {
		return errors.New("enrollment requires an active WireGuard server plan")
	}
	persistent, err := readActiveManagementPlan(path)
	if err != nil {
		return err
	}
	lookup, stop := context.WithTimeout(ctx, 10*time.Second)
	store, err := openExistingRegistry(lookup, database)
	if err != nil {
		stop()
		return err
	}
	authorized, err := store.EnrollmentPeers(lookup)
	err = errors.Join(err, store.Close())
	stop()
	if err != nil {
		return err
	}

	next, err := enrollmentPeerPlan(active, persistent, authorized)
	if err != nil {
		return err
	}
	if !reflect.DeepEqual(persistent, next) {
		if err := publishEnrollmentPlan(path, persistent, next); err != nil {
			return err
		}
	}
	if reflect.DeepEqual(active, next) {
		return nil
	}

	// Publishing first makes the desired plan durable across interruption.
	// Reconciliation recognizes the approved peers and key changes on retry.
	reload, stopReload := context.WithTimeout(ctx, 45*time.Second)
	defer stopReload()
	if err := exec.CommandContext(reload, "/etc/init.d/nx-wireguard", "reload").Run(); err != nil {
		if reload.Err() != nil {
			return reload.Err()
		}
		return errors.Join(fmt.Errorf("reload enrolled WireGuard peers: %w", err),
			publishEnrollmentPlan(path, next, active))
	}
	return nil
}

func enrollmentPeerPlan(active, persistent wgconfig.Plan, authorized []registry.WireGuardPeer) (wgconfig.Plan, error) {
	base, desired := active, persistent
	base.Peers, desired.Peers = nil, nil
	if persistent.Role != wgconfig.Server || !reflect.DeepEqual(base, desired) {
		return wgconfig.Plan{}, errors.New("WireGuard server policy changed; enrollment is waiting for its activation")
	}

	eligible := make(map[string]wgconfig.Peer, len(authorized))
	previousKeys := make(map[string][]string, len(authorized))
	eligibleAddresses := make(map[string]wgconfig.Peer, len(authorized))
	for _, peer := range authorized {
		desired := wgconfig.Peer{
			PublicKey: peer.PublicKey,
			AllowedIP: peer.Address + "/32",
			Blocked:   peer.Blocked,
		}
		eligible[peer.PublicKey] = desired
		eligibleAddresses[desired.AllowedIP] = desired
		previousKeys[desired.AllowedIP] = peer.PreviousPublicKeys
	}
	// An address can retain a live peer after its registry entry is deleted.
	// Reuse still requires a key explicitly recorded for that address.
	replacementFor := func(peer wgconfig.Peer) (wgconfig.Peer, bool) {
		candidate := eligibleAddresses[peer.AllowedIP]
		return candidate, candidate.PublicKey != peer.PublicKey &&
			slices.Contains(previousKeys[peer.AllowedIP], peer.PublicKey)
	}
	activeByAddress := make(map[string]wgconfig.Peer, len(active.Peers))
	persistentByAddress := make(map[string]wgconfig.Peer, len(persistent.Peers))
	for _, peer := range persistent.Peers {
		persistentByAddress[peer.AllowedIP] = peer
	}
	for _, peer := range active.Peers {
		activeByAddress[peer.AllowedIP] = peer
		planned, present := persistentByAddress[peer.AllowedIP]
		if planned == peer {
			continue
		}
		approved, rotatesActive := replacementFor(peer)
		_, approvedIntermediate := replacementFor(planned)
		activeIsCurrent := eligible[peer.PublicKey].AllowedIP == peer.AllowedIP
		transition := (rotatesActive && planned.PublicKey == approved.PublicKey) ||
			(approvedIntermediate && (rotatesActive || activeIsCurrent))
		if !present || planned.PublicKey == peer.PublicKey || !transition {
			return wgconfig.Plan{}, errors.New("the desired WireGuard plan would replace a peer without an approved key change")
		}
	}
	next := persistent
	next.Peers = slices.Clone(persistent.Peers)
	addresses := make(map[string]bool, len(next.Peers))
	keys := make(map[string]bool, len(next.Peers))
	for _, peer := range next.Peers {
		addresses[peer.AllowedIP], keys[peer.PublicKey] = true, true
	}
	for idx, peer := range persistent.Peers {
		current, registered := eligible[peer.PublicKey]
		registered = registered && current.AllowedIP == peer.AllowedIP
		replacement, rotatesPeer := replacementFor(peer)
		if activeByAddress[peer.AllowedIP] != peer {
			if !registered && !rotatesPeer {
				return wgconfig.Plan{}, errors.New("the desired WireGuard plan includes an unactivated non-enrollment peer")
			}
			if registered {
				next.Peers[idx] = current
			}
		}
		if rotatesPeer && !keys[replacement.PublicKey] {
			next.Peers[idx] = replacement
			delete(keys, peer.PublicKey)
			keys[replacement.PublicKey] = true
		}
	}
	for _, peer := range authorized {
		addition := eligible[peer.PublicKey]
		if addresses[addition.AllowedIP] || keys[addition.PublicKey] {
			continue
		}
		next.Peers = append(next.Peers, addition)
		addresses[addition.AllowedIP], keys[addition.PublicKey] = true, true
	}
	return next, next.Validate()
}

func publishEnrollmentPlan(path string, expected, next wgconfig.Plan) error {
	current, err := readActiveManagementPlan(path)
	if err != nil {
		return err
	}
	if !reflect.DeepEqual(current, expected) {
		return errors.New("the persistent WireGuard plan changed during enrollment")
	}
	dir := filepath.Dir(path)
	file, err := os.CreateTemp(dir, ".enrollment-plan-*")
	if err != nil {
		return err
	}
	defer os.Remove(file.Name())
	defer file.Close()
	if err := json.NewEncoder(file).Encode(next); err != nil {
		return err
	}
	if err := file.Sync(); err != nil {
		return err
	}
	if err := file.Close(); err != nil {
		return err
	}
	if err := os.Rename(file.Name(), path); err != nil {
		return err
	}
	directory, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer directory.Close()
	return directory.Sync()
}
