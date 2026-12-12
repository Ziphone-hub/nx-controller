package main

import (
	"bytes"
	"encoding/base64"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"nx-controller/internal/registry"
	"nx-controller/internal/wgconfig"
)

func testEnrollmentKey(value byte) string {
	return base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{value}, 32))
}

func testEnrollmentPlan() wgconfig.Plan {
	return wgconfig.Plan{
		Version:    wgconfig.Version,
		Role:       wgconfig.Server,
		Address:    wgconfig.ServerAddress,
		ListenPort: 51820,
		JobPort:    8444,
		Peers:      []wgconfig.Peer{{PublicKey: testEnrollmentKey(7), AllowedIP: "10.250.0.2/32"}},
		Management: &wgconfig.Management{RegistryPolicy: true, Sources: []wgconfig.ManagementSource{{
			Kind: wgconfig.ManagementLAN, Interface: "br-lan", Network: "192.168.5.0/24",
		}}},
	}
}

func TestEnrollmentPeerPlanAddsOnlyNonConflictingPeers(t *testing.T) {
	active := testEnrollmentPlan()
	allowed := []registry.WireGuardPeer{
		{PublicKey: testEnrollmentKey(13), Address: "10.250.0.2"},
		{PublicKey: testEnrollmentKey(7), Address: "10.250.0.8"},
		{PublicKey: testEnrollmentKey(11), Address: "10.250.0.3"},
	}
	next, err := enrollmentPeerPlan(active, active, allowed)
	if err != nil {
		t.Fatal(err)
	}
	want := testEnrollmentPlan()
	want.Peers = append(want.Peers, wgconfig.Peer{PublicKey: testEnrollmentKey(11), AllowedIP: "10.250.0.3/32"})
	if !reflect.DeepEqual(next, want) || len(active.Peers) != 1 {
		t.Fatalf("unexpected enrollment plan: %+v", next)
	}
	retry, err := enrollmentPeerPlan(active, next, allowed)
	if err != nil || !reflect.DeepEqual(retry, next) {
		t.Fatalf("durable but unapplied plan is not replayable: %+v, %v", retry, err)
	}
	allowed[2].Blocked = true
	retry, err = enrollmentPeerPlan(active, next, allowed)
	if err != nil || !retry.Peers[1].Blocked {
		t.Fatalf("retry did not preserve the new peer's current restriction: %+v, %v", retry, err)
	}
}

func TestEnrollmentPeerPlanDoesNotPublishOtherChanges(t *testing.T) {
	active := testEnrollmentPlan()
	t.Run("server policy", func(t *testing.T) {
		desired := active
		desired.JobPort = 9999
		if _, err := enrollmentPeerPlan(active, desired, nil); err == nil {
			t.Fatal("an unrelated policy change was accepted")
		}
	})
	t.Run("peer removal", func(t *testing.T) {
		desired := active
		desired.Peers = nil
		if _, err := enrollmentPeerPlan(active, desired, nil); err == nil {
			t.Fatal("removal of an active peer was accepted")
		}
	})
	t.Run("unrelated pending peer", func(t *testing.T) {
		desired := testEnrollmentPlan()
		desired.Peers = append(desired.Peers, wgconfig.Peer{PublicKey: testEnrollmentKey(11), AllowedIP: "10.250.0.3/32"})
		if _, err := enrollmentPeerPlan(active, desired, nil); err == nil {
			t.Fatal("an addition outside enrollment was accepted")
		}
	})
}

func TestEnrollmentPeerPlanAppliesOnlyApprovedReplacement(t *testing.T) {
	active := testEnrollmentPlan()
	previous := active.Peers[0].PublicKey
	approved := testEnrollmentKey(13)
	other := wgconfig.Peer{PublicKey: testEnrollmentKey(11), AllowedIP: "10.250.0.3/32"}
	active.Peers = append(active.Peers, other)
	allowed := []registry.WireGuardPeer{{
		Address: "10.250.0.2", PublicKey: approved, Blocked: true,
		PreviousPublicKeys: []string{previous},
	}}
	next, err := enrollmentPeerPlan(active, active, allowed)
	if err != nil {
		t.Fatal(err)
	}
	if next.Peers[0].PublicKey != approved || !next.Peers[0].Blocked || next.Peers[1] != other ||
		active.Peers[0].PublicKey != previous {
		t.Fatalf("unexpected replacement: %+v", next.Peers)
	}
	retry, err := enrollmentPeerPlan(active, next, allowed)
	if err != nil || !reflect.DeepEqual(retry, next) {
		t.Fatalf("published replacement cannot be replayed: %+v, %v", retry, err)
	}
	if _, err := enrollmentPeerPlan(active, next, nil); err == nil {
		t.Fatal("an unapproved replacement was accepted")
	}
}

func TestEnrollmentPeerPlanReplaysMultipleApprovedReplacements(t *testing.T) {
	active := testEnrollmentPlan()
	first := active.Peers[0].PublicKey
	intermediate := testEnrollmentKey(12)
	current := testEnrollmentKey(13)
	persistent := testEnrollmentPlan()
	persistent.Peers[0].PublicKey = intermediate
	allowed := []registry.WireGuardPeer{{
		Address: "10.250.0.2", PublicKey: current, PreviousPublicKeys: []string{first, intermediate},
	}}
	next, err := enrollmentPeerPlan(active, persistent, allowed)
	if err != nil || len(next.Peers) != 1 || next.Peers[0].PublicKey != current {
		t.Fatalf("a partially applied replacement was not reconciled: %+v, %v", next, err)
	}
	allowed[0].Address = "10.250.0.3"
	if _, err := enrollmentPeerPlan(active, persistent, allowed); err == nil {
		t.Fatal("a replacement approved at a different address was accepted")
	}
}

func TestEnrollmentPeerPlanRestoresDurablePlanWhenActiveKeyIsApprovedAgain(t *testing.T) {
	active := testEnrollmentPlan()
	persistent := testEnrollmentPlan()
	persistent.Peers[0].PublicKey = testEnrollmentKey(13)
	allowed := []registry.WireGuardPeer{{
		Address: "10.250.0.2", PublicKey: active.Peers[0].PublicKey,
		PreviousPublicKeys: []string{persistent.Peers[0].PublicKey},
	}}
	next, err := enrollmentPeerPlan(active, persistent, allowed)
	if err != nil || !reflect.DeepEqual(next, active) {
		t.Fatalf("the old staged key would survive a restart: %+v, %v", next, err)
	}
}

func TestEnrollmentPeerPlanReclaimsReleasedPeer(t *testing.T) {
	ctx := t.Context()
	store, err := registry.Open(ctx, filepath.Join(t.TempDir(), "nx.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	active := testEnrollmentPlan()
	unrelated := wgconfig.Peer{PublicKey: testEnrollmentKey(11), AllowedIP: "10.250.0.3/32"}
	active.Peers = append(active.Peers, unrelated)
	now := time.Now().UTC()
	old, err := store.RegisterVerified(ctx, "02:30:07:5c:87:11", active.Peers[0].PublicKey, now)
	if err != nil || old.Address+"/32" != active.Peers[0].AllowedIP {
		t.Fatalf("original registry peer: %+v, %v", old, err)
	}
	if err := store.Delete(ctx, old.MAC); err != nil {
		t.Fatal(err)
	}
	newKey := testEnrollmentKey(13)
	request, err := store.SubmitDiscovery(ctx, "02:30:07:5c:87:12", newKey, [32]byte{1}, now)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.AcceptDiscovery(ctx, request.RequestID, false, now); err != nil {
		t.Fatal(err)
	}
	peers, err := store.EnrollmentPeers(ctx)
	if err != nil {
		t.Fatal(err)
	}
	next, err := enrollmentPeerPlan(active, active, peers)
	if err != nil || len(next.Peers) != 2 || next.Peers[0].PublicKey != newKey || next.Peers[1] != unrelated {
		t.Fatalf("unexpected reclaimed plan: %+v, %v", next.Peers, err)
	}
	for _, durable := range []wgconfig.Plan{active, next} {
		retry, err := enrollmentPeerPlan(active, durable, peers)
		if err != nil || !reflect.DeepEqual(retry, next) {
			t.Fatalf("reconciliation after interrupted activation: %+v, %v", retry.Peers, err)
		}
	}
}
