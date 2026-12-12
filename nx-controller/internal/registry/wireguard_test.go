package registry

import (
	"path/filepath"
	"reflect"
	"slices"
	"testing"
)

func TestWireGuardPeersReflectActiveRegistrations(t *testing.T) {
	ctx := testContext(t)
	store := openTestRegistry(t, ctx, filepath.Join(t.TempDir(), "registry.sqlite"))
	register := func(number int, key string) Device {
		t.Helper()
		device, err := store.RegisterVerified(ctx, testMAC(number), key, registrationTime)
		if err != nil {
			t.Fatal(err)
		}
		return device
	}
	requirePeers := func(want ...WireGuardPeer) {
		t.Helper()
		peers, err := store.WireGuardPeers(ctx)
		if err != nil || !slices.EqualFunc(peers, want, func(a, b WireGuardPeer) bool { return reflect.DeepEqual(a, b) }) {
			t.Fatalf("WireGuard peers = %+v, error %v; want %+v", peers, err, want)
		}
	}

	requirePeers()
	removed := register(1, testKey("removed"))
	second := register(2, testKey("second"))
	if err := store.Delete(ctx, removed.MAC); err != nil {
		t.Fatal(err)
	}
	first := register(3, testKey("active key"))
	if _, err := store.db.ExecContext(ctx, "UPDATE devices SET blocked = 1 WHERE mac = ?", first.MAC); err != nil {
		t.Fatal(err)
	}
	firstPeer := WireGuardPeer{Address: first.Address, PublicKey: first.PublicKey, Blocked: true}
	secondPeer := WireGuardPeer{Address: second.Address, PublicKey: second.PublicKey}
	requirePeers(firstPeer, secondPeer)

	token, poll := testDigest("registration token"), testDigest("poll secret")
	if err := store.SetRegistrationToken(ctx, token); err != nil {
		t.Fatal(err)
	}
	replacement := testKey("replacement key")
	pending, err := store.SubmitRegistration(ctx, first.MAC, replacement, token, poll, registrationTime)
	if err != nil || pending.Status != RegistrationPending {
		t.Fatalf("pending replacement = %+v, error %v", pending, err)
	}
	requirePeers(firstPeer, secondPeer)
	if _, err := store.ApproveRegistration(ctx, pending.RequestID, registrationTime); err != nil {
		t.Fatal(err)
	}
	firstPeer.PublicKey = replacement
	requirePeers(firstPeer, secondPeer)
	if err := store.Delete(ctx, first.MAC); err != nil {
		t.Fatal(err)
	}
	requirePeers(secondPeer)
}
