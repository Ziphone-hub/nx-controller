package registry

import (
	"errors"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestSetDeviceBlockedPreservesWireGuardIdentity(t *testing.T) {
	ctx := testContext(t)
	store := openTestRegistry(t, ctx, filepath.Join(t.TempDir(), "registry.sqlite"))
	now := registrationTime
	mac, key := testMAC(0x10a), testKey("blocking active key")
	token := testDigest("blocking token")
	activePoll, pendingPoll := testDigest("blocking active poll"), testDigest("blocking pending poll")
	if err := store.SetRegistrationToken(ctx, token); err != nil {
		t.Fatal(err)
	}
	active, err := store.SubmitRegistration(ctx, mac, key, token, activePoll, now)
	if err != nil || active.Status != RegistrationRegistered {
		t.Fatalf("active registration = %+v, error %v", active, err)
	}
	before, err := store.DeviceByMAC(ctx, mac)
	if err != nil {
		t.Fatal(err)
	}
	pending, err := store.SubmitRegistration(ctx, mac, testKey("blocking replacement key"), token, pendingPoll, now)
	if err != nil || pending.Status != RegistrationPending {
		t.Fatalf("pending replacement = %+v, error %v", pending, err)
	}
	for _, blocked := range []bool{true, true, false} {
		if err := store.SetDeviceBlocked(ctx, strings.ToUpper(mac), blocked); err != nil {
			t.Fatal(err)
		}
		want := before
		want.Blocked = blocked
		device, err := store.DeviceByMAC(ctx, mac)
		if err != nil || device != want {
			t.Fatalf("device after setting blocked=%t: %+v, error %v; want %+v", blocked, device, err, want)
		}
		peers, err := store.WireGuardPeers(ctx)
		if err != nil || len(peers) != 1 || !reflect.DeepEqual(peers[0], WireGuardPeer{Address: before.Address, PublicKey: key, Blocked: blocked}) {
			t.Fatalf("peers after setting blocked=%t: %+v, error %v", blocked, peers, err)
		}
	}
	pollAt := now.Add(time.Second)
	if status, err := store.RegistrationStatus(ctx, activePoll, pollAt); err != nil || status != active {
		t.Fatalf("active receipt after changing blocked = %+v, error %v; want %+v", status, err, active)
	}
	if status, err := store.RegistrationStatus(ctx, pendingPoll, pollAt); err != nil ||
		status.Status != RegistrationPending || status.RequestID != pending.RequestID {
		t.Fatalf("pending receipt after changing blocked = %+v, error %v", status, err)
	}
	if err := store.SetDeviceBlocked(ctx, testMAC(0x10b), true); !errors.Is(err, ErrNotFound) {
		t.Fatalf("missing device: got %v; want ErrNotFound", err)
	}
	if err := store.SetDeviceBlocked(ctx, "00:00:00:00:00:00", true); !errors.Is(err, ErrInvalidMAC) {
		t.Fatalf("invalid MAC: got %v; want ErrInvalidMAC", err)
	}
}
