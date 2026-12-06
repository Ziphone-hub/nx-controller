package registry

import (
	"database/sql"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestAdminMigrationFromVersion2PreservesRegistrations(t *testing.T) {
	ctx := testContext(t)
	path := filepath.Join(t.TempDir(), "registry.sqlite")
	file, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_RDWR, 0600)
	if err != nil {
		t.Fatal(err)
	}
	if err := file.Close(); err != nil {
		t.Fatal(err)
	}
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	if err := createDevicesSchema(ctx, tx); err != nil {
		t.Fatal(err)
	}
	if err := createRegistrationSchema(ctx, tx); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	moscow, err := time.LoadLocation("Europe/Moscow")
	if err != nil {
		t.Fatal(err)
	}
	old := Store{db: db, moscow: moscow}
	mac, key := testMAC(1), testKey("v2 key")
	token := testDigest("v2 token")
	activePoll, pendingPoll := testDigest("v2 active poll"), testDigest("v2 pending poll")
	if err := old.SetRegistrationToken(ctx, token); err != nil {
		t.Fatal(err)
	}
	active, err := old.SubmitRegistration(ctx, mac, key, token, activePoll, registrationTime)
	if err != nil || active.Status != RegistrationRegistered {
		t.Fatalf("v2 active = %+v, error %v", active, err)
	}
	newKey := testKey("v2 replacement key")
	pending, err := old.SubmitRegistration(ctx, mac, newKey, token, pendingPoll, registrationTime)
	if err != nil || pending.Status != RegistrationPending {
		t.Fatalf("v2 pending = %+v, error %v", pending, err)
	}
	if err := old.Close(); err != nil {
		t.Fatal(err)
	}

	store := openTestRegistry(t, ctx, path)
	if err := store.AuthorizeRegistration(ctx, token); err != nil {
		t.Fatal(err)
	}
	if err := store.Check(ctx); err != nil {
		t.Fatal(err)
	}
	list, err := store.ListDevices(ctx, DeviceListOptions{})
	if err != nil || list.Total != 1 || len(list.Devices) != 1 || list.Devices[0].GroupID != nil ||
		list.Devices[0].Address != active.Address || list.Devices[0].PublicKey != key {
		t.Fatalf("after migration: %+v, error %v", list, err)
	}
	if result, err := store.RegistrationStatus(ctx, activePoll, registrationTime); err != nil || result != active {
		t.Fatalf("active receipt after migration = %+v, error %v", result, err)
	}
	group, err := store.CreateGroup(ctx, "Office")
	if err != nil {
		t.Fatal(err)
	}
	if err := store.SetDeviceGroup(ctx, mac, &group.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := store.ApproveRegistration(ctx, pending.RequestID, registrationTime.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	list, err = store.ListDevices(ctx, DeviceListOptions{GroupID: &group.ID})
	if err != nil || list.Total != 1 || len(list.Devices) != 1 ||
		list.Devices[0].Address != active.Address || list.Devices[0].PublicKey != newKey ||
		list.Devices[0].GroupName != group.Name {
		t.Fatalf("group after approving v2 pending: %+v, error %v", list, err)
	}
}

func TestAdminGroupsAndCredential(t *testing.T) {
	ctx := testContext(t)
	path := filepath.Join(t.TempDir(), "registry.sqlite")
	store := openTestRegistry(t, ctx, path)
	first, err := store.CreateGroup(ctx, "  Группа Σ  ")
	if err != nil || first.ID <= 0 || first.Name != "Группа Σ" {
		t.Fatalf("created group = %+v, error %v", first, err)
	}
	if _, err := store.CreateGroup(ctx, "гРУППа ς"); !errors.Is(err, ErrNameInUse) {
		t.Fatalf("duplicate group: got %v; want ErrNameInUse", err)
	}
	second, err := store.CreateGroup(ctx, "Второй")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.RenameGroup(ctx, second.ID, "ГРУППА σ"); !errors.Is(err, ErrNameInUse) {
		t.Fatalf("rename to duplicate: got %v; want ErrNameInUse", err)
	}
	if renamed, err := store.RenameGroup(ctx, first.ID, "ГРУППА σ"); err != nil || renamed.Name != "ГРУППА σ" {
		t.Fatalf("case-only rename = %+v, error %v", renamed, err)
	}
	for _, invalid := range []string{"  ", "row\nbreak", string([]byte{0xff}), strings.Repeat("я", 81)} {
		if _, err := store.CreateGroup(ctx, invalid); !errors.Is(err, ErrInvalidName) {
			t.Fatalf("invalid group %q: got %v; want ErrInvalidName", invalid, err)
		}
	}
	device, err := store.RegisterVerified(ctx, testMAC(1), testKey("grouped"), registrationTime)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.SetDeviceGroup(ctx, device.MAC, &first.ID); err != nil {
		t.Fatal(err)
	}
	missing := second.ID + 1
	if err := store.SetDeviceGroup(ctx, device.MAC, &missing); !errors.Is(err, ErrNotFound) {
		t.Fatalf("missing group assignment: got %v; want ErrNotFound", err)
	}
	if err := store.DeleteGroup(ctx, first.ID); err != nil {
		t.Fatal(err)
	}
	var ungrouped int64
	list, err := store.ListDevices(ctx, DeviceListOptions{GroupID: &ungrouped})
	if err != nil || list.Total != 1 || len(list.Devices) != 1 ||
		list.Devices[0].GroupID != nil || list.Devices[0].Device != device {
		t.Fatalf("after deleting group: %+v, error %v", list, err)
	}
	groups, err := store.ListGroups(ctx)
	if err != nil || len(groups) != 1 || groups[0] != second {
		t.Fatalf("remaining groups = %+v, error %v", groups, err)
	}

	if _, err := store.AdminCredential(ctx); !errors.Is(err, ErrNotFound) {
		t.Fatalf("missing credential: got %v; want ErrNotFound", err)
	}
	if err := store.SetAdminCredential(ctx, "hash-v1"); err != nil {
		t.Fatal(err)
	}
	if err := store.SetAdminCredential(ctx, "hash-v2"); err != nil {
		t.Fatal(err)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	store = openTestRegistry(t, ctx, path)
	if hash, err := store.AdminCredential(ctx); err != nil || hash != "hash-v2" {
		t.Fatalf("rotated credential persisted = %t, error %v", hash == "hash-v2", err)
	}
}

func TestAdminListDevicesFiltersAndPaginates(t *testing.T) {
	ctx := testContext(t)
	store := openTestRegistry(t, ctx, filepath.Join(t.TempDir(), "registry.sqlite"))
	for i := 27; i > 0; i-- {
		if _, err := store.RegisterVerified(ctx, testMAC(i), testKey(testMAC(i)),
			registrationTime.Add(time.Duration(27-i))); err != nil {
			t.Fatal(err)
		}
	}
	if err := store.RenameDevice(ctx, testMAC(17), "  Склад 100%_  "); err != nil {
		t.Fatal(err)
	}
	if err := store.SetDeviceBlocked(ctx, testMAC(17), true); err != nil {
		t.Fatal(err)
	}
	for _, opts := range []DeviceListOptions{
		{Query: "СКЛАД"},
		{Query: "%_"},
		{Query: "10.250.0.12"},
		{State: "blocked"},
	} {
		list, err := store.ListDevices(ctx, opts)
		if err != nil || list.Total != 1 || len(list.Devices) != 1 || list.Devices[0].MAC != testMAC(17) ||
			list.Devices[0].Name != "Склад 100%_" {
			t.Fatalf("filter %+v returned %+v, error %v", opts, list, err)
		}
	}
	page, err := store.ListDevices(ctx, DeviceListOptions{Page: 2})
	if err != nil || page.Total != 27 || page.PageSize != 25 || page.Page != 2 || len(page.Devices) != 2 ||
		page.Devices[0].MAC != testMAC(26) || page.Devices[1].MAC != testMAC(27) {
		t.Fatalf("page two = %+v, error %v", page, err)
	}
	page, err = store.ListDevices(ctx, DeviceListOptions{Page: 200, State: "active"})
	if err != nil || page.Total != 26 || page.Page != 200 || len(page.Devices) != 0 || page.Devices == nil {
		t.Fatalf("out-of-range page = %+v, error %v", page, err)
	}
	page, err = store.ListDevices(ctx, DeviceListOptions{Sort: "updated", Direction: "asc"})
	if err != nil || len(page.Devices) != 25 || page.Devices[0].MAC != testMAC(27) ||
		page.Devices[1].MAC != testMAC(26) {
		t.Fatalf("timestamp order = %+v, error %v", page, err)
	}
	if _, err := store.ListDevices(ctx, DeviceListOptions{Sort: "mac; SELECT name"}); !errors.Is(err, ErrInvalidListOptions) {
		t.Fatalf("invalid order: got %v; want ErrInvalidListOptions", err)
	}
}
