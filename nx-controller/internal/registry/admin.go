package registry

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"modernc.org/sqlite"
	sqlite3 "modernc.org/sqlite/lib"
)

var (
	ErrInvalidName        = errors.New("name must contain 1–80 printable characters")
	ErrNameInUse          = errors.New("group name already exists")
	ErrInvalidListOptions = errors.New("invalid device listing options")
)

type Group struct {
	ID   int64  `json:"id"`
	Name string `json:"name"`
}

type DeviceListOptions struct {
	Query, State, Sort, Direction string
	GroupID                       *int64
	Page, PageSize                int
}

type ListedDevice struct {
	Device
	GroupID   *int64 `json:"group_id"`
	GroupName string `json:"group_name"`
}

type DeviceList struct {
	Devices  []ListedDevice `json:"devices"`
	Total    int            `json:"total"`
	Page     int            `json:"page"`
	PageSize int            `json:"page_size"`
}

func init() {
	sqlite.MustRegisterDeterministicScalarFunction("nx_casefold", 1, func(_ *sqlite.FunctionContext, args []driver.Value) (driver.Value, error) {
		text, ok := args[0].(string)
		if !ok {
			return nil, nil
		}
		return foldText(text), nil
	})
}

func createAdminSchema(ctx context.Context, tx *sql.Tx) error {
	_, err := tx.ExecContext(ctx, `
		CREATE TABLE groups (
			id INTEGER PRIMARY KEY AUTOINCREMENT CHECK (id > 0),
			name TEXT NOT NULL,
			name_key TEXT NOT NULL UNIQUE
		) STRICT;
		ALTER TABLE devices ADD COLUMN group_id INTEGER REFERENCES groups(id) ON DELETE SET NULL;
		CREATE INDEX devices_by_group ON devices(group_id);
		CREATE TABLE admin_credentials (
			id INTEGER PRIMARY KEY CHECK (id = 1),
			password_hash TEXT NOT NULL
		) STRICT;
		PRAGMA user_version = 3;
	`)
	return err
}

// foldText picks the same representative for each rune in a Unicode simple
// case-fold cycle. SQLite's built-in lower and NOCASE only fold ASCII.
func foldText(text string) string {
	return strings.Map(func(r rune) rune {
		first := r
		for folded := unicode.SimpleFold(r); folded != r; folded = unicode.SimpleFold(folded) {
			if folded < first {
				first = folded
			}
		}
		return first
	}, text)
}

func cleanName(value string) (string, error) {
	name := strings.TrimSpace(value)
	if name == "" || !utf8.ValidString(name) || utf8.RuneCountInString(name) > 80 {
		return "", ErrInvalidName
	}
	for _, character := range name {
		if !unicode.IsPrint(character) {
			return "", ErrInvalidName
		}
	}
	return name, nil
}

func listOrder(opts *DeviceListOptions) (string, error) {
	if opts.Page == 0 {
		opts.Page = 1
	}
	if opts.PageSize == 0 {
		opts.PageSize = 25
	}
	if opts.Page < 1 || (opts.GroupID != nil && *opts.GroupID < 0) {
		return "", ErrInvalidListOptions
	}
	switch opts.PageSize {
	case 25, 50, 100, 500:
	default:
		return "", ErrInvalidListOptions
	}
	var column string
	switch opts.Sort {
	case "", "mac":
		column = "d.mac"
	case "name":
		column = "nx_casefold(d.name)"
	case "address":
		column = "d.address_offset"
	case "group":
		column = "g.name_key"
	case "updated":
		// Removing the trailing UTC marker preserves the order of
		// timestamps with and without a fractional second.
		column = "rtrim(d.updated_at, 'Z')"
	default:
		return "", ErrInvalidListOptions
	}
	switch opts.Direction {
	case "", "asc":
		return column + " ASC, d.mac ASC", nil
	case "desc":
		return column + " DESC, d.mac ASC", nil
	default:
		return "", ErrInvalidListOptions
	}
}

func (s *Store) ListDevices(ctx context.Context, opts DeviceListOptions) (DeviceList, error) {
	order, err := listOrder(&opts)
	if err != nil {
		return DeviceList{}, err
	}
	from := ` FROM devices AS d LEFT JOIN groups AS g ON g.id = d.group_id WHERE 1`
	var args []any
	switch opts.State {
	case "", "all":
	case "active":
		from += " AND d.blocked = 0"
	case "blocked":
		from += " AND d.blocked = 1"
	default:
		return DeviceList{}, ErrInvalidListOptions
	}
	if opts.GroupID != nil {
		if *opts.GroupID == 0 {
			from += " AND d.group_id IS NULL"
		} else {
			from += " AND d.group_id = ?"
			args = append(args, *opts.GroupID)
		}
	}
	if opts.Query != "" {
		from += ` AND (instr(nx_casefold(d.mac), ?) > 0 OR instr(nx_casefold(d.name), ?) > 0
			OR instr(printf('10.250.%d.%d', d.address_offset / 256, d.address_offset % 256), ?) > 0)`
		query := foldText(opts.Query)
		args = append(args, query, query, opts.Query)
	}

	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return DeviceList{}, err
	}
	defer tx.Rollback()
	list := DeviceList{Devices: []ListedDevice{}, Page: opts.Page, PageSize: opts.PageSize}
	if err := tx.QueryRowContext(ctx, "SELECT count(*)"+from, args...).Scan(&list.Total); err != nil {
		return DeviceList{}, err
	}
	if opts.Page <= (list.Total+opts.PageSize-1)/opts.PageSize {
		offset := (opts.Page - 1) * opts.PageSize
		rows, err := tx.QueryContext(ctx, `
			SELECT d.mac, d.public_key, d.address_offset, d.name, d.registered_at, d.updated_at,
				d.blocked, d.config_version, d.group_id, coalesce(g.name, '')`+
			from+" ORDER BY "+order+" LIMIT ? OFFSET ?", append(args, opts.PageSize, offset)...)
		if err != nil {
			return DeviceList{}, err
		}
		defer rows.Close()
		for rows.Next() {
			device, err := scanListedDevice(rows)
			if err != nil {
				return DeviceList{}, err
			}
			list.Devices = append(list.Devices, device)
		}
		if err := rows.Err(); err != nil {
			return DeviceList{}, err
		}
	}
	if err := tx.Commit(); err != nil {
		return DeviceList{}, err
	}
	return list, nil
}

func scanListedDevice(rows *sql.Rows) (ListedDevice, error) {
	var device ListedDevice
	var offset int
	var registeredAt, updatedAt string
	if err := rows.Scan(&device.MAC, &device.PublicKey, &offset, &device.Name, &registeredAt,
		&updatedAt, &device.Blocked, &device.ConfigVersion, &device.GroupID, &device.GroupName); err != nil {
		return ListedDevice{}, err
	}
	device.Address = vpnAddress(offset)
	var err error
	if device.RegisteredAt, err = time.Parse(time.RFC3339Nano, registeredAt); err != nil {
		return ListedDevice{}, fmt.Errorf("invalid registered_at timestamp: %w", err)
	}
	if device.UpdatedAt, err = time.Parse(time.RFC3339Nano, updatedAt); err != nil {
		return ListedDevice{}, fmt.Errorf("invalid updated_at timestamp: %w", err)
	}
	return device, nil
}

func (s *Store) ListGroups(ctx context.Context) ([]Group, error) {
	rows, err := s.db.QueryContext(ctx, "SELECT id, name FROM groups ORDER BY name_key, id")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	groups := make([]Group, 0)
	for rows.Next() {
		var group Group
		if err := rows.Scan(&group.ID, &group.Name); err != nil {
			return nil, err
		}
		groups = append(groups, group)
	}
	return groups, rows.Err()
}

func (s *Store) CreateGroup(ctx context.Context, value string) (Group, error) {
	name, err := cleanName(value)
	if err != nil {
		return Group{}, err
	}
	row := s.db.QueryRowContext(ctx, "INSERT INTO groups (name, name_key) VALUES (?, ?) RETURNING id, name", name, foldText(name))
	return scanMutatedGroup(row)
}

func (s *Store) RenameGroup(ctx context.Context, id int64, value string) (Group, error) {
	name, err := cleanName(value)
	if err != nil {
		return Group{}, err
	}
	row := s.db.QueryRowContext(ctx, "UPDATE groups SET name = ?, name_key = ? WHERE id = ? RETURNING id, name", name, foldText(name), id)
	return scanMutatedGroup(row)
}

func scanMutatedGroup(row *sql.Row) (Group, error) {
	var group Group
	err := row.Scan(&group.ID, &group.Name)
	if errors.Is(err, sql.ErrNoRows) {
		return Group{}, ErrNotFound
	}
	if hasSQLiteCode(err, sqlite3.SQLITE_CONSTRAINT_UNIQUE) {
		return Group{}, ErrNameInUse
	}
	return group, err
}

func (s *Store) DeleteGroup(ctx context.Context, id int64) error {
	result, err := s.db.ExecContext(ctx, "DELETE FROM groups WHERE id = ?", id)
	return requireChangedRow(result, err)
}

func (s *Store) SetDeviceGroup(ctx context.Context, mac string, id *int64) error {
	mac, err := canonicalMAC(mac)
	if err != nil {
		return err
	}
	result, err := s.db.ExecContext(ctx, "UPDATE devices SET group_id = ? WHERE mac = ?", id, mac)
	if hasSQLiteCode(err, sqlite3.SQLITE_CONSTRAINT_FOREIGNKEY) {
		return ErrNotFound
	}
	return requireChangedRow(result, err)
}

func (s *Store) RenameDevice(ctx context.Context, mac, value string) error {
	mac, err := canonicalMAC(mac)
	if err != nil {
		return err
	}
	name, err := cleanName(value)
	if err != nil {
		return err
	}
	result, err := s.db.ExecContext(ctx, "UPDATE devices SET name = ? WHERE mac = ?", name, mac)
	return requireChangedRow(result, err)
}

func hasSQLiteCode(err error, code int) bool {
	var sqliteError *sqlite.Error
	return errors.As(err, &sqliteError) && sqliteError.Code() == code
}

func requireChangedRow(result sql.Result, err error) error {
	if err != nil {
		return err
	}
	count, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if count == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *Store) SetAdminCredential(ctx context.Context, encoded string) error {
	if len(encoded) == 0 || len(encoded) > 4096 || strings.ContainsAny(encoded, "\x00\r\n") {
		return errors.New("invalid encoded administrator credential")
	}
	_, err := s.db.ExecContext(ctx, `
		INSERT INTO admin_credentials (id, password_hash) VALUES (1, ?)
		ON CONFLICT (id) DO UPDATE SET password_hash = excluded.password_hash`, encoded)
	return err
}

func (s *Store) AdminCredential(ctx context.Context) (string, error) {
	var encoded string
	err := s.db.QueryRowContext(ctx, "SELECT password_hash FROM admin_credentials WHERE id = 1").Scan(&encoded)
	if errors.Is(err, sql.ErrNoRows) {
		return "", ErrNotFound
	}
	return encoded, err
}
