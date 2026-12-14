// Package backup protects and restores the local BPI service state.
package backup

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"
)

const (
	databasePath       = "etc/nx-controller/nx.db"
	enrollmentCertPath = "etc/nx-controller/enrollment.pem"
	enrollmentKeyPath  = "etc/nx-controller/enrollment.key"
	maxDataSize        = 256 << 20
	maxBlobSize        = maxDataSize + (1 << 20)
	keySize            = 32
)

var optionalPaths = [...]string{
	"etc/nx-controller/ca.key",
	"etc/nx-controller/ca.pem",
	"etc/nx-controller/registration.token",
	"etc/nx-controller/server-public.key",
	"etc/nx-controller/tls-chain.pem",
	"etc/nx-controller/tls.key",
	"etc/nx-wireguard/plan.json",
	"etc/nx-wireguard/server.key",
	"etc/config/nx_backup",
	"etc/config/nx_controller",
	"etc/config/nx_wireguard",
	enrollmentCertPath,
	enrollmentKeyPath,
	installationMarker,
}

// Info identifies an authenticated backup without exposing its contents.
type Info struct {
	ID            string          `json:"id"`
	CreatedAt     time.Time       `json:"created_at"`
	RestoredBytes int64           `json:"restored_bytes"`
	Standby       *StandbyVersion `json:"standby,omitempty"`
}

// StandbyVersion binds a manually exported snapshot to a primary and a generation.
type StandbyVersion struct {
	Source     string `json:"source"`
	Generation uint64 `json:"generation"`
}

func (v StandbyVersion) valid() bool {
	return validHex(v.Source, 16) && v.Generation > 0
}

func CreateKey(output string) error {
	var key [keySize]byte
	if _, err := rand.Read(key[:]); err != nil {
		return err
	}
	defer clear(key[:])
	encoded := make([]byte, hex.EncodedLen(len(key))+1)
	defer clear(encoded)
	hex.Encode(encoded, key[:])
	encoded[len(encoded)-1] = '\n'
	return publishFile(output, encoded)
}

// Create captures the SQLite database online, then saves the selected BPI files.
// The caller should keep device provisioning and configuration updates idle
// while the files are read; SQLite writers can continue during the snapshot.
func Create(ctx context.Context, root, output, keyPath string) (Info, error) {
	return create(ctx, root, output, keyPath, nil)
}

// ExportStandby captures an authenticated snapshot with an operator-assigned generation.
func ExportStandby(ctx context.Context, root, output, keyPath string, version StandbyVersion) (Info, error) {
	if !version.valid() {
		return Info{}, errors.New("standby export requires a 32-digit lowercase hexadecimal source and a positive generation")
	}
	return create(ctx, root, output, keyPath, &version)
}

func create(ctx context.Context, root, output, keyPath string, standby *StandbyVersion) (Info, error) {
	root, err := existingDirectory(root)
	if err != nil {
		return Info{}, err
	}
	key, err := readKey(keyPath)
	if err != nil {
		return Info{}, err
	}
	defer clear(key)
	dir, err := os.MkdirTemp("", "nx-backup-snapshot-")
	if err != nil {
		return Info{}, err
	}
	defer os.RemoveAll(dir)
	source, err := existingPath(filepath.Join(root, filepath.FromSlash(databasePath)))
	if err != nil {
		return Info{}, fmt.Errorf("source database: %w", err)
	}
	snapshot := filepath.Join(dir, "snapshot.db")
	if err := snapshotDatabase(ctx, source, snapshot); err != nil {
		return Info{}, err
	}
	if err := checkDatabase(ctx, snapshot); err != nil {
		return Info{}, err
	}
	database, err := readRegular(snapshot, maxDataSize, true)
	if err != nil {
		return Info{}, fmt.Errorf("read SQLite snapshot: %w", err)
	}
	files := map[string][]byte{databasePath: database}
	defer clearFiles(files)
	remaining := int64(maxDataSize - len(database))
	phone, err := capturePhone(ctx, root, dir)
	if err != nil {
		return Info{}, fmt.Errorf("snapshot NX phone configuration: %w", err)
	}
	if len(phone) > 0 {
		files[phonePath] = phone
		remaining -= int64(len(phone))
		if remaining < 0 {
			return Info{}, errors.New("backup size limit exceeded")
		}
	}
	for _, name := range optionalPaths {
		if err := ctx.Err(); err != nil {
			return Info{}, err
		}
		path, err := existingPath(filepath.Join(root, filepath.FromSlash(name)))
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return Info{}, fmt.Errorf("%s: %w", name, err)
		}
		data, err := readRegular(path, remaining, name == enrollmentKeyPath)
		if err != nil {
			return Info{}, fmt.Errorf("%s: %w", name, err)
		}
		remaining -= int64(len(data))
		files[name] = data
	}
	installationBytes, err := captureInstallation(root, files, remaining)
	if err != nil {
		return Info{}, fmt.Errorf("snapshot NX installation: %w", err)
	}
	remaining -= installationBytes
	enrollmentCert, hasEnrollmentCert := files[enrollmentCertPath]
	enrollmentKey, hasEnrollmentKey := files[enrollmentKeyPath]
	if hasEnrollmentCert != hasEnrollmentKey ||
		(hasEnrollmentCert && (len(enrollmentCert) == 0 || len(enrollmentKey) == 0)) {
		return Info{}, errors.New("backup requires a complete enrollment TLS pair when either file is present")
	}
	var id [16]byte
	if _, err := rand.Read(id[:]); err != nil {
		return Info{}, err
	}
	info := Info{ID: hex.EncodeToString(id[:]), CreatedAt: time.Now().UTC(), RestoredBytes: maxDataSize - remaining, Standby: standby}
	blob, err := seal(info, files, key)
	if err != nil {
		return Info{}, err
	}
	if err := ctx.Err(); err != nil {
		return Info{}, err
	}
	if err := publishFile(output, blob); err != nil {
		return Info{}, err
	}
	return info, nil
}

// Verify authenticates the archive and checks its SQLite snapshot.
func Verify(ctx context.Context, archive, keyPath string) (Info, error) {
	info, files, err := load(archive, keyPath)
	if err != nil {
		return Info{}, err
	}
	defer clearFiles(files)
	if err := verifyDatabase(ctx, files[databasePath]); err != nil {
		return Info{}, err
	}
	return info, nil
}

// Restore publishes a fresh etc tree under target after explicit confirmation.
func Restore(ctx context.Context, archive, keyPath, target, confirm string) (Info, error) {
	info, files, err := load(archive, keyPath)
	if err != nil {
		return Info{}, err
	}
	defer clearFiles(files)
	if info.ID != confirm {
		return Info{}, errors.New("confirmation does not match the authenticated backup ID")
	}
	if err := restoreFiles(ctx, files, target); err != nil {
		return Info{}, err
	}
	return info, nil
}

func restoreFiles(ctx context.Context, files map[string][]byte, target string) error {
	if err := verifyDatabase(ctx, files[databasePath]); err != nil {
		return err
	}
	target, err := existingDirectory(target)
	if err != nil {
		return err
	}
	destination := filepath.Join(target, "etc")
	if _, err := os.Lstat(destination); err == nil {
		return errors.New("restore destination already contains etc")
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	stage, err := os.MkdirTemp(target, ".nx-restore-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(stage)
	for name, content := range files {
		if err := ctx.Err(); err != nil {
			return err
		}
		path := filepath.Join(stage, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
			return err
		}
		if err := savePrivate(path, content); err != nil {
			return err
		}
	}
	for _, name := range []string{installationDir, "etc/nx-controller", "etc/nx-wireguard", "etc/config", "etc", "."} {
		err := syncDir(filepath.Join(stage, filepath.FromSlash(name)))
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := renameNew(filepath.Join(stage, "etc"), destination); err != nil {
		return fmt.Errorf("publish restored etc: %w", err)
	}
	return syncDir(target)
}

func verifyDatabase(ctx context.Context, database []byte) error {
	dir, err := os.MkdirTemp("", "nx-backup-verify-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)
	path := filepath.Join(dir, "verify.db")
	if err := savePrivate(path, database); err != nil {
		return err
	}
	return checkDatabase(ctx, path)
}

func readKey(path string) ([]byte, error) {
	path, err := existingPath(path)
	if err != nil {
		return nil, err
	}
	line, err := readRegular(path, keySize*2+2, true)
	if err != nil {
		return nil, fmt.Errorf("read backup key: %w", err)
	}
	defer clear(line)
	key := make([]byte, keySize)
	if bytes.HasSuffix(line, []byte("\r\n")) {
		line = line[:len(line)-2]
	} else {
		line = bytes.TrimSuffix(line, []byte("\n"))
	}
	if len(line) != keySize*2 {
		return nil, errors.New("backup key must contain exactly 32 hexadecimal bytes")
	}
	if _, err := hex.Decode(key, line); err != nil {
		clear(key)
		return nil, errors.New("backup key must contain exactly 32 hexadecimal bytes")
	}
	return key, nil
}

func existingPath(path string) (string, error) {
	if path == "" {
		return "", errors.New("path is required")
	}
	absolute, err := filepath.Abs(path)
	if err != nil {
		return "", err
	}
	if info, err := os.Lstat(absolute); err != nil {
		return "", err
	} else if info.Mode()&os.ModeSymlink != 0 {
		return "", fmt.Errorf("symlink is not allowed: %s", absolute)
	}
	resolved, err := filepath.EvalSymlinks(absolute)
	if err != nil {
		return "", err
	}
	if resolved != absolute {
		return "", fmt.Errorf("symlink is not allowed: %s", absolute)
	}
	return absolute, nil
}

func existingDirectory(path string) (string, error) {
	absolute, err := existingPath(path)
	if err != nil {
		return "", err
	}
	if info, err := os.Stat(absolute); err != nil {
		return "", err
	} else if !info.IsDir() {
		return "", fmt.Errorf("not a directory: %s", absolute)
	}
	return absolute, nil
}

func readRegular(path string, limit int64, private bool) ([]byte, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || (private && info.Mode().Perm()&0077 != 0) {
		return nil, fmt.Errorf("invalid file type or permissions: %s", path)
	}
	if info.Size() > limit {
		return nil, errors.New("backup size limit exceeded")
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	opened, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !os.SameFile(info, opened) {
		return nil, fmt.Errorf("file changed while opening: %s", path)
	}
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil || int64(len(data)) > limit {
		clear(data)
		if err != nil {
			return nil, err
		}
		return nil, errors.New("backup size limit exceeded")
	}
	return data, nil
}

func savePrivate(path string, content []byte) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return err
	}
	if _, err := f.Write(content); err != nil {
		return errors.Join(err, f.Close())
	}
	return errors.Join(f.Sync(), f.Close())
}

func publishFile(output string, content []byte) error {
	if output == "" {
		return errors.New("output path is required")
	}
	dir, err := existingDirectory(filepath.Dir(output))
	if err != nil {
		return err
	}
	stage, err := os.MkdirTemp(dir, ".nx-backup-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(stage)
	temporary := filepath.Join(stage, "payload")
	if err := savePrivate(temporary, content); err != nil {
		return err
	}
	if err := renameNew(temporary, filepath.Join(dir, filepath.Base(output))); err != nil {
		return fmt.Errorf("publish backup file: %w", err)
	}
	return syncDir(dir)
}

func syncDir(path string) error {
	d, err := os.Open(path)
	if err != nil {
		return err
	}
	return errors.Join(d.Sync(), d.Close())
}

func clearFiles(files map[string][]byte) {
	for _, data := range files {
		clear(data)
	}
}

func digest(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}
