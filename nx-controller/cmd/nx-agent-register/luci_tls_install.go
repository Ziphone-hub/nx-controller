package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/x509"
	"encoding/json"
	"errors"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

type luciTLSDevice struct {
	dir, config string
	command     func(context.Context, string, ...string) (string, error)
	probe       func(context.Context, netip.Addr, *x509.CertPool, []byte) error
	issue       func(context.Context, string) (string, error)
}

type luciTLSFile struct {
	Data []byte      `json:"data"`
	Mode os.FileMode `json:"mode"`
}

type luciTLSRollback struct {
	Config luciTLSFile `json:"config"`
	Cert   luciTLSFile `json:"cert"`
	Key    luciTLSFile `json:"key"`
}

const (
	defaultLuCICert = "/etc/uhttpd.crt"
	defaultLuCIKey  = "/etc/uhttpd.key"
)

// ensure runs under the nx-agent identity lock. The private journal makes a
// partially published pair recoverable on the next tick, even after power loss.
func (d luciTLSDevice) ensure(ctx context.Context, address netip.Addr, roots *x509.CertPool, now time.Time) error {
	certPath, keyPath := filepath.Join(d.dir, "luci.pem"), filepath.Join(d.dir, "luci.key")
	journalPath := filepath.Join(d.dir, ".rollback.json")
	dir, err := os.Lstat(d.dir)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if dir != nil && (!dir.IsDir() || (dir.Mode().Perm() != 0700 && dir.Mode().Perm() != 0755)) {
		return errors.New("invalid LuCI TLS directory")
	}
	journal, err := readLuCIFile(journalPath, 192*1024)
	if err != nil {
		return err
	}
	if journal.Mode != 0 {
		var backup luciTLSRollback
		if journal.Mode != 0600 || json.Unmarshal(journal.Data, &backup) != nil || !backup.valid() {
			return errors.New("invalid LuCI TLS rollback journal")
		}
		clear(journal.Data)
		if err := d.restore(backup, journalPath, certPath, keyPath); err != nil {
			return err
		}
		clear(backup.Key.Data)
	}

	enabled, managed, err := d.certificateSettings(ctx, certPath, keyPath)
	if err != nil || !enabled {
		return err
	}
	backup, err := d.snapshot(certPath, keyPath)
	if err != nil {
		return err
	}
	defer clear(backup.Key.Data)
	var previousKey *ecdsa.PrivateKey
	if managed {
		if installed, key := installedLuCICredential(backup.Cert.Data, backup.Key.Data); installed != nil &&
			trustedLuCICert(installed, address, roots, now) {
			if installed.NotAfter.Sub(now) > luciRenewAt {
				return nil
			}
			previousKey = key
		}
	} else {
		// Respect an explicitly signed certificate already using the
		// system paths, as well as administrators' other certificate paths.
		current, err := readLuCIFile(defaultLuCICert, 32*1024)
		if err != nil {
			return err
		}
		if cert := parseLuCILeaf(current.Data); cert != nil &&
			now.After(cert.NotBefore) && now.Before(cert.NotAfter) &&
			!bytes.Equal(cert.RawIssuer, cert.RawSubject) {
			return nil
		}
	}

	leaf, key, err := newLuCICredential(ctx, address, roots, now, previousKey, d.issue)
	if err != nil {
		return err
	}
	defer clear(key)
	if err := os.Mkdir(d.dir, 0700); err != nil && !errors.Is(err, os.ErrExist) {
		return err
	}
	info, err := os.Lstat(d.dir)
	if err != nil || !info.IsDir() || (info.Mode().Perm() != 0700 && info.Mode().Perm() != 0755) {
		return errors.New("invalid LuCI TLS directory")
	}
	if info.Mode().Perm() == 0755 {
		if err := os.Chmod(d.dir, 0700); err != nil {
			return err
		}
	}
	unchanged, err := d.snapshot(certPath, keyPath)
	if err != nil {
		return err
	}
	defer clear(unchanged.Key.Data)
	if !backup.equal(unchanged) {
		return errors.New("LuCI TLS configuration changed during enrollment")
	}
	if err := d.noPendingChanges(ctx); err != nil {
		return err
	}
	data, err := json.Marshal(backup)
	if err != nil {
		return err
	}
	defer clear(data)
	if err := publishLuCIFile(journalPath, luciTLSFile{Data: data, Mode: 0600}); err != nil {
		return err
	}
	if err := d.activate(ctx, address, roots, managed, certPath, keyPath, leaf, key); err != nil {
		return errors.Join(err, d.restore(backup, journalPath, certPath, keyPath))
	}
	return publishLuCIFile(journalPath, luciTLSFile{})
}

func (d luciTLSDevice) certificateSettings(ctx context.Context, certPath, keyPath string) (bool, bool, error) {
	if err := d.noPendingChanges(ctx); err != nil {
		return false, false, err
	}
	get := func(option string) (string, error) {
		return d.command(ctx, "", "/sbin/uci", "-q", "get", "uhttpd.main"+option)
	}
	section, err := get("")
	if err != nil || section != "uhttpd" {
		return false, false, err
	}
	https, err := get(".listen_https")
	if err != nil || https == "" {
		return false, false, nil
	}
	cert, certErr := get(".cert")
	key, keyErr := get(".key")
	if certErr != nil || keyErr != nil {
		return false, false, errors.New("could not read the uhttpd certificate settings")
	}
	managed := cert == certPath && key == keyPath
	return managed || (cert == defaultLuCICert && key == defaultLuCIKey), managed, nil
}

func (d luciTLSDevice) noPendingChanges(ctx context.Context) error {
	pending, err := d.command(ctx, "", "/sbin/uci", "-q", "changes", "uhttpd")
	if err != nil || pending != "" {
		return errors.New("uhttpd has uncommitted settings")
	}
	return nil
}

func (d luciTLSDevice) snapshot(certPath, keyPath string) (luciTLSRollback, error) {
	config, err := readLuCIFile(d.config, 64*1024)
	if err != nil {
		return luciTLSRollback{}, err
	}
	cert, err := readLuCIFile(certPath, 32*1024)
	if err != nil {
		return luciTLSRollback{}, err
	}
	key, err := readLuCIFile(keyPath, 8*1024)
	backup := luciTLSRollback{Config: config, Cert: cert, Key: key}
	if err != nil || !backup.valid() {
		clear(key.Data)
		return luciTLSRollback{}, errors.New("unsafe existing LuCI TLS files")
	}
	return backup, nil
}

func (b luciTLSRollback) valid() bool {
	return (b.Config.Mode == 0600 || b.Config.Mode == 0644) && len(b.Config.Data) > 0 && len(b.Config.Data) <= 64*1024 &&
		(b.Cert.Mode == 0600 || b.Cert.Mode == 0644 || (b.Cert.Mode == 0 && len(b.Cert.Data) == 0)) && len(b.Cert.Data) <= 32*1024 &&
		(b.Key.Mode == 0600 || (b.Key.Mode == 0 && len(b.Key.Data) == 0)) && len(b.Key.Data) <= 8*1024
}

func (b luciTLSRollback) equal(other luciTLSRollback) bool {
	same := func(left, right luciTLSFile) bool {
		return left.Mode == right.Mode && bytes.Equal(left.Data, right.Data)
	}
	return same(b.Config, other.Config) && same(b.Cert, other.Cert) && same(b.Key, other.Key)
}

func (d luciTLSDevice) activate(ctx context.Context, address netip.Addr, roots *x509.CertPool,
	managed bool, certPath, keyPath string, cert, key []byte) error {
	if err := publishLuCIFile(keyPath, luciTLSFile{Data: key, Mode: 0600}); err != nil {
		return err
	}
	if err := publishLuCIFile(certPath, luciTLSFile{Data: cert, Mode: 0644}); err != nil {
		return err
	}
	if !managed {
		batch := "set uhttpd.main.cert='" + certPath + "'\nset uhttpd.main.key='" + keyPath + "'\ncommit uhttpd\n"
		if _, err := d.command(ctx, batch, "/sbin/uci", "-q", "batch"); err != nil {
			return errors.New("could not configure uhttpd certificates")
		}
	}
	if _, err := d.command(ctx, "", "/etc/init.d/uhttpd", "restart"); err != nil {
		return errors.New("could not restart uhttpd with the new certificate")
	}
	return d.probe(ctx, address, roots, cert)
}

func (d luciTLSDevice) restore(backup luciTLSRollback, journal, cert, key string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := errors.Join(
		publishLuCIFile(key, backup.Key),
		publishLuCIFile(cert, backup.Cert),
		publishLuCIFile(d.config, backup.Config),
	); err != nil {
		return err
	}
	if _, err := d.command(ctx, "", "/sbin/uci", "-q", "revert", "uhttpd"); err != nil && d.noPendingChanges(ctx) != nil {
		return errors.New("could not restore pending uhttpd configuration")
	}
	if _, err := d.command(ctx, "", "/etc/init.d/uhttpd", "restart"); err != nil {
		return errors.New("could not restart uhttpd after certificate rollback")
	}
	return publishLuCIFile(journal, luciTLSFile{})
}

func publishLuCIFile(path string, state luciTLSFile) error {
	parent := filepath.Dir(path)
	dir, err := os.Open(parent)
	if err != nil {
		return err
	}
	defer dir.Close()
	if state.Mode == 0 {
		if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		return dir.Sync()
	}
	file, err := os.CreateTemp(parent, ".nx-luci-*")
	if err != nil {
		return err
	}
	defer file.Close()
	defer os.Remove(file.Name())
	if _, err := file.Write(state.Data); err != nil {
		return err
	}
	if err := file.Chmod(state.Mode); err != nil {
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
	return dir.Sync()
}

func runLuCICommand(ctx context.Context, input string, args ...string) (string, error) {
	command := exec.CommandContext(ctx, args[0], args[1:]...)
	command.Stdin = strings.NewReader(input)
	out, err := command.Output()
	return strings.TrimSpace(string(out)), err
}
