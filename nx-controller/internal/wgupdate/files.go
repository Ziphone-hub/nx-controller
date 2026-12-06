package wgupdate

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"

	"nx-controller/internal/wgconfig"
)

func readJSON(path string, value any, private bool) (os.FileMode, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return 0, err
	}
	if !info.Mode().IsRegular() || (private && info.Mode() != 0o600) {
		return 0, errors.New("expected a regular WireGuard file with safe permissions")
	}
	file, err := os.Open(path)
	if err != nil {
		return 0, err
	}
	defer file.Close()
	opened, err := file.Stat()
	if err != nil {
		return 0, err
	}
	if !os.SameFile(info, opened) || info.Mode() != opened.Mode() {
		return 0, errors.New("WireGuard file changed while opening")
	}
	data, err := io.ReadAll(io.LimitReader(file, maxJournalBytes+1))
	if err != nil {
		return 0, err
	}
	if len(data) > maxJournalBytes {
		return 0, errors.New("WireGuard file exceeds its size limit")
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(value); err != nil {
		return 0, err
	}
	if err := decoder.Decode(new(any)); err != io.EOF {
		return 0, errors.New("WireGuard file contains trailing data")
	}
	return opened.Mode().Perm(), nil
}

func samePlan(first, second wgconfig.Plan) bool {
	a, err := json.Marshal(first)
	if err != nil {
		return false
	}
	b, err := json.Marshal(second)
	return err == nil && bytes.Equal(a, b)
}

func replaceJSON(path string, value any, mode os.FileMode) error {
	dir := filepath.Dir(path)
	file, err := os.CreateTemp(dir, ".nx-wireguard-update-*")
	if err != nil {
		return err
	}
	defer os.Remove(file.Name())
	defer file.Close()
	if err := json.NewEncoder(file).Encode(value); err != nil {
		return err
	}
	if err := file.Chmod(mode); err != nil {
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
	return syncFile(dir)
}

func syncPath(path string) error {
	if err := syncFile(path); err != nil {
		return err
	}
	return syncFile(filepath.Dir(path))
}

func syncFile(path string) error {
	file, err := os.Open(path)
	if err != nil {
		return err
	}
	defer file.Close()
	return file.Sync()
}
