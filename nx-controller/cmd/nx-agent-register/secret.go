package main

import (
	"crypto/rand"
	"encoding/base64"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"

	"nx-controller/internal/regprotocol"
)

func readPrivateFile(path string, requireWritable bool) (string, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return "", err
	}
	if !privateFile(info.Mode(), requireWritable) {
		mode := "0600"
		if !requireWritable {
			mode += " or 0400"
		}
		return "", errors.New("expected a regular private file with mode " + mode)
	}
	file, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer file.Close()

	opened, err := file.Stat()
	if err != nil {
		return "", err
	}
	if !os.SameFile(info, opened) || !privateFile(opened.Mode(), requireWritable) {
		return "", errors.New("private file was replaced while opening it")
	}
	const maxLength = 128
	data, err := io.ReadAll(io.LimitReader(file, maxLength+1))
	if err != nil {
		return "", err
	}
	defer clear(data)
	if len(data) > maxLength {
		return "", errors.New("invalid private file length")
	}
	return strings.TrimSuffix(strings.TrimSuffix(string(data), "\n"), "\r"), nil
}

func privateFile(mode os.FileMode, requireWritable bool) bool {
	return mode == 0600 || (!requireWritable && mode == 0400)
}

func readToken(path string, requireWritable bool) (string, error) {
	value, err := readPrivateFile(path, requireWritable)
	if err != nil {
		return "", err
	}
	decoded, err := regprotocol.DecodeSecret(value)
	if err != nil || decoded == ([32]byte{}) {
		return "", errors.New("expected a nonzero 32-byte base64url token without padding")
	}
	return value, nil
}

func preparePollSecret(path string) (string, error) {
	dir, err := os.Open(filepath.Dir(path))
	if err != nil {
		return "", err
	}
	defer dir.Close()

	value, err := readToken(path, true)
	if errors.Is(err, os.ErrNotExist) {
		value, err = createPollSecret(path)
	}
	if err != nil {
		return "", err
	}
	if err := dir.Sync(); err != nil {
		return "", err
	}
	return value, nil
}

func createPollSecret(path string) (string, error) {
	var raw [32]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", err
	}
	defer clear(raw[:])
	value := base64.RawURLEncoding.EncodeToString(raw[:])

	temp, err := os.CreateTemp(filepath.Dir(path), ".nx-poll-*")
	if err != nil {
		return "", err
	}
	defer os.Remove(temp.Name())
	defer temp.Close()
	if err := temp.Chmod(0600); err != nil {
		return "", err
	}
	if _, err := temp.WriteString(value + "\n"); err != nil {
		return "", err
	}
	if err := temp.Sync(); err != nil {
		return "", err
	}
	if err := temp.Close(); err != nil {
		return "", err
	}

	// Publish only an already-synced file, without replacing an existing secret.
	if err := os.Link(temp.Name(), path); err != nil {
		if errors.Is(err, os.ErrExist) {
			return readToken(path, true)
		}
		return "", err
	}
	return value, nil
}
