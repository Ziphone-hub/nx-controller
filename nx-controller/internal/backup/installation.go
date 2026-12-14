package backup

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
)

const (
	installationDir    = "etc/nx-controller/installation"
	installationMarker = "etc/nx-controller/installation-initialized"
	installationDone   = "done\n"
)

var installationMembers = [...]struct {
	name  string
	limit int64
}{
	{installationDir + "/ca.pem", 32 << 10},
	{installationDir + "/client.sh", 64 << 20},
	{installationDir + "/token.sha256", 65},
}

// Before the first image with a seed there was no initialization marker.
// Recording directory presence preserves a revoked grant on a clean restore,
// including when the administrator left an empty directory.
func captureInstallation(root string, files map[string][]byte, remaining int64) (int64, error) {
	dir, err := existingDirectory(filepath.Join(root, filepath.FromSlash(installationDir)))
	if errors.Is(err, os.ErrNotExist) {
		return 0, validateInstallation(files)
	}
	if err != nil {
		return 0, err
	}
	before, err := os.Lstat(dir)
	if err != nil {
		return 0, err
	}
	var captured int64
	for _, member := range installationMembers {
		path, err := existingPath(filepath.Join(root, filepath.FromSlash(member.name)))
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return 0, err
		}
		data, err := readRegular(path, min(member.limit, remaining-captured), false)
		if err != nil {
			return 0, err
		}
		files[member.name] = data
		captured += int64(len(data))
	}
	after, err := os.Lstat(dir)
	if err != nil || !os.SameFile(before, after) || !before.ModTime().Equal(after.ModTime()) {
		return 0, errors.New("installation directory changed during backup")
	}
	if _, ok := files[installationMarker]; !ok {
		if remaining-captured < int64(len(installationDone)) {
			return 0, errors.New("backup size limit exceeded")
		}
		files[installationMarker] = []byte(installationDone)
		captured += int64(len(installationDone))
	}
	return captured, validateInstallation(files)
}

func validateInstallation(files map[string][]byte) error {
	marker, initialized := files[installationMarker]
	if initialized && string(marker) != installationDone {
		return errors.New("invalid installation initialization marker")
	}
	for _, member := range installationMembers {
		if data, ok := files[member.name]; ok && (!initialized || int64(len(data)) > member.limit) {
			return errors.New("invalid installation backup member")
		}
	}
	if token, ok := files[installationDir+"/token.sha256"]; ok {
		if !validHex(string(bytes.TrimSuffix(token, []byte("\n"))), 32) ||
			len(files[installationDir+"/client.sh"]) == 0 || len(files[installationDir+"/ca.pem"]) == 0 {
			return errors.New("incomplete active installer grant in backup")
		}
	}
	return nil
}
