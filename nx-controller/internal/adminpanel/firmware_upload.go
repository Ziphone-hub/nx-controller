package adminpanel

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"

	"nx-controller/internal/sshterminal"
)

var (
	errFirmwareUpload = errors.New("invalid firmware upload")
	errFirmwareHash   = errors.New("firmware checksum mismatch")
)

type firmwareUpload struct {
	file     *os.File
	password []byte
	mode     string
	sha256   string
	size     int64
}

func (u *firmwareUpload) close() {
	clear(u.password)
	if u.file != nil {
		_ = u.file.Close()
		_ = os.Remove(u.file.Name())
	}
}

func readFirmwareUpload(w http.ResponseWriter, r *http.Request) (firmwareUpload, error) {
	r.Body = http.MaxBytesReader(w, r.Body, firmwareMaxSize+32*1024)
	reader, err := r.MultipartReader()
	if err != nil {
		return firmwareUpload{}, errFirmwareUpload
	}
	upload := firmwareUpload{}
	valid := false
	defer func() {
		if !valid {
			upload.close()
		}
	}()
	seen := make(map[string]bool, 4)
	var checksum string
	for {
		part, err := reader.NextPart()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return firmwareUpload{}, errFirmwareUpload
		}
		name := part.FormName()
		if seen[name] {
			return firmwareUpload{}, errFirmwareUpload
		}
		seen[name] = true
		switch name {
		case "image":
			if !strings.EqualFold(filepath.Ext(part.FileName()), ".itb") {
				return firmwareUpload{}, errFirmwareUpload
			}
			upload.file, err = os.CreateTemp("", ".nx-firmware-")
			if err != nil {
				return firmwareUpload{}, err
			}
			// On Linux the open descriptor is sufficient. There is no
			// named local image to recover after a controller crash.
			_ = os.Remove(upload.file.Name())
			digest := sha256.New()
			upload.size, err = io.Copy(io.MultiWriter(upload.file, digest), io.LimitReader(part, firmwareMaxSize+1))
			if err != nil || upload.size < firmwareMinSize || upload.size > firmwareMaxSize {
				return firmwareUpload{}, errFirmwareUpload
			}
			checksum = hex.EncodeToString(digest.Sum(nil))
		case "password", "mode", "sha256":
			if part.FileName() != "" {
				return firmwareUpload{}, errFirmwareUpload
			}
			value, err := io.ReadAll(io.LimitReader(part, 1025))
			if err != nil || len(value) > 1024 {
				clear(value)
				return firmwareUpload{}, errFirmwareUpload
			}
			switch name {
			case "password":
				upload.password = value
			case "mode":
				upload.mode = string(value)
			case "sha256":
				upload.sha256 = string(value)
			}
		default:
			return firmwareUpload{}, errFirmwareUpload
		}
	}
	if upload.file == nil || !sshterminal.ValidFirmwarePassword(string(upload.password)) ||
		!sshterminal.ValidFirmwareSHA256(upload.sha256) || !sshterminal.ValidFirmwareMode(upload.mode) {
		return firmwareUpload{}, errFirmwareUpload
	}
	if checksum != upload.sha256 {
		return firmwareUpload{}, errFirmwareHash
	}
	if err := validateNetisImage(upload.file, upload.size); err != nil {
		return firmwareUpload{}, err
	}
	if _, err := upload.file.Seek(0, io.SeekStart); err != nil {
		return firmwareUpload{}, err
	}
	valid = true
	return upload, nil
}
