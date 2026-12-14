package backup

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"

	"golang.org/x/crypto/chacha20poly1305"
)

const (
	archiveMagic = "NXBPIBACKUP\x01"
	manifestPath = "manifest.json"
	manifestMax  = 16 << 10
)

type member struct {
	Path   string `json:"path"`
	Size   int64  `json:"size"`
	SHA256 string `json:"sha256"`
}

type manifest struct {
	Info
	Files []member `json:"files"`
}

func paths() []string {
	names := append([]string{databasePath, phonePath}, optionalPaths[:]...)
	for _, member := range installationMembers {
		names = append(names, member.name)
	}
	return names
}

func seal(info Info, files map[string][]byte, key []byte) ([]byte, error) {
	m := manifest{Info: info}
	for _, path := range paths() {
		if content, ok := files[path]; ok {
			m.Files = append(m.Files, member{
				Path: path, Size: int64(len(content)), SHA256: digest(content),
			})
		}
	}
	meta, err := json.Marshal(m)
	if err != nil {
		return nil, err
	}
	var compressed bytes.Buffer
	defer func() { clear(compressed.Bytes()) }()
	gz := gzip.NewWriter(&compressed)
	tw := tar.NewWriter(gz)
	write := func(name string, data []byte) error {
		if err := tw.WriteHeader(&tar.Header{Name: name, Mode: 0600, Size: int64(len(data))}); err != nil {
			return err
		}
		_, err := tw.Write(data)
		return err
	}
	if err := write(manifestPath, meta); err != nil {
		return nil, err
	}
	for _, entry := range m.Files {
		if err := write(entry.Path, files[entry.Path]); err != nil {
			return nil, err
		}
	}
	if err := errors.Join(tw.Close(), gz.Close()); err != nil {
		return nil, err
	}
	box, err := chacha20poly1305.NewX(key)
	if err != nil {
		return nil, err
	}
	header := make([]byte, len(archiveMagic)+box.NonceSize())
	copy(header, archiveMagic)
	nonce := header[len(archiveMagic):]
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	return box.Seal(header, nonce, compressed.Bytes(), []byte(archiveMagic)), nil
}

func load(archive, keyPath string) (Info, map[string][]byte, error) {
	path, err := existingPath(archive)
	if err != nil {
		return Info{}, nil, err
	}
	key, err := readKey(keyPath)
	if err != nil {
		return Info{}, nil, err
	}
	defer clear(key)
	blob, err := readRegular(path, maxBlobSize, false)
	if err != nil {
		return Info{}, nil, fmt.Errorf("read encrypted backup: %w", err)
	}
	box, err := chacha20poly1305.NewX(key)
	if err != nil {
		return Info{}, nil, err
	}
	headerLen := len(archiveMagic) + box.NonceSize()
	if !bytes.HasPrefix(blob, []byte(archiveMagic)) || len(blob) < headerLen+box.Overhead() {
		return Info{}, nil, errors.New("unrecognized NX BPI backup")
	}
	nonce, ciphertext := blob[len(archiveMagic):headerLen], blob[headerLen:]
	plain, err := box.Open(ciphertext[:0], nonce, ciphertext, []byte(archiveMagic))
	if err != nil {
		return Info{}, nil, errors.New("NX BPI backup authentication failed")
	}
	defer clear(plain)
	return unpack(plain)
}

func unpack(compressed []byte) (info Info, files map[string][]byte, err error) {
	source := bytes.NewReader(compressed)
	gz, err := gzip.NewReader(source)
	if err != nil {
		return Info{}, nil, err
	}
	defer gz.Close()
	gz.Multistream(false)
	tr := tar.NewReader(gz)
	head, err := tr.Next()
	if err != nil || head.Name != manifestPath || head.Typeflag != tar.TypeReg ||
		head.Size <= 0 || head.Size > manifestMax {
		return Info{}, nil, errors.New("invalid backup manifest entry")
	}
	meta, err := io.ReadAll(tr)
	if err != nil {
		return Info{}, nil, err
	}
	var m manifest
	if err := json.Unmarshal(meta, &m); err != nil {
		return Info{}, nil, err
	}
	if err := validateManifest(m); err != nil {
		return Info{}, nil, err
	}
	collected := make(map[string][]byte, len(m.Files))
	defer func() {
		if err != nil {
			clearFiles(collected)
		}
	}()
	for _, entry := range m.Files {
		head, err := tr.Next()
		if err != nil || head.Name != entry.Path || head.Typeflag != tar.TypeReg || head.Size != entry.Size {
			return Info{}, nil, fmt.Errorf("unexpected backup member: %s", entry.Path)
		}
		content, err := io.ReadAll(tr)
		if err != nil || int64(len(content)) != entry.Size || digest(content) != entry.SHA256 {
			clear(content)
			return Info{}, nil, fmt.Errorf("invalid backup member: %s", entry.Path)
		}
		collected[entry.Path] = content
		if entry.Path == phonePath {
			if _, err := decodePhone(content); err != nil {
				return Info{}, nil, err
			}
		}
	}
	if _, err := tr.Next(); !errors.Is(err, io.EOF) {
		return Info{}, nil, errors.New("unexpected data after backup members")
	}
	var extra [1]byte
	if n, err := gz.Read(extra[:]); n != 0 || !errors.Is(err, io.EOF) || source.Len() != 0 {
		return Info{}, nil, errors.New("invalid backup compression trailer")
	}
	if err := validateInstallation(collected); err != nil {
		return Info{}, nil, err
	}
	return m.Info, collected, nil
}

func validateManifest(m manifest) error {
	if !validHex(m.ID, 16) || m.CreatedAt.IsZero() {
		return errors.New("invalid backup ID or creation time")
	}
	if m.Standby != nil && !m.Standby.valid() {
		return errors.New("invalid standby source or generation")
	}
	allowed := paths()
	if len(m.Files) == 0 || len(m.Files) > len(allowed) {
		return errors.New("invalid number of backup members")
	}
	seen := make(map[string]bool, len(m.Files))
	var size int64
	for _, file := range m.Files {
		if !slices.Contains(allowed, file.Path) || seen[file.Path] ||
			file.Size < 0 || file.Size > maxDataSize-size || !validHex(file.SHA256, 32) {
			return errors.New("invalid, duplicate or oversized backup member")
		}
		if file.Path == phonePath && (file.Size == 0 || file.Size >= 512) {
			return errors.New("invalid phone backup member size")
		}
		if (file.Path == enrollmentCertPath || file.Path == enrollmentKeyPath) && file.Size == 0 {
			return errors.New("empty enrollment TLS member in backup manifest")
		}
		seen[file.Path] = true
		size += file.Size
	}
	if !seen[databasePath] || size != m.RestoredBytes {
		return errors.New("backup manifest is missing the database or has an invalid total size")
	}
	if seen[enrollmentCertPath] != seen[enrollmentKeyPath] {
		return errors.New("backup manifest has an incomplete enrollment TLS pair")
	}
	return nil
}

func validHex(s string, size int) bool {
	if len(s) != size*2 {
		return false
	}
	out, err := hex.DecodeString(s)
	return err == nil && hex.EncodeToString(out) == s
}
