package main

import (
	"bytes"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"io"
	"net/http"
	"os"
	"path"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

const installationPrefix = "/api/v1/installation/"

// Hold the directory descriptor while opening files so a rotation cannot switch
// the request into a different directory between checking the token and serving.
func openInstallationDirectory(directory string) (*os.File, error) {
	if !path.IsAbs(directory) || directory == "/" || path.Clean(directory) != directory {
		return nil, os.ErrInvalid
	}
	const flags = unix.O_DIRECTORY | unix.O_RDONLY | unix.O_NOFOLLOW | unix.O_CLOEXEC
	fd, err := unix.Open("/", flags, 0)
	if err != nil {
		return nil, err
	}
	for component := range strings.SplitSeq(directory[1:], "/") {
		child, err := unix.Openat(fd, component, flags, 0)
		unix.Close(fd)
		if err != nil {
			return nil, err
		}
		fd = child
	}
	var st unix.Stat_t
	if unix.Fstat(fd, &st) != nil || st.Uid != uint32(os.Geteuid()) || st.Mode&0077 != 0 {
		unix.Close(fd)
		return nil, os.ErrPermission
	}
	return os.NewFile(uintptr(fd), directory), nil
}

func openInstallationFile(dir *os.File, name string, maxSize int64) (*os.File, int64, error) {
	fd, err := unix.Openat(int(dir.Fd()), name, unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if err != nil {
		return nil, 0, err
	}
	var st unix.Stat_t
	if unix.Fstat(fd, &st) != nil || st.Mode&unix.S_IFMT != unix.S_IFREG ||
		st.Uid != uint32(os.Geteuid()) || st.Mode&0022 != 0 || st.Nlink != 1 || st.Size <= 0 || st.Size > maxSize {
		unix.Close(fd)
		return nil, 0, os.ErrPermission
	}
	return os.NewFile(uintptr(fd), name), st.Size, nil
}

func installationGetSmall(dir *os.File, name string, limit int64) ([]byte, bool) {
	file, size, err := openInstallationFile(dir, name, limit)
	if err != nil {
		return nil, false
	}
	defer file.Close()
	data, err := io.ReadAll(io.LimitReader(file, size+1))
	return data, err == nil && int64(len(data)) == size
}

func installationAuthorized(headers []string, digest []byte) bool {
	if len(headers) != 1 {
		return false
	}
	kind, token, ok := strings.Cut(headers[0], " ")
	if !ok || !strings.EqualFold(kind, "Bearer") || len(token) != 64 || strings.ToLower(token) != token {
		return false
	}
	if _, err := hex.DecodeString(token); err != nil {
		return false
	}
	sum := sha256.Sum256([]byte(token))
	return subtle.ConstantTimeCompare(digest, sum[:]) == 1
}

func withInstallerDownloads(next http.Handler, directory string) http.Handler {
	transfers := make(chan struct{}, 2)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		prefix := strings.TrimSuffix(installationPrefix, "/")
		candidate := func(p string) bool { return p == prefix || strings.HasPrefix(p, installationPrefix) }
		if !candidate(r.URL.Path) && !candidate(path.Clean(r.URL.Path)) {
			next.ServeHTTP(w, r)
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		name := strings.TrimPrefix(r.URL.Path, installationPrefix)
		if r.TLS == nil || r.Method != http.MethodGet || r.URL.RawQuery != "" || r.URL.ForceQuery ||
			r.URL.EscapedPath() != r.URL.Path || name != "ca.pem" && name != "client.sh" {
			http.NotFound(w, r)
			return
		}
		dir, err := openInstallationDirectory(directory)
		if err != nil {
			http.NotFound(w, r)
			return
		}
		defer dir.Close()
		if name == "ca.pem" {
			ca, ok := installationGetSmall(dir, name, 32<<10)
			block, rest := pem.Decode(ca)
			if !ok || block == nil || block.Type != "CERTIFICATE" || len(bytes.TrimSpace(rest)) != 0 ||
				!bytes.Equal(bytes.TrimSpace(ca), bytes.TrimSpace(pem.EncodeToMemory(block))) {
				http.NotFound(w, r)
				return
			}
			cert, err := x509.ParseCertificate(block.Bytes)
			if err != nil || !cert.IsCA {
				http.NotFound(w, r)
				return
			}
			w.Header().Set("Content-Type", "application/x-pem-file")
			w.Write(ca)
			return
		}
		raw, ok := installationGetSmall(dir, "token.sha256", 65)
		digest, err := hex.DecodeString(strings.TrimSuffix(string(raw), "\n"))
		if !ok || err != nil || len(digest) != sha256.Size {
			http.NotFound(w, r)
			return
		}
		if !installationAuthorized(r.Header.Values("Authorization"), digest) {
			w.Header().Set("WWW-Authenticate", "Bearer")
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		select {
		case transfers <- struct{}{}:
			defer func() { <-transfers }()
		default:
			w.Header().Set("Retry-After", "5")
			http.Error(w, "busy", http.StatusTooManyRequests)
			return
		}
		file, size, err := openInstallationFile(dir, name, 64<<20)
		if err != nil {
			http.NotFound(w, r)
			return
		}
		defer file.Close()
		http.NewResponseController(w).SetWriteDeadline(time.Now().Add(5 * time.Minute))
		w.Header().Set("Content-Type", "application/octet-stream")
		w.Header().Set("Content-Length", strconv.FormatInt(size, 10))
		io.CopyN(w, file, size)
	})
}
