package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestInstallerDistribution(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "installation")
	next := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusTeapot) })
	handler := withInstallerDownloads(next, dir)
	const origin = "https://example.test"
	const base = origin + installationPrefix
	token := strings.Repeat("12", 32)
	auth := "Bearer " + token
	get := func(method, url, credentials string, status int) *httptest.ResponseRecorder {
		t.Helper()
		r := httptest.NewRequest(method, url, nil)
		if credentials != "" {
			r.Header.Set("Authorization", credentials)
		}
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		if w.Code != status || w.Header().Get("Location") != "" {
			t.Fatalf("%s %s: got %d, want %d", method, url, w.Code, status)
		}
		if status != http.StatusTeapot && w.Header().Get("Cache-Control") != "no-store" {
			t.Fatal("expected no-store for installation")
		}
		return w
	}
	get("GET", base+"ca.pem", "", 404)
	get("GET", base+"client.sh", auth, 404)
	get("POST", origin+"/api/v1/discovery", "", http.StatusTeapot)
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	write := func(name string, data []byte) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, name), data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(1), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	ca := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	script := []byte("#!/bin/sh\nexit 0\n")
	write("ca.pem", ca)
	write("client.sh", script)
	write("token.sha256", []byte(fmt.Sprintf("%x\n", sha256.Sum256([]byte(token)))))
	if w := get("GET", base+"ca.pem", "", 200); !bytes.Equal(w.Body.Bytes(), ca) {
		t.Fatal("wrong CA")
	}
	for _, invalid := range []string{"", "Basic " + token, "Bearer " + strings.Repeat("01", 32), "Bearer X"} {
		w := get("GET", base+"client.sh", invalid, 401)
		if bytes.Contains(w.Body.Bytes(), script) {
			t.Fatal("unauthorized response included installer")
		}
	}
	if w := get("GET", base+"client.sh", auth, 200); !bytes.Equal(w.Body.Bytes(), script) {
		t.Fatal("wrong installer")
	}
	for _, url := range []string{base, base + "token.sha256", base + "./client.sh", base + "../installation/client.sh",
		base + "client.sh?token=redacted", base + "%63lient.sh", strings.Replace(base, "https:", "http:", 1) + "client.sh"} {
		get("GET", url, auth, 404)
	}
	get("POST", base+"client.sh", auth, 404)
	write("ca.pem", append(ca, []byte("unexpected trailing data")...))
	get("GET", base+"ca.pem", "", 404)
	if err := os.Rename(filepath.Join(dir, "client.sh"), filepath.Join(dir, "stored")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("stored", filepath.Join(dir, "client.sh")); err != nil {
		t.Fatal(err)
	}
	get("GET", base+"client.sh", auth, 404)
	linkDir := filepath.Join(filepath.Dir(dir), "alias")
	if err := os.Symlink(dir, linkDir); err != nil {
		t.Fatal(err)
	}
	handler = withInstallerDownloads(next, linkDir)
	get("GET", base+"client.sh", auth, 404)
}

type heldInstallerResponse struct {
	*httptest.ResponseRecorder
	started chan struct{}
	release chan struct{}
}

func TestInstallerRejectsDirectoryAlias(t *testing.T) {
	base := t.TempDir()
	target := filepath.Join(base, "data", "installation")
	if err := os.MkdirAll(target, 0700); err != nil {
		t.Fatal(err)
	}
	alias := filepath.Join(base, "alias")
	if err := os.Symlink(filepath.Dir(target), alias); err != nil {
		t.Fatal(err)
	}
	for _, invalid := range []string{filepath.Join(alias, "installation"), base + "/data/../data/installation", "relative", target + "/", "/"} {
		if file, err := openInstallationDirectory(invalid); err == nil {
			file.Close()
			t.Errorf("opened invalid directory %q", invalid)
		}
	}
}

func (w *heldInstallerResponse) Write(p []byte) (int, error) {
	close(w.started)
	<-w.release
	return w.ResponseRecorder.Write(p)
}

func TestInstallerTransfersBounded(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	token := strings.Repeat("a", 64)
	for name, data := range map[string]string{"token.sha256": fmt.Sprintf("%x", sha256.Sum256([]byte(token))), "client.sh": "#!/bin/sh\n"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
	}
	h := withInstallerDownloads(http.NotFoundHandler(), dir)
	request := func() *http.Request {
		r := httptest.NewRequest("GET", "https://example.test"+installationPrefix+"client.sh", nil)
		r.Header.Set("Authorization", "Bearer "+token)
		return r
	}
	for range 2 {
		w := &heldInstallerResponse{httptest.NewRecorder(), make(chan struct{}), make(chan struct{})}
		finished := make(chan struct{})
		go func() { defer close(finished); h.ServeHTTP(w, request()) }()
		t.Cleanup(func() { close(w.release); <-finished })
		select {
		case <-w.started:
		case <-finished:
			t.Fatalf("transfer did not start: %d", w.Code)
		case <-time.After(5 * time.Second):
			t.Fatal("transfer timed out")
		}
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, request())
	if w.Code != 429 {
		t.Fatalf("unbounded transfers: %d", w.Code)
	}
}
