package adminpanel

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"hash/crc32"
	"io"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"nx-controller/internal/adminauth"
	"nx-controller/internal/registry"
	"nx-controller/internal/sshterminal"
)

func testNetisImage(board string, signed bool) []byte {
	fit := make([]byte, firmwareMinSize)
	binary.BigEndian.PutUint32(fit[:4], 0xd00dfeed)
	binary.BigEndian.PutUint32(fit[4:8], firmwareMinSize)
	metadata, err := json.Marshal(map[string]any{
		"supported_devices": []string{board},
		"version":           map[string]string{"target": "mediatek/filogic", "board": "netis_nx31"},
	})
	if err != nil {
		panic(err)
	}
	appendChunk := func(kind byte, data []byte) {
		var trailer [16]byte
		fit = append(fit, data...)
		copy(trailer[:4], "FWx0")
		binary.BigEndian.PutUint32(trailer[4:8], ^crc32.ChecksumIEEE(fit))
		trailer[8] = kind
		binary.BigEndian.PutUint32(trailer[12:], uint32(len(data)+len(trailer)))
		fit = append(fit, trailer[:]...)
	}
	appendChunk(1, append(make([]byte, 8), metadata...))
	if signed {
		appendChunk(0, []byte("fixture signature bytes"))
	}
	return fit
}

func TestNetisImageMetadata(t *testing.T) {
	for _, signed := range []bool{false, true} {
		image := testNetisImage("netis,nx31", signed)
		if err := validateNetisImage(bytes.NewReader(image), int64(len(image))); err != nil {
			t.Fatal(err)
		}
		image[100] = 1
		if err := validateNetisImage(bytes.NewReader(image), int64(len(image))); err == nil {
			t.Fatal("damaged FIT was accepted")
		}
	}
	image := testNetisImage("other,board", false)
	if err := validateNetisImage(bytes.NewReader(image), int64(len(image))); err == nil {
		t.Fatal("image for another board was accepted")
	}
}

func TestPublishedNetisImageMetadata(t *testing.T) {
	path := os.Getenv("NX_TEST_NETIS_FIRMWARE")
	if path == "" {
		t.Skip("set NX_TEST_NETIS_FIRMWARE to check a local build artifact")
	}
	image, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer image.Close()
	info, err := image.Stat()
	if err != nil {
		t.Fatal(err)
	}
	if err := validateNetisImage(image, info.Size()); err != nil {
		t.Fatal(err)
	}
}

func TestPanelFirmwareRequiresVerifiedStageAndExplicitApply(t *testing.T) {
	ctx := t.Context()
	path := filepath.Join(t.TempDir(), "registry.sqlite")
	store, err := registry.Open(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	const password = "panel firmware test password"
	credential, err := adminauth.HashPassword(password)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.SetAdminCredential(ctx, credential); err != nil {
		t.Fatal(err)
	}
	key, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	const mac = "02:00:00:00:00:09"
	device, err := store.RegisterVerified(ctx, mac, base64.StdEncoding.EncodeToString(key.PublicKey().Bytes()), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	const pin = "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
	const remoteID = "0123456789abcdef0123456789abcdef"
	const manualPassword = "manual test only"
	terminal := &Terminal{keys: map[string]terminalHostKey{mac: {MAC: mac, WireGuardPublicKey: device.PublicKey, Fingerprint: pin}}}
	panel := New(store, []netip.Prefix{netip.MustParsePrefix("192.0.2.1/32")}, nil, terminal, nil).(*panel)
	image := testNetisImage("netis,nx31", true)
	digest := sha256.Sum256(image)
	checksum := hex.EncodeToString(digest[:])
	var commands []string
	var transportError error
	panel.firmware.run = func(ctx context.Context, address netip.Addr, fingerprint, entered string, command sshterminal.FirmwareCommand, authorize func(context.Context) bool) (sshterminal.FirmwareReply, error) {
		if address.String() != device.Address || fingerprint != pin || entered != manualPassword || !authorize(ctx) {
			t.Fatal("firmware transport lost its verified target or authorization")
		}
		commands = append(commands, command.Action)
		if transportError != nil {
			return sshterminal.FirmwareReply{}, transportError
		}
		if command.Action == "discard" {
			if command.ID != remoteID || command.Image != nil {
				t.Fatal("discard did not use the verified remote stage")
			}
			return sshterminal.FirmwareReply{}, nil
		}
		if command.SHA256 != checksum || command.Mode != "clean" {
			t.Fatal("transport changed the verified settings")
		}
		result := sshterminal.FirmwareReply{ID: remoteID, SHA256: checksum, Size: int64(len(image)), Mode: "clean"}
		if command.Action == "stage" {
			actual, err := io.ReadAll(command.Image)
			if err != nil || !bytes.Equal(actual, image) {
				t.Fatalf("transport did not receive the verified image: %v", err)
			}
			return result, nil
		}
		if command.Action != "apply" || command.ID != remoteID || command.Image != nil {
			t.Fatal("unexpected SSH command")
		}
		result.Status = "accepted"
		return result, nil
	}
	var cookie *http.Cookie
	var csrf string
	request := func(method, path, contentType string, body io.Reader, withCSRF bool, status int) *httptest.ResponseRecorder {
		t.Helper()
		r := httptest.NewRequest(method, "https://panel.example"+path, body)
		r.Header.Set("Origin", "https://panel.example")
		if contentType != "" {
			r.Header.Set("Content-Type", contentType)
		}
		if cookie != nil {
			r.AddCookie(cookie)
		}
		if withCSRF {
			r.Header.Set("X-NX-CSRF", csrf)
		}
		response := httptest.NewRecorder()
		panel.ServeHTTP(response, r)
		if response.Code != status || strings.Contains(response.Body.String(), manualPassword) ||
			strings.Contains(response.Body.String(), remoteID) {
			t.Fatalf("%s %s: %d body %q, want %d without password/remote ID", method, path, response.Code, response.Body, status)
		}
		return response
	}
	sendJSON := func(method, path, value string, withCSRF bool, status int) *httptest.ResponseRecorder {
		return request(method, path, "application/json", strings.NewReader(value), withCSRF, status)
	}
	request("GET", "/api/firmware", "", nil, false, http.StatusUnauthorized)
	login := sendJSON("POST", "/api/login", `{"password":"`+password+`"}`, false, http.StatusOK)
	cookie = login.Result().Cookies()[0]
	var session sessionReply
	if err := json.Unmarshal(login.Body.Bytes(), &session); err != nil {
		t.Fatal(err)
	}
	csrf = session.CSRFToken
	stagePath := "/api/devices/" + mac + "/firmware/stage"
	stage := func(hash string, withCSRF bool, status int) *httptest.ResponseRecorder {
		var body bytes.Buffer
		writer := multipart.NewWriter(&body)
		if err := writer.WriteField("mode", "clean"); err != nil {
			t.Fatal(err)
		}
		part, err := writer.CreateFormFile("image", "test.itb")
		if err != nil {
			t.Fatal(err)
		}
		if _, err := part.Write(image); err != nil {
			t.Fatal(err)
		}
		if err := writer.WriteField("sha256", hash); err != nil {
			t.Fatal(err)
		}
		if err := writer.WriteField("password", manualPassword); err != nil {
			t.Fatal(err)
		}
		if err := writer.Close(); err != nil {
			t.Fatal(err)
		}
		return request("POST", stagePath, writer.FormDataContentType(), &body, withCSRF, status)
	}
	stage(checksum, false, http.StatusForbidden)
	stage(strings.Repeat("a", 64), true, http.StatusUnprocessableEntity)
	staged := stage(checksum, true, http.StatusCreated)
	var operation registry.FirmwareOperation
	if err := json.Unmarshal(staged.Body.Bytes(), &operation); err != nil || operation.State != "verified" {
		t.Fatalf("stage reply: %+v, %v", operation, err)
	}
	applyPath := "/api/firmware/" + operation.ID + "/apply"
	releasePath := "/api/firmware/" + operation.ID + "/release"
	stage(checksum, true, http.StatusConflict)
	sendJSON("POST", applyPath, `{"password":"`+manualPassword+`","sha256":"`+checksum+`","mode":"clean","confirm":true}`, true, http.StatusBadRequest)
	if strings.Join(commands, ",") != "stage" {
		t.Fatalf("unconfirmed apply reached transport: %v", commands)
	}
	accepted := sendJSON("POST", applyPath, `{"password":"`+manualPassword+`","sha256":"`+checksum+`","mode":"clean","confirm":true,"confirm_clean":true}`,
		true, http.StatusAccepted)
	if !strings.Contains(accepted.Body.String(), `"state":"accepted"`) {
		t.Fatalf("apply reply: %s", accepted.Body)
	}
	sendJSON("POST", applyPath, `{"password":"`+manualPassword+`","sha256":"`+checksum+`","mode":"clean","confirm":true,"confirm_clean":true}`,
		true, http.StatusConflict)
	if strings.Join(commands, ",") != "stage,apply" {
		t.Fatalf("replayed apply invoked SSH: %v", commands)
	}
	another, err := registry.Open(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	persisted, err := another.FirmwareOperation(ctx)
	_ = another.Close()
	if err != nil || persisted.State != "accepted" || persisted.ID != operation.ID {
		t.Fatalf("accepted slot lost on reopen: %+v, %v", persisted, err)
	}
	stage(checksum, true, http.StatusConflict)
	sendJSON("POST", releasePath, `{}`, true, http.StatusBadRequest)
	sendJSON("POST", releasePath, `{"confirm":true}`, true, http.StatusOK)
	staged = stage(checksum, true, http.StatusCreated)
	if err := json.Unmarshal(staged.Body.Bytes(), &operation); err != nil {
		t.Fatal(err)
	}
	sendJSON("POST", "/api/firmware/"+operation.ID+"/discard", `{"password":"`+manualPassword+`"}`, true, http.StatusOK)
	status := request("GET", "/api/firmware", "", nil, false, http.StatusOK)
	if !strings.Contains(status.Body.String(), `"operation":null`) || strings.Join(commands, ",") != "stage,apply,stage,discard" {
		t.Fatalf("unexpected recovery: commands %+v, status %s", commands, status.Body)
	}
	transportError = sshterminal.ErrAuthentication
	stage(checksum, true, http.StatusBadGateway)
	if _, err := store.FirmwareOperation(ctx); err != registry.ErrNotFound {
		t.Fatalf("SSH authentication failure left a remote operation marker: %v", err)
	}
	transportError = sshterminal.ErrFirmwareUnsupported
	unsupported := stage(checksum, true, http.StatusBadGateway)
	if !strings.Contains(unsupported.Body.String(), "firmware_unavailable") {
		t.Fatalf("stock firmware rejection not diagnosed: %s", unsupported.Body)
	}
	if _, err := store.FirmwareOperation(ctx); err != registry.ErrNotFound {
		t.Fatalf("missing wrapper left a remote operation marker: %v", err)
	}
	transportError = sshterminal.ErrFirmwareUncertain
	stage(checksum, true, http.StatusBadGateway)
	persisted, err = store.FirmwareOperation(ctx)
	if err != nil || persisted.State != "uncertain" {
		t.Fatalf("lost stage outcome did not retain the slot: %+v, %v", persisted, err)
	}
	stage(checksum, true, http.StatusConflict)
	sendJSON("POST", "/api/firmware/"+persisted.ID+"/release", `{"confirm":true}`, true, http.StatusOK)
	transportError = nil
	staged = stage(checksum, true, http.StatusCreated)
	if err := json.Unmarshal(staged.Body.Bytes(), &operation); err != nil {
		t.Fatal(err)
	}
	if err := store.SetDeviceBlocked(ctx, mac, true); err != nil {
		t.Fatal(err)
	}
	beforeBlock := len(commands)
	sendJSON("POST", "/api/firmware/"+operation.ID+"/apply",
		`{"password":"`+manualPassword+`","sha256":"`+checksum+`","mode":"clean","confirm":true,"confirm_clean":true}`, true, http.StatusForbidden)
	if len(commands) != beforeBlock {
		t.Fatal("blocked device admitted firmware dispatch")
	}
}
