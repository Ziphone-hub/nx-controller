package adminpanel

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"net/http"
	"net/netip"
	"sync"
	"time"

	"nx-controller/internal/adminauth"
	"nx-controller/internal/registry"
	"nx-controller/internal/sshterminal"
)

const (
	firmwareUploadTimeout   = 3 * time.Minute
	firmwareTransferTimeout = 2 * time.Minute
	firmwareApplyTimeout    = 3 * time.Minute
	firmwareCommandTimeout  = 45 * time.Second
	firmwareRecoveryDelay   = 5 * time.Minute
)

type firmwareGate struct {
	mu  sync.Mutex
	run func(context.Context, netip.Addr, string, string, sshterminal.FirmwareCommand, func(context.Context) bool) (sshterminal.FirmwareReply, error)
}

func (p *panel) firmwareStatus(w http.ResponseWriter, r *http.Request, _ string, _ adminauth.Session) {
	active, err := p.store.FirmwareOperation(r.Context())
	var operation *registry.FirmwareOperation
	switch {
	case err == nil:
		operation = &active
	case !errors.Is(err, registry.ErrNotFound):
		storeFailure(w, err)
		return
	}
	writeJSON(w, http.StatusOK, struct {
		Operation *registry.FirmwareOperation `json:"operation"`
	}{operation})
}

func (p *panel) stageFirmware(w http.ResponseWriter, r *http.Request, token string, _ adminauth.Session) {
	if !p.firmware.mu.TryLock() {
		firmwareFailure(w, registry.ErrFirmwareBusy)
		return
	}
	defer p.firmware.mu.Unlock()
	if _, err := p.store.FirmwareOperation(r.Context()); !errors.Is(err, registry.ErrNotFound) {
		if err == nil {
			err = registry.ErrFirmwareBusy
		}
		firmwareFailure(w, err)
		return
	}
	device, err := p.store.DeviceByMAC(r.Context(), r.PathValue("mac"))
	if err != nil {
		storeFailure(w, err)
		return
	}
	target, ok := p.terminal.target(device)
	if !ok {
		failure(w, http.StatusForbidden, "firmware_unavailable")
		return
	}
	// The panel's ordinary JSON deadlines stay unchanged.
	deadline := http.NewResponseController(w)
	_ = deadline.SetReadDeadline(time.Now().Add(firmwareUploadTimeout))
	_ = deadline.SetWriteDeadline(time.Now().Add(firmwareUploadTimeout + firmwareTransferTimeout + 10*time.Second))
	upload, err := readFirmwareUpload(w, r)
	if err != nil {
		firmwareFailure(w, err)
		return
	}
	defer upload.close()
	if !p.terminalAuthorized(r.Context(), token, target) {
		failure(w, http.StatusForbidden, "firmware_unavailable")
		return
	}
	var identifier [16]byte
	if _, err := rand.Read(identifier[:]); err != nil {
		storeFailure(w, err)
		return
	}
	operation := registry.FirmwareOperation{
		ID: hex.EncodeToString(identifier[:]), MAC: target.mac, SHA256: upload.sha256,
		Mode: upload.mode, Size: upload.size, CreatedAt: time.Now(), PublicKey: target.publicKey,
		Address: target.address.String(), Fingerprint: target.fingerprint,
	}
	if err := p.store.BeginFirmwareOperation(r.Context(), operation); err != nil {
		firmwareFailure(w, err)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), firmwareTransferTimeout)
	defer cancel()
	command := sshterminal.FirmwareCommand{Action: "stage", SHA256: operation.SHA256, Mode: operation.Mode, Image: upload.file}
	received, err := p.runFirmware(ctx, token, target, string(upload.password), command)
	clear(upload.password)
	writeCtx, done := context.WithTimeout(context.WithoutCancel(r.Context()), 6*time.Second)
	defer done()
	if err != nil && (firmwareNotDispatched(err) || errors.Is(err, sshterminal.ErrFirmwareUnsupported)) {
		if clearErr := p.store.ClearFirmwareOperation(writeCtx, operation.ID, "staging", "", time.Now()); clearErr != nil {
			firmwareFailure(w, clearErr)
			return
		}
		firmwareFailure(w, err)
		return
	}
	if err != nil || received.Status != "" || !sshterminal.ValidFirmwareID(received.ID) || !matchesFirmware(operation, received) {
		p.uncertainFirmware(w, writeCtx, operation.ID, "staging")
		return
	}
	operation, err = p.store.AdvanceFirmwareOperation(writeCtx, operation.ID, "staging", "verified", received.ID, time.Now())
	if err != nil {
		firmwareFailure(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, operation)
}

type firmwareApplyRequest struct {
	Password     string `json:"password"`
	SHA256       string `json:"sha256"`
	Mode         string `json:"mode"`
	Confirm      bool   `json:"confirm"`
	ConfirmClean bool   `json:"confirm_clean"`
}

func (p *panel) applyFirmware(w http.ResponseWriter, r *http.Request, token string, _ adminauth.Session) {
	var request firmwareApplyRequest
	if !readJSON(w, r, &request) {
		return
	}
	if !request.Confirm || !sshterminal.ValidFirmwareMode(request.Mode) ||
		(request.Mode == "clean") != request.ConfirmClean {
		failure(w, http.StatusBadRequest, "firmware_confirmation_required")
		return
	}
	p.executeVerifiedFirmware(w, r, token, "apply", request.Password, request.SHA256, request.Mode)
}

func (p *panel) discardFirmware(w http.ResponseWriter, r *http.Request, token string, _ adminauth.Session) {
	var request struct {
		Password string `json:"password"`
	}
	if !readJSON(w, r, &request) {
		return
	}
	p.executeVerifiedFirmware(w, r, token, "discard", request.Password, "", "")
}

func (p *panel) executeVerifiedFirmware(w http.ResponseWriter, r *http.Request, token, action, password, sha, mode string) {
	if !sshterminal.ValidFirmwarePassword(password) {
		firmwareFailure(w, sshterminal.ErrInvalidInput)
		return
	}
	if !p.firmware.mu.TryLock() {
		firmwareFailure(w, registry.ErrFirmwareBusy)
		return
	}
	defer p.firmware.mu.Unlock()
	operation, err := p.requestedFirmware(r)
	if err != nil {
		firmwareFailure(w, err)
		return
	}
	if operation.State != "verified" || (action == "apply" && (operation.SHA256 != sha || operation.Mode != mode)) {
		firmwareFailure(w, registry.ErrFirmwareState)
		return
	}
	address, err := netip.ParseAddr(operation.Address)
	if err != nil {
		firmwareFailure(w, registry.ErrFirmwareState)
		return
	}
	target := terminalTarget{operation.MAC, operation.PublicKey, operation.Fingerprint, address}
	if !p.terminalAuthorized(r.Context(), token, target) {
		if _, err := p.store.AdvanceFirmwareOperation(r.Context(), operation.ID, "verified", "uncertain", "", time.Now()); err != nil {
			firmwareFailure(w, err)
			return
		}
		failure(w, http.StatusForbidden, "firmware_unavailable")
		return
	}
	phase := "applying"
	timeout := firmwareApplyTimeout
	command := sshterminal.FirmwareCommand{Action: action, ID: operation.RemoteID, SHA256: sha, Mode: mode}
	if action == "discard" {
		phase = "discarding"
		timeout = firmwareCommandTimeout
	}
	if _, err := p.store.AdvanceFirmwareOperation(r.Context(), operation.ID, "verified", phase, "", time.Now()); err != nil {
		firmwareFailure(w, err)
		return
	}
	// Once dispatched, an explicit operation may outlive the browser
	// request. The stored state guards against a second remote command.
	_ = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(timeout + 10*time.Second))
	ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), timeout)
	defer cancel()
	reply, err := p.runFirmware(ctx, token, target, password, command)
	password = ""
	writeCtx, done := context.WithTimeout(context.WithoutCancel(r.Context()), 6*time.Second)
	defer done()
	if err != nil && firmwareNotDispatched(err) {
		if _, restore := p.store.AdvanceFirmwareOperation(writeCtx, operation.ID, phase, "verified", "", time.Now()); restore != nil {
			firmwareFailure(w, restore)
			return
		}
		firmwareFailure(w, err)
		return
	}
	if err != nil {
		p.uncertainFirmware(w, writeCtx, operation.ID, phase)
		return
	}
	if action == "discard" {
		if err := p.store.ClearFirmwareOperation(writeCtx, operation.ID, phase, "firmware_discarded", time.Now()); err != nil {
			firmwareFailure(w, err)
			return
		}
		succeed(w)
		return
	}
	if reply.Status != "accepted" || reply.ID != operation.RemoteID || !matchesFirmware(operation, reply) {
		p.uncertainFirmware(w, writeCtx, operation.ID, phase)
		return
	}
	result, err := p.store.AdvanceFirmwareOperation(writeCtx, operation.ID, phase, "accepted", "", time.Now())
	if err != nil {
		firmwareFailure(w, err)
		return
	}
	writeJSON(w, http.StatusAccepted, result)
}

func (p *panel) releaseFirmware(w http.ResponseWriter, r *http.Request, _ string, _ adminauth.Session) {
	var request struct {
		Confirm bool `json:"confirm"`
	}
	if !readJSON(w, r, &request) {
		return
	}
	if !request.Confirm {
		failure(w, http.StatusBadRequest, "firmware_confirmation_required")
		return
	}
	if !p.firmware.mu.TryLock() {
		firmwareFailure(w, registry.ErrFirmwareBusy)
		return
	}
	defer p.firmware.mu.Unlock()
	operation, err := p.requestedFirmware(r)
	if err != nil {
		firmwareFailure(w, err)
		return
	}
	now := time.Now()
	switch operation.State {
	case "accepted", "uncertain":
	case "staging", "applying", "discarding":
		// A persisted in-flight state can survive a controller interruption.
		// Even another process using this DB cannot release it while the
		// bounded remote request could still be active.
		if operation.UpdatedAt.Add(firmwareRecoveryDelay).After(now) {
			firmwareFailure(w, registry.ErrFirmwareBusy)
			return
		}
	default:
		firmwareFailure(w, registry.ErrFirmwareState)
		return
	}
	if err := p.store.ClearFirmwareOperation(r.Context(), operation.ID, operation.State, "firmware_review_confirmed", now); err != nil {
		firmwareFailure(w, err)
		return
	}
	succeed(w)
}

func (p *panel) requestedFirmware(r *http.Request) (registry.FirmwareOperation, error) {
	id := r.PathValue("id")
	if !sshterminal.ValidFirmwareID(id) {
		return registry.FirmwareOperation{}, sshterminal.ErrInvalidInput
	}
	operation, err := p.store.FirmwareOperation(r.Context())
	if err != nil {
		return registry.FirmwareOperation{}, err
	}
	if operation.ID != id {
		return registry.FirmwareOperation{}, registry.ErrNotFound
	}
	return operation, nil
}

func (p *panel) runFirmware(ctx context.Context, token string, target terminalTarget, password string, command sshterminal.FirmwareCommand) (sshterminal.FirmwareReply, error) {
	return p.firmware.run(ctx, target.address, target.fingerprint, password, command, func(ctx context.Context) bool {
		return p.terminalAuthorized(ctx, token, target)
	})
}

func (p *panel) uncertainFirmware(w http.ResponseWriter, ctx context.Context, id, from string) {
	if _, err := p.store.AdvanceFirmwareOperation(ctx, id, from, "uncertain", "", time.Now()); err != nil {
		firmwareFailure(w, err)
		return
	}
	firmwareFailure(w, sshterminal.ErrFirmwareUncertain)
}

func matchesFirmware(operation registry.FirmwareOperation, reply sshterminal.FirmwareReply) bool {
	return reply.SHA256 == operation.SHA256 && reply.Mode == operation.Mode && reply.Size == operation.Size
}

func firmwareNotDispatched(err error) bool {
	return errors.Is(err, sshterminal.ErrInvalidInput) || errors.Is(err, sshterminal.ErrFirmwareDenied) ||
		errors.Is(err, sshterminal.ErrConnection) || errors.Is(err, sshterminal.ErrAuthentication) || errors.Is(err, sshterminal.ErrHostKey)
}

func firmwareFailure(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, errFirmwareUpload), errors.Is(err, sshterminal.ErrInvalidInput):
		failure(w, http.StatusBadRequest, "invalid_firmware_request")
	case errors.Is(err, errFirmwareHash):
		failure(w, http.StatusUnprocessableEntity, "firmware_hash_mismatch")
	case errors.Is(err, errFirmwareModel):
		failure(w, http.StatusUnprocessableEntity, "firmware_model_mismatch")
	case errors.Is(err, registry.ErrFirmwareBusy):
		failure(w, http.StatusConflict, "firmware_busy")
	case errors.Is(err, registry.ErrFirmwareState):
		failure(w, http.StatusConflict, "firmware_changed")
	case errors.Is(err, sshterminal.ErrFirmwareUnsupported):
		failure(w, http.StatusBadGateway, "firmware_unavailable")
	case errors.Is(err, sshterminal.ErrFirmwareDenied), errors.Is(err, sshterminal.ErrConnection),
		errors.Is(err, sshterminal.ErrAuthentication), errors.Is(err, sshterminal.ErrHostKey):
		failure(w, http.StatusBadGateway, "firmware_command_denied")
	case errors.Is(err, sshterminal.ErrFirmwareUncertain):
		failure(w, http.StatusBadGateway, "firmware_result_uncertain")
	default:
		storeFailure(w, err)
	}
}
