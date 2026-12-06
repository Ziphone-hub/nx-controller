package adminpanel

import (
	"encoding/csv"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
	"unicode"

	"nx-controller/internal/adminauth"
	"nx-controller/internal/registry"
)

func filters(r *http.Request) (registry.DeviceListOptions, error) {
	query, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil {
		return registry.DeviceListOptions{}, err
	}
	options := registry.DeviceListOptions{
		Query: query.Get("q"), State: query.Get("state"), Sort: query.Get("sort"), Direction: query.Get("direction"),
	}
	if len(options.Query) > 800 {
		return options, registry.ErrInvalidListOptions
	}
	if value := query.Get("group"); value != "" {
		id, err := strconv.ParseInt(value, 10, 64)
		if err != nil || id < 0 {
			return options, registry.ErrInvalidListOptions
		}
		options.GroupID = &id
	}
	for parameter, target := range map[string]*int{"page": &options.Page, "page_size": &options.PageSize} {
		if value := query.Get(parameter); value != "" {
			number, err := strconv.Atoi(value)
			if err != nil || number < 1 {
				return options, registry.ErrInvalidListOptions
			}
			*target = number
		}
	}
	return options, nil
}

func (p *panel) devices(w http.ResponseWriter, r *http.Request, _ string, _ adminauth.Session) {
	options, err := filters(r)
	if err != nil {
		failure(w, http.StatusBadRequest, "invalid_filter")
		return
	}
	result, err := p.store.ListDevices(r.Context(), options)
	if err != nil {
		storeFailure(w, err)
		return
	}
	writeJSON(w, http.StatusOK, result)
}

func (p *panel) devicesCSV(w http.ResponseWriter, r *http.Request, _ string, _ adminauth.Session) {
	options, err := filters(r)
	if err != nil {
		failure(w, http.StatusBadRequest, "invalid_filter")
		return
	}
	options.Page, options.PageSize = 1, 500
	result, err := p.store.ListDevices(r.Context(), options)
	if err != nil {
		storeFailure(w, err)
		return
	}
	w.Header().Set("Content-Type", "text/csv; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="nx-devices.csv"`)
	_, _ = w.Write([]byte{0xef, 0xbb, 0xbf})
	csvWriter := csv.NewWriter(w)
	csvWriter.UseCRLF = true
	_ = csvWriter.Write([]string{"mac", "name", "group", "vpn_address", "blocked", "updated_at"})
	for _, device := range result.Devices {
		_ = csvWriter.Write([]string{
			device.MAC, spreadsheetText(device.Name), spreadsheetText(device.GroupName),
			device.Address, strconv.FormatBool(device.Blocked), device.UpdatedAt.Format(time.RFC3339),
		})
	}
	csvWriter.Flush()
}

func spreadsheetText(value string) string {
	text := strings.TrimLeftFunc(value, func(r rune) bool {
		return unicode.IsSpace(r) || unicode.IsControl(r) || unicode.Is(unicode.Cf, r)
	})
	for _, first := range text {
		if strings.ContainsRune("=+-@＝＋－＠", first) {
			return "'" + value
		}
		break
	}
	return value
}

type nameRequest struct {
	Name string `json:"name"`
}

func (p *panel) renameDevice(w http.ResponseWriter, r *http.Request, _ string, _ adminauth.Session) {
	var request nameRequest
	if !readJSON(w, r, &request) {
		return
	}
	if err := p.store.RenameDevice(r.Context(), r.PathValue("mac"), request.Name); err != nil {
		storeFailure(w, err)
		return
	}
	succeed(w)
}

func (p *panel) setDeviceGroup(w http.ResponseWriter, r *http.Request, _ string, _ adminauth.Session) {
	var request struct {
		GroupID json.RawMessage `json:"group_id"`
	}
	if !readJSON(w, r, &request) {
		return
	}
	var groupID *int64
	if json.Unmarshal(request.GroupID, &groupID) != nil || (groupID != nil && *groupID <= 0) {
		failure(w, http.StatusBadRequest, "invalid_group")
		return
	}
	if err := p.store.SetDeviceGroup(r.Context(), r.PathValue("mac"), groupID); err != nil {
		storeFailure(w, err)
		return
	}
	succeed(w)
}

func (p *panel) groups(w http.ResponseWriter, r *http.Request, _ string, _ adminauth.Session) {
	groups, err := p.store.ListGroups(r.Context())
	if err != nil {
		storeFailure(w, err)
		return
	}
	writeJSON(w, http.StatusOK, groups)
}

func (p *panel) createGroup(w http.ResponseWriter, r *http.Request, _ string, _ adminauth.Session) {
	var request nameRequest
	if !readJSON(w, r, &request) {
		return
	}
	group, err := p.store.CreateGroup(r.Context(), request.Name)
	if err != nil {
		storeFailure(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, group)
}

func (p *panel) renameGroup(w http.ResponseWriter, r *http.Request, _ string, _ adminauth.Session) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id < 1 {
		failure(w, http.StatusBadRequest, "invalid_group")
		return
	}
	var request nameRequest
	if !readJSON(w, r, &request) {
		return
	}
	group, err := p.store.RenameGroup(r.Context(), id, request.Name)
	if err != nil {
		storeFailure(w, err)
		return
	}
	writeJSON(w, http.StatusOK, group)
}

func (p *panel) deleteGroup(w http.ResponseWriter, r *http.Request, _ string, _ adminauth.Session) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id < 1 {
		failure(w, http.StatusBadRequest, "invalid_group")
		return
	}
	if err := p.store.DeleteGroup(r.Context(), id); err != nil {
		storeFailure(w, err)
		return
	}
	succeed(w)
}

func (p *panel) registrations(w http.ResponseWriter, r *http.Request, _ string, _ adminauth.Session) {
	registrations, err := p.store.PendingRegistrations(r.Context(), time.Now())
	if err != nil {
		storeFailure(w, err)
		return
	}
	writeJSON(w, http.StatusOK, registrations)
}

func (p *panel) approve(w http.ResponseWriter, r *http.Request, _ string, _ adminauth.Session) {
	if _, err := p.store.ApproveRegistration(r.Context(), r.PathValue("id"), time.Now()); err != nil {
		storeFailure(w, err)
		return
	}
	succeed(w)
}

func storeFailure(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, registry.ErrInvalidListOptions), errors.Is(err, registry.ErrInvalidMAC), errors.Is(err, registry.ErrInvalidName):
		failure(w, http.StatusBadRequest, "invalid_request")
	case errors.Is(err, registry.ErrNotFound):
		failure(w, http.StatusNotFound, "not_found")
	case errors.Is(err, registry.ErrNameInUse):
		failure(w, http.StatusConflict, "name_in_use")
	case errors.Is(err, registry.ErrKeyInUse):
		failure(w, http.StatusConflict, "key_in_use")
	default:
		failure(w, http.StatusInternalServerError, "internal_error")
	}
}
