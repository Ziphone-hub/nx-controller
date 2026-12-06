package adminpanel

import (
	"errors"
	"net/http"
	"net/url"
	"strconv"
	"time"

	"nx-controller/internal/adminauth"
	"nx-controller/internal/registry"
)

func pageWindow(r *http.Request, maxLimit int) (url.Values, int, int, bool) {
	query, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil {
		return nil, 0, 0, false
	}
	limit, offset := 25, 0
	if value := query.Get("limit"); value != "" {
		limit, err = strconv.Atoi(value)
		if err != nil || limit < 1 || limit > maxLimit {
			return nil, 0, 0, false
		}
	}
	if value := query.Get("offset"); value != "" {
		offset, err = strconv.Atoi(value)
		if err != nil || offset < 0 {
			return nil, 0, 0, false
		}
	}
	return query, limit, offset, true
}

func (p *panel) wireGuardJobs(w http.ResponseWriter, r *http.Request, _ string, _ adminauth.Session) {
	query, limit, offset, ok := pageWindow(r, 50)
	if !ok {
		failure(w, http.StatusBadRequest, "invalid_request")
		return
	}
	result, err := p.store.ListWireGuardJobs(r.Context(), query.Get("state"), limit, offset)
	if err != nil {
		storeFailure(w, err)
		return
	}
	writeJSON(w, http.StatusOK, result)
}

func (p *panel) wireGuardJob(w http.ResponseWriter, r *http.Request, _ string, _ adminauth.Session) {
	job, err := p.store.GetWireGuardJob(r.Context(), r.PathValue("id"))
	if err != nil {
		jobFailure(w, err)
		return
	}
	writeJSON(w, http.StatusOK, job)
}

func (p *panel) enqueueWireGuardJob(w http.ResponseWriter, r *http.Request, _ string, _ adminauth.Session) {
	var request registry.WireGuardJobRequest
	if !readJSONLimit(w, r, &request, 64*1024) {
		return
	}
	job, err := p.store.EnqueueWireGuardJob(r.Context(), request, time.Now())
	if err != nil {
		jobFailure(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, job)
}

func (p *panel) cancelWireGuardJob(w http.ResponseWriter, r *http.Request, _ string, _ adminauth.Session) {
	var request struct{}
	if !readJSON(w, r, &request) {
		return
	}
	job, err := p.store.CancelWireGuardJob(r.Context(), r.PathValue("id"))
	if err != nil {
		jobFailure(w, err)
		return
	}
	writeJSON(w, http.StatusOK, job)
}

func jobFailure(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, registry.ErrInvalidWireGuardJob):
		failure(w, http.StatusBadRequest, "invalid_request")
	case errors.Is(err, registry.ErrWireGuardJobVersion):
		failure(w, http.StatusConflict, "config_version_stale")
	case errors.Is(err, registry.ErrWireGuardJobIDConflict):
		failure(w, http.StatusConflict, "job_id_conflict")
	default:
		storeFailure(w, err)
	}
}

func (p *panel) bulkDevices(w http.ResponseWriter, r *http.Request, _ string, _ adminauth.Session) {
	var request struct {
		Operation     string   `json:"operation"`
		MACs          []string `json:"macs"`
		ConfirmDelete bool     `json:"confirm_delete"`
	}
	if !readJSON(w, r, &request) {
		return
	}
	if request.Operation == "delete" && !request.ConfirmDelete {
		failure(w, http.StatusBadRequest, "delete_confirmation_required")
		return
	}
	count, err := p.store.BulkManageDevices(r.Context(), request.Operation, request.MACs, time.Now())
	if errors.Is(err, registry.ErrInvalidBulkOperation) {
		failure(w, http.StatusBadRequest, "invalid_request")
		return
	}
	if err != nil {
		storeFailure(w, err)
		return
	}
	writeJSON(w, http.StatusOK, struct {
		Updated               int  `json:"updated"`
		WireGuardPlanRequired bool `json:"wireguard_plan_required"`
	}{count, true})
}

func (p *panel) auditTrail(w http.ResponseWriter, r *http.Request, _ string, _ adminauth.Session) {
	_, limit, offset, ok := pageWindow(r, 100)
	if !ok {
		failure(w, http.StatusBadRequest, "invalid_request")
		return
	}
	result, err := p.store.ListAdminAudit(r.Context(), limit, offset, time.Now())
	if err != nil {
		storeFailure(w, err)
		return
	}
	writeJSON(w, http.StatusOK, result)
}
