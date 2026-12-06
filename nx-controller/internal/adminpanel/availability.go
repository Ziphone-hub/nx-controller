package adminpanel

import (
	"context"
	"errors"
	"net/http"
	"net/netip"
	"os/exec"
	"sync"
	"time"

	"nx-controller/internal/adminauth"
	"nx-controller/internal/registry"
	"nx-controller/internal/regprotocol"
	"nx-controller/internal/wgconfig"
)

// WireGuardProbe checks the registered service address through the service
// interface, without retaining results or initiating anything by itself.
func WireGuardProbe(ctx context.Context, address netip.Addr) string {
	if !wgconfig.IsClientAddress(address) {
		return "unknown"
	}
	probeContext, cancel := context.WithTimeout(ctx, 1500*time.Millisecond)
	defer cancel()
	err := exec.CommandContext(probeContext, "ping", "-4", "-n", "-c", "1", "-w", "1", "-I", wgconfig.Interface, address.String()).Run()
	switch {
	case err == nil:
		return "online"
	case ctx.Err() != nil:
		return "unknown"
	case probeContext.Err() != nil:
		return "offline"
	default:
		var exit *exec.ExitError
		if errors.As(err, &exit) && exit.ExitCode() == 1 {
			return "offline"
		}
		return "unknown"
	}
}

type checkTarget struct {
	mac     string
	address netip.Addr
}

func (p *panel) availability(w http.ResponseWriter, r *http.Request, token string, _ adminauth.Session) {
	var request struct {
		MACs []string `json:"macs"`
	}
	if !readJSON(w, r, &request) {
		return
	}
	if len(request.MACs) > 500 {
		failure(w, http.StatusBadRequest, "invalid_request")
		return
	}
	status := make(map[string]string, len(request.MACs))
	for _, value := range request.MACs {
		mac, err := regprotocol.CanonicalMAC(value)
		if err != nil {
			failure(w, http.StatusBadRequest, "invalid_request")
			return
		}
		status[mac] = "unknown"
	}
	if p.probe != nil && len(status) > 0 {
		select {
		case p.probeSlot <- struct{}{}:
			defer func() { <-p.probeSlot }()
		default:
			failure(w, http.StatusTooManyRequests, "probe_busy")
			return
		}
		devices, err := p.store.ListDevices(r.Context(), registry.DeviceListOptions{Page: 1, PageSize: 500})
		if err != nil {
			storeFailure(w, err)
			return
		}
		var targets []checkTarget
		for _, device := range devices.Devices {
			address, err := netip.ParseAddr(device.Address)
			if _, selected := status[device.MAC]; selected && err == nil && wgconfig.IsClientAddress(address) {
				targets = append(targets, checkTarget{device.MAC, address})
			}
		}
		p.checkAvailability(r.Context(), targets, status)
		if _, err := p.auth.Session(r.Context(), token); err != nil {
			authFailure(w, err)
			return
		}
	}
	writeJSON(w, http.StatusOK, struct {
		Status map[string]string `json:"status"`
	}{status})
}

func (p *panel) checkAvailability(ctx context.Context, targets []checkTarget, status map[string]string) {
	var workers sync.WaitGroup
	type result struct {
		mac   string
		value string
	}
	queue := make(chan checkTarget, len(targets))
	results := make(chan result, len(targets))
	for _, target := range targets {
		queue <- target
	}
	close(queue)
	for range min(len(targets), 16) {
		workers.Go(func() {
			for target := range queue {
				if ctx.Err() != nil {
					return
				}
				results <- result{target.mac, p.probe(ctx, target.address)}
			}
		})
	}
	workers.Wait()
	close(results)
	for checked := range results {
		if checked.value == "online" || checked.value == "offline" {
			status[checked.mac] = checked.value
		}
	}
}
