package adminpanel

import (
	"net/http"
	"net/netip"

	"nx-controller/internal/adminauth"
	"nx-controller/internal/wgconfig"
)

func (p *panel) management(w http.ResponseWriter, r *http.Request, _ string, _ adminauth.Session) {
	device, err := p.store.DeviceByMAC(r.Context(), r.PathValue("mac"))
	if err != nil {
		storeFailure(w, err)
		return
	}
	if device.Blocked {
		failure(w, http.StatusForbidden, "management_blocked")
		return
	}
	address, err := netip.ParseAddr(device.Address)
	if err != nil || !wgconfig.IsClientAddress(address) {
		failure(w, http.StatusServiceUnavailable, "unavailable")
		return
	}
	_, terminal := p.terminal.target(device)
	_, luci := p.luci.panelPort(r)
	writeJSON(w, http.StatusOK, struct {
		Address   string `json:"address"`
		Terminal  bool   `json:"terminal,omitempty"`
		LuCIProxy bool   `json:"luci_proxy,omitempty"`
		Firmware  bool   `json:"firmware,omitempty"`
	}{address.String(), terminal, luci, terminal && p.firmware != nil})
}
