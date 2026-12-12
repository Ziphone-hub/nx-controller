package adminpanel

import "github.com/skip2/go-qrcode"

func encodeWireGuardQR(profile string) ([]byte, error) {
	// Negative sizes assign a whole number of pixels to each module.
	return qrcode.Encode(profile, qrcode.Medium, -6)
}
