package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"regexp"
	"time"

	"nx-controller/internal/regprotocol"
)

type registrationAPI struct {
	origin *url.URL
	client *http.Client
}

type responseError struct {
	status               int
	registrationNotFound bool
}

func (failure *responseError) Error() string {
	return fmt.Sprintf("controller returned HTTP %d", failure.status)
}

func newAPI(origin, caFile string) (*registrationAPI, error) {
	endpoint, err := url.Parse(origin)
	if err != nil || endpoint.Scheme != "https" || endpoint.Hostname() == "" || endpoint.User != nil ||
		(endpoint.Path != "" && endpoint.Path != "/") || endpoint.RawPath != "" || endpoint.ForceQuery ||
		endpoint.RawQuery != "" || endpoint.Fragment != "" || endpoint.Opaque != "" {
		return nil, errors.New("use an HTTPS controller origin without credentials, path, query or fragment")
	}

	tlsConfig := &tls.Config{MinVersion: tls.VersionTLS12}
	if caFile != "" {
		certificates, err := os.ReadFile(caFile)
		if err != nil {
			return nil, fmt.Errorf("read controller CA file: %w", err)
		}
		tlsConfig.RootCAs = x509.NewCertPool()
		if !tlsConfig.RootCAs.AppendCertsFromPEM(certificates) {
			return nil, errors.New("controller CA file contains no trusted certificates")
		}
	}
	client := &http.Client{
		Transport: &http.Transport{
			DialContext:            (&net.Dialer{Timeout: 4 * time.Second}).DialContext,
			TLSClientConfig:        tlsConfig,
			TLSHandshakeTimeout:    5 * time.Second,
			ResponseHeaderTimeout:  5 * time.Second,
			MaxResponseHeaderBytes: 16 * 1024,
			IdleConnTimeout:        10 * time.Second,
			ForceAttemptHTTP2:      true,
		},
		Timeout:       8 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	return &registrationAPI{origin: endpoint, client: client}, nil
}

func (a *registrationAPI) call(ctx context.Context, method, path, token string, payload, dest any) error {
	var body io.Reader
	if payload != nil {
		data, err := json.Marshal(payload)
		if err != nil {
			return errors.New("could not encode registration request")
		}
		body = bytes.NewReader(data)
	}
	endpoint := *a.origin
	endpoint.Path = path
	request, err := http.NewRequestWithContext(ctx, method, endpoint.String(), body)
	if err != nil {
		return errors.New("could not create registration request")
	}
	request.Header.Set("Accept", "application/json")
	if token != "" {
		request.Header.Set("Authorization", "Bearer "+token)
	}
	if body != nil {
		request.Header.Set("Content-Type", "application/json")
	}
	response, err := a.client.Do(request)
	if err != nil {
		var invalidCert *tls.CertificateVerificationError
		var timeout net.Error
		switch {
		case errors.As(err, &invalidCert):
			return errors.New("controller TLS certificate or hostname validation failed")
		case errors.As(err, &timeout) && timeout.Timeout():
			return errors.New("controller HTTPS request timed out")
		default:
			return errors.New("controller HTTPS connection failed")
		}
	}
	defer response.Body.Close()
	if response.StatusCode >= 300 && response.StatusCode < 400 {
		return errors.New("controller redirect refused")
	}
	if response.StatusCode != http.StatusOK && response.StatusCode != http.StatusAccepted {
		failure := &responseError{status: response.StatusCode}
		if (path == regprotocol.StatusPath || path == regprotocol.DiscoveryStatusPath) && response.StatusCode == http.StatusNotFound {
			mediaType, _, mediaErr := mime.ParseMediaType(response.Header.Get("Content-Type"))
			if mediaErr == nil && mediaType == "application/json" {
				var message regprotocol.Failure
				data, readErr := io.ReadAll(io.LimitReader(response.Body, 4097))
				failure.registrationNotFound = readErr == nil && len(data) <= 4096 &&
					json.Unmarshal(data, &message) == nil && message.Error == "registration_not_found"
			}
		}
		return failure
	}
	mediaType, _, err := mime.ParseMediaType(response.Header.Get("Content-Type"))
	if err != nil || mediaType != "application/json" {
		return errors.New("controller did not return JSON")
	}
	const maxSize = 4096
	data, err := io.ReadAll(io.LimitReader(response.Body, maxSize+1))
	if err != nil {
		return errors.New("could not read controller reply")
	}
	if len(data) > maxSize || json.Unmarshal(data, dest) != nil {
		return errors.New("invalid controller reply")
	}
	return nil
}

var requestID = regexp.MustCompile(`^[a-f0-9]{32}$`)

func validateResult(result regprotocol.Result, expectedCode string) error {
	switch result.Status {
	case "registered":
		address, err := netip.ParseAddr(result.Address)
		if err == nil && address.Is4() && result.RequestID == "" && result.ExpiresAt == nil && result.DiscoveryCode == "" {
			return nil
		}
	case "pending":
		if result.Address == "" && requestID.MatchString(result.RequestID) && result.ExpiresAt != nil && !result.ExpiresAt.IsZero() &&
			result.DiscoveryCode == expectedCode {
			return nil
		}
	}
	return errors.New("invalid registration status")
}
