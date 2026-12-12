package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"os"
	"time"

	"nx-controller/internal/jobapi"
	"nx-controller/internal/wgconfig"
)

func runWireGuardJobServer(ctx context.Context, args []string) error {
	flags := flag.NewFlagSet("serve-wireguard-jobs", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	path := flags.String("database", "", "existing registry database")
	listen := flags.String("listen", "", "service WireGuard HTTPS IP:PORT")
	certPath := flags.String("tls-cert", "", "PEM certificate chain")
	keyPath := flags.String("tls-key", "", "PEM private key")
	luciCA := flags.String("luci-ca-file", "/etc/nx-controller/ca.pem", "optional public LuCI issuing CA")
	luciKey := flags.String("luci-ca-key", "/etc/nx-controller/ca.key", "optional private LuCI issuing key")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if flags.NArg() != 0 || *path == "" || *listen == "" || *certPath == "" || *keyPath == "" {
		return errors.New("supply -database, -listen, -tls-cert and -tls-key")
	}
	serviceIP := netip.MustParsePrefix(wgconfig.ServerAddress).Addr()
	bind, err := netip.ParseAddrPort(*listen)
	if err != nil || bind.Addr() != serviceIP || !wgconfig.IsJobPort(bind.Port()) {
		return fmt.Errorf("job HTTPS must listen on %s and a dedicated non-management port", serviceIP)
	}
	tlsPair, err := tls.LoadX509KeyPair(*certPath, *keyPath)
	if err != nil {
		return fmt.Errorf("load job HTTPS certificate: %w", err)
	}
	leaf := tlsPair.Leaf
	if leaf == nil {
		leaf, err = x509.ParseCertificate(tlsPair.Certificate[0])
		if err != nil {
			return err
		}
	}
	now := time.Now()
	if leaf.VerifyHostname(serviceIP.String()) != nil || now.Before(leaf.NotBefore) || now.After(leaf.NotAfter) {
		return fmt.Errorf("job HTTPS certificate must be valid for %s", serviceIP)
	}
	luciIssuer := loadLocalLuCIIssuer(*luciCA, *luciKey, now)
	openCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	store, err := openExistingRegistry(openCtx, *path)
	if err != nil {
		return err
	}
	defer store.Close()
	cancel()
	config := net.ListenConfig{Control: bindJobInterface}
	listener, err := config.Listen(ctx, "tcp4", bind.String())
	if err != nil {
		return fmt.Errorf("bind job HTTPS to %s on %s: %w", bind, wgconfig.Interface, err)
	}
	defer listener.Close()
	server := &http.Server{
		Handler: jobapi.New(store, luciIssuer), ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 10 * time.Second,
		WriteTimeout: 10 * time.Second, IdleTimeout: 30 * time.Second, MaxHeaderBytes: 4096,
		TLSConfig: &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{tlsPair}},
		ErrorLog:  log.New(io.Discard, "", 0),
	}
	defer server.Close()
	finished := make(chan error, 1)
	go func() { finished <- server.ServeTLS(listener, "", "") }()
	select {
	case err := <-finished:
		return err
	case <-ctx.Done():
		shutdown, stop := context.WithTimeout(context.Background(), 5*time.Second)
		defer stop()
		return server.Shutdown(shutdown)
	}
}

func loadLocalLuCIIssuer(certPath, keyPath string, now time.Time) *jobapi.LuCIIssuer {
	info, err := os.Lstat(certPath)
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0o022 != 0 || !privateFile(keyPath) {
		return nil
	}
	pair, err := tls.LoadX509KeyPair(certPath, keyPath)
	if err != nil {
		return nil
	}
	issuer, _ := jobapi.NewLuCIIssuer(pair, now)
	return issuer
}
