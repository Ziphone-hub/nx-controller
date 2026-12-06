package main

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"strings"
	"time"

	"nx-controller/internal/registration"
	"nx-controller/internal/registry"
	"nx-controller/internal/regprotocol"
)

func runRegistration(ctx context.Context, args []string, in io.Reader, out io.Writer) error {
	command := args[0]
	flags := flag.NewFlagSet(command, flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	path := flags.String("database", "", "existing registry database")
	var listen, cert, key, requestID string
	switch command {
	case "serve-registration":
		flags.StringVar(&listen, "listen", "", "HTTPS listen address")
		flags.StringVar(&cert, "tls-cert", "", "PEM certificate chain")
		flags.StringVar(&key, "tls-key", "", "PEM private key")
	case "approve-registration":
		flags.StringVar(&requestID, "request", "", "pending request ID")
	}
	if err := flags.Parse(args[1:]); err != nil {
		return err
	}
	if *path == "" || flags.NArg() != 0 {
		return errors.New("supply exactly one database with -database PATH")
	}
	if command == "serve-registration" && (listen == "" || cert == "" || key == "") {
		return errors.New("supply -listen, -tls-cert and -tls-key")
	}
	if command == "approve-registration" && requestID == "" {
		return errors.New("supply -request ID")
	}
	info, err := os.Lstat(*path)
	if err != nil {
		return fmt.Errorf("open existing registry: %w", err)
	}
	if !info.Mode().IsRegular() {
		return errors.New("registry must be a regular file")
	}
	openCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
	store, err := registry.Open(openCtx, *path)
	cancel()
	if err != nil {
		return err
	}
	defer store.Close()
	switch command {
	case "set-registration-token":
		value, err := io.ReadAll(io.LimitReader(in, 65))
		if err != nil {
			return errors.New("read registration token from stdin")
		}
		defer clear(value)
		secret, err := regprotocol.DecodeSecret(strings.TrimSuffix(strings.TrimSuffix(string(value), "\n"), "\r"))
		if err != nil || secret == ([32]byte{}) {
			return errors.New("provide a random 32-byte base64url token on stdin")
		}
		defer clear(secret[:])
		if err := store.SetRegistrationToken(ctx, sha256.Sum256(secret[:])); err != nil {
			return err
		}
		return json.NewEncoder(out).Encode(map[string]string{"status": "updated"})
	case "serve-registration":
		return serveRegistration(ctx, store, listen, cert, key)
	case "pending-registrations":
		result, err := store.PendingRegistrations(ctx, time.Now())
		if err != nil {
			return err
		}
		return json.NewEncoder(out).Encode(result)
	case "approve-registration":
		result, err := store.ApproveRegistration(ctx, requestID, time.Now())
		if err != nil {
			return err
		}
		return json.NewEncoder(out).Encode(result)
	}
	return usage
}

func serveRegistration(ctx context.Context, store *registry.Store, listen, cert, key string) error {
	srv := &http.Server{
		Addr: listen, Handler: registration.New(store),
		ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 10 * time.Second,
		WriteTimeout: 15 * time.Second, IdleTimeout: 30 * time.Second,
		MaxHeaderBytes: 4096, TLSConfig: &tls.Config{MinVersion: tls.VersionTLS12},
		ErrorLog: log.New(io.Discard, "", 0),
	}
	done := make(chan error, 1)
	go func() { done <- srv.ListenAndServeTLS(cert, key) }()
	select {
	case err := <-done:
		return err
	case <-ctx.Done():
		shutdown, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := srv.Shutdown(shutdown); err != nil {
			_ = srv.Close()
			return err
		}
		return nil
	}
}
