package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	"nx-controller/internal/registry"
	"nx-controller/internal/wgconfig"
)

const registryManagementInterval = 5 * time.Second

func runWireGuardManagement(ctx context.Context, args []string, out io.Writer) error {
	flags := flag.NewFlagSet("serve-wireguard-management", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	path := flags.String("database", "", "existing registry database")
	active := flags.String("active-plan", "/var/run/nx-wireguard/active/plan.json", "owned server runtime plan")
	once := flags.Bool("once", false, "renew once and report any failure")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if flags.NArg() != 0 || !filepath.IsAbs(*path) || !filepath.IsAbs(*active) {
		return errors.New("supply an absolute -database path and, optionally, an absolute -active-plan path")
	}
	baseline, err := os.Lstat(*path)
	if err != nil {
		return err
	}
	openCtx, stopOpen := context.WithTimeout(ctx, 10*time.Second)
	store, err := openExistingRegistry(openCtx, *path)
	stopOpen()
	if err != nil {
		return err
	}
	defer store.Close()
	if *once {
		return renewWireGuardManagement(ctx, store, baseline, *path, *active)
	}
	ticker := time.NewTicker(registryManagementInterval)
	defer ticker.Stop()
	var lastError string
	for {
		err := renewWireGuardManagement(ctx, store, baseline, *path, *active)
		message := ""
		if err != nil {
			message = err.Error()
			if message != lastError && ctx.Err() == nil {
				fmt.Fprintln(out, message)
			}
		}
		lastError = message
		select {
		case <-ctx.Done():
			cleanup, stop := context.WithTimeout(context.Background(), 3*time.Second)
			defer stop()
			if plan, err := readActiveManagementPlan(*active); err == nil {
				_ = wgconfig.RenewRegistryManagement(cleanup, plan, nil)
			}
			return nil
		case <-ticker.C:
		}
	}
}

func renewWireGuardManagement(ctx context.Context, store *registry.Store, baseline os.FileInfo, database, active string) error {
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	plan, err := readActiveManagementPlan(active)
	if err != nil {
		return err
	}
	registryPresent := func() bool {
		current, err := os.Lstat(database)
		return err == nil && os.SameFile(current, baseline) && current.Mode().IsRegular()
	}
	return wgconfig.RenewRegistryManagement(ctx, plan, func(ctx context.Context) ([]wgconfig.Peer, error) {
		replaced := errors.New("the registry was replaced or is unavailable; restart the management service")
		if !registryPresent() {
			return nil, replaced
		}
		peers, err := store.WireGuardPeers(ctx)
		if err != nil {
			return nil, err
		}
		if !registryPresent() {
			return nil, replaced
		}
		registered := make([]wgconfig.Peer, 0, len(peers))
		for _, peer := range peers {
			registered = append(registered, wgconfig.Peer{
				PublicKey: peer.PublicKey, AllowedIP: peer.Address + "/32", Blocked: peer.Blocked,
			})
		}
		return registered, nil
	})
}

func readActiveManagementPlan(path string) (wgconfig.Plan, error) {
	var plan wgconfig.Plan
	directory, err := os.Lstat(filepath.Dir(path))
	if err != nil {
		return plan, err
	}
	if directory.Mode() != os.ModeDir|0700 {
		return plan, errors.New("the runtime plan directory must have mode 0700")
	}
	info, err := os.Lstat(path)
	if err != nil {
		return plan, err
	}
	if info.Mode() != 0600 {
		return plan, errors.New("the runtime plan must be a regular mode-0600 file")
	}
	file, err := os.Open(path)
	if err != nil {
		return plan, err
	}
	defer file.Close()
	opened, err := file.Stat()
	if err != nil || opened.Mode() != 0600 || !os.SameFile(info, opened) {
		return plan, errors.New("the runtime plan changed while opening it")
	}
	return wgconfig.ReadPlan(file)
}
