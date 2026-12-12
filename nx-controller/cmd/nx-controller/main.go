package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"syscall"
	"time"

	"nx-controller/internal/registry"
)

var usage = errors.New("usage: nx-controller {init|check|set-registration-token|serve-registration|pending-registrations|approve-registration|issue-enrollment|discovery-profile|enrollment-certificate|serve-enrollment|serve-enrollment-peers|wireguard-plan|wireguard-job|serve-wireguard-jobs|serve-wireguard-management|set-device-blocked|set-admin-password|serve-admin|setup-phone-wireguard|backup-key|backup|backup-verify|restore|standby-import} [options]")

func run(ctx context.Context, args []string, in io.Reader, out io.Writer) error {
	if len(args) == 0 {
		return usage
	}
	switch args[0] {
	case "set-registration-token", "serve-registration", "serve-enrollment", "pending-registrations", "approve-registration":
		return runRegistration(ctx, args, in, out)
	case "issue-enrollment":
		return runIssueEnrollment(ctx, args[1:], out)
	case "discovery-profile":
		return runDiscoveryProfile(args[1:], out)
	case "enrollment-certificate":
		return runEnrollmentCertificate(args[1:], out)
	case "serve-enrollment-peers":
		return runEnrollmentPeers(ctx, args[1:], out)
	case "set-admin-password", "serve-admin":
		return runAdmin(ctx, args, in, out)
	case "setup-phone-wireguard":
		return runPhoneSetup(ctx, args[1:])
	case "init", "check":
		return runDatabase(ctx, args, out)
	case "wireguard-plan":
		return runWireGuardPlan(ctx, args[1:], out)
	case "wireguard-job":
		return runWireGuardJob(ctx, args[1:], in, out)
	case "serve-wireguard-jobs":
		return runWireGuardJobServer(ctx, args[1:])
	case "serve-wireguard-management":
		return runWireGuardManagement(ctx, args[1:], out)
	case "set-device-blocked":
		return runSetDeviceBlocked(ctx, args[1:], out)
	case "backup-key", "backup", "backup-verify", "restore", "restore-phone-network", "standby-import":
		return runBackup(ctx, args, out)
	default:
		return usage
	}
}

func runDatabase(ctx context.Context, args []string, out io.Writer) error {

	flags := flag.NewFlagSet(args[0], flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	path := flags.String("database", "", "path to the controller database")
	if err := flags.Parse(args[1:]); err != nil {
		return err
	}
	if *path == "" || flags.NArg() != 0 {
		return errors.New("supply exactly one database with -database PATH")
	}
	if args[0] == "check" {
		info, err := os.Lstat(*path)
		if err != nil {
			return fmt.Errorf("open existing registry: %w", err)
		}
		if !info.Mode().IsRegular() {
			return errors.New("registry must be a regular file")
		}
	}

	store, err := registry.Open(ctx, *path)
	if err != nil {
		return err
	}
	defer store.Close()
	if err := store.Check(ctx); err != nil {
		return err
	}
	count, err := store.Count(ctx)
	if err != nil {
		return err
	}
	return json.NewEncoder(out).Encode(struct {
		Integrity string `json:"integrity"`
		Devices   int    `json:"devices"`
	}{Integrity: "ok", Devices: count})
}

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	args := os.Args[1:]
	if len(args) == 0 || (args[0] != "serve-registration" && args[0] != "serve-admin" &&
		args[0] != "serve-enrollment" && args[0] != "serve-enrollment-peers" &&
		args[0] != "serve-wireguard-jobs" && args[0] != "serve-wireguard-management") {
		var cancel context.CancelFunc
		timeout := 30 * time.Second
		if len(args) > 0 && (args[0] == "backup" || args[0] == "backup-verify" || args[0] == "restore" || args[0] == "standby-import") {
			timeout = 5 * time.Minute
		}
		ctx, cancel = context.WithTimeout(ctx, timeout)
		defer cancel()
	}
	if err := run(ctx, args, os.Stdin, os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, "nx-controller:", err)
		os.Exit(1)
	}
}
