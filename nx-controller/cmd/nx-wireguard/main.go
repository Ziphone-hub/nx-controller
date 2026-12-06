// nx-wireguard activates one isolated service link for a reviewed plan.
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"time"

	"nx-controller/internal/wgconfig"
)

var usage = errors.New("usage: nx-wireguard {plan-client|with-endpoint|validate|render-fw4|status|apply|restore-confirmed|remove|queue} [options]")

type planSummary struct {
	Role       string               `json:"role"`
	Address    string               `json:"address"`
	ListenPort uint16               `json:"listen_port"`
	Management *wgconfig.Management `json:"management,omitempty"`
}

func summarize(plan wgconfig.Plan) planSummary {
	return planSummary{Role: plan.Role, Address: plan.Address, ListenPort: plan.ListenPort, Management: plan.Management}
}

func run(ctx context.Context, args []string, out io.Writer) error {
	if len(args) == 0 {
		return usage
	}
	flags := flag.NewFlagSet(args[0], flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	switch args[0] {
	case "plan-client":
		address := flags.String("address", "", "assigned IPv4 address from registration")
		serverKey := flags.String("server-key", "", "verified controller WireGuard public key")
		endpoint := flags.String("endpoint", "", "underlay IPv4 address and UDP port")
		management := flags.Bool("allow-management", false, "allow controller-initiated SSH and HTTPS over the tunnel")
		jobPort := flags.Uint("job-port", 0, "private controller HTTPS port for WireGuard jobs")
		jobVersion := flags.Int("job-version", 0, "committed device configuration version")
		if err := flags.Parse(args[1:]); err != nil {
			return err
		}
		if flags.NArg() != 0 || *jobPort > 65535 {
			return usage
		}
		plan, err := wgconfig.NewClient(*address, *serverKey, *endpoint)
		if err != nil {
			return err
		}
		if *management {
			plan.Management = &wgconfig.Management{}
		}
		plan.JobPort, plan.JobVersion = uint16(*jobPort), *jobVersion
		if err := plan.Validate(); err != nil {
			return err
		}
		return json.NewEncoder(out).Encode(plan)
	case "with-endpoint":
		path := flags.String("plan", "", "path to the confirmed client WireGuard plan")
		endpoint := flags.String("endpoint", "", "alternate underlay IPv4 address and UDP port")
		if err := flags.Parse(args[1:]); err != nil {
			return err
		}
		if *path == "" || *endpoint == "" || flags.NArg() != 0 {
			return usage
		}
		plan, err := readPlan(*path)
		if err != nil {
			return err
		}
		if plan.Role != wgconfig.Client || plan.Peers[0].Endpoint == *endpoint {
			return errors.New("the alternate endpoint requires a different endpoint on a client plan")
		}
		plan.Peers[0].Endpoint = *endpoint
		if err := plan.Validate(); err != nil {
			return err
		}
		return json.NewEncoder(out).Encode(plan)
	case "validate":
		return validate(flags, args[1:], out)
	case "render-fw4":
		path := flags.String("plan", "", "path to the WireGuard plan")
		wan := flags.String("wan-if", "", "validated WAN interface for a server listener")
		if err := flags.Parse(args[1:]); err != nil {
			return err
		}
		if *path == "" || flags.NArg() != 0 {
			return usage
		}
		plan, err := readPlan(*path)
		if err != nil {
			return err
		}
		config, err := wgconfig.RenderFirewall4(plan, *wan)
		if err != nil {
			return err
		}
		_, err = out.Write(config)
		return err
	case "apply", "restore-confirmed", "remove", "status":
		return manage(ctx, flags, args, out)
	case "queue":
		return runQueue(ctx, flags, args[1:], out)
	default:
		return usage
	}
}

func validate(flags *flag.FlagSet, args []string, out io.Writer) error {
	path := flags.String("plan", "", "path to the WireGuard plan")
	keyFile := flags.String("key-file", "", "optional path to the private WireGuard key")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if *path == "" || flags.NArg() != 0 {
		return usage
	}
	plan, err := readPlan(*path)
	if err != nil {
		return err
	}
	if *keyFile != "" {
		key, err := readPrivateKey(*keyFile)
		if err != nil {
			return err
		}
		defer clear(key)
		config, err := plan.KernelConfig(string(key))
		if err != nil {
			return err
		}
		clear(config)
	}
	return json.NewEncoder(out).Encode(summarize(plan))
}

func manage(ctx context.Context, flags *flag.FlagSet, args []string, out io.Writer) error {
	path := flags.String("plan", "", "path to the WireGuard plan")
	wanIf := flags.String("wan-if", "", "client WAN interface")
	wanGateway := flags.String("wan-gateway", "", "optional client WAN IPv4 gateway")
	var keyFile string
	timeout := 180 * time.Second
	configure := args[0] == "apply" || args[0] == "restore-confirmed"
	if configure {
		flags.StringVar(&keyFile, "key-file", "", "path to the private WireGuard key")
	}
	if args[0] == "apply" {
		flags.DurationVar(&timeout, "timeout", timeout, "maximum client verification time")
	}
	if err := flags.Parse(args[1:]); err != nil {
		return err
	}
	if *path == "" || flags.NArg() != 0 || (configure && keyFile == "") {
		return usage
	}
	if args[0] != "status" && (runtime.GOOS != "linux" || os.Geteuid() != 0) {
		return errors.New("run network changes as root on Linux")
	}
	if args[0] == "restore-confirmed" {
		lock := os.NewFile(3, "service-lock")
		if lock == nil {
			return errors.New("restoring a confirmed client requires the OpenWrt service lock")
		}
		defer lock.Close()
		active := filepath.Join(queueRuntime, "active")
		if !hasServiceLock(lock) || (*path != filepath.Join(active, "plan.json") &&
			*path != filepath.Join(active, "endpoint-plan.json")) || keyFile != filepath.Join(active, "private.key") {
			return errors.New("restoring a confirmed client requires the locked active OpenWrt snapshot")
		}
	}
	plan, err := readPlan(*path)
	if err != nil {
		return err
	}
	wan := wgconfig.Underlay{Interface: *wanIf, Gateway: *wanGateway}
	switch args[0] {
	case "status":
		if err := wgconfig.Status(ctx, plan, wan); err != nil {
			return err
		}
		status := struct {
			Status    string `json:"status"`
			Interface string `json:"interface"`
			planSummary
		}{Status: "active", Interface: wgconfig.Interface, planSummary: summarize(plan)}
		return json.NewEncoder(out).Encode(status)
	case "remove":
		return wgconfig.Remove(ctx, plan, wan)
	}
	key, err := readPrivateKey(keyFile)
	if err != nil {
		return err
	}
	defer clear(key)
	if args[0] == "restore-confirmed" {
		return wgconfig.RestoreConfirmedClient(ctx, plan, wan, string(key))
	}
	if err := wgconfig.Apply(ctx, plan, wan, string(key), timeout); err != nil {
		return err
	}
	return json.NewEncoder(out).Encode(map[string]string{"interface": wgconfig.Interface, "address": plan.Address, "role": plan.Role})
}

func exitCode(err error) int {
	switch {
	case err == nil:
		return 0
	case errors.Is(err, wgconfig.ErrLinkNotFound):
		return 3
	case errors.Is(err, wgconfig.ErrLinkMismatch):
		return 4
	default:
		return 1
	}
}

func readPlan(path string) (wgconfig.Plan, error) {
	var plan wgconfig.Plan
	info, err := os.Stat(path)
	if err != nil {
		return plan, err
	}
	if !info.Mode().IsRegular() {
		return plan, errors.New("WireGuard plan must be a regular file")
	}
	file, err := os.Open(path)
	if err != nil {
		return plan, err
	}
	defer file.Close()
	return wgconfig.ReadPlan(file)
}

func readPrivateKey(path string) ([]byte, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if info.Mode() != 0600 || info.Size() > 46 {
		return nil, errors.New("WireGuard private key must be a regular mode-0600 file")
	}
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	opened, err := file.Stat()
	if err != nil || opened.Mode() != 0600 || !os.SameFile(info, opened) {
		return nil, errors.New("WireGuard private key changed while opening it")
	}
	data, err := io.ReadAll(io.LimitReader(file, 47))
	if err != nil {
		return nil, err
	}
	return bytes.TrimSuffix(bytes.TrimSuffix(data, []byte("\n")), []byte("\r")), nil
}

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := run(ctx, os.Args[1:], os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, "nx-wireguard:", strings.TrimSpace(err.Error()))
		os.Exit(exitCode(err))
	}
}
