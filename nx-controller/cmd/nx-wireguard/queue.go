package main

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"io"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"time"

	"nx-controller/internal/jobclient"
	"nx-controller/internal/regprotocol"
	"nx-controller/internal/wgconfig"
	"nx-controller/internal/wgupdate"
)

const (
	queueRuntime = "/var/run/nx-wireguard"
	queueHelper  = "/usr/libexec/nx-wireguard-openwrt"
	// Leave time for the minute-based recovery after a process group is killed.
	queueRecoveryReserve = 75 * time.Second
)

func hasServiceLock(lock *os.File) bool {
	fileInfo, err := lock.Stat()
	stateDir, dirErr := os.Stat(queueRuntime)
	return err == nil && dirErr == nil && stateDir.IsDir() && os.SameFile(fileInfo, stateDir) &&
		checkQueueLock(lock) == nil
}

// The worker is invoked by NX-Agent while the OpenWrt service lock is held.
func runQueue(ctx context.Context, flags *flag.FlagSet, args []string, out io.Writer) error {
	path := flags.String("plan", "", "existing persistent client plan")
	keyPath := flags.String("key-file", "", "WireGuard private-key file")
	caPath := flags.String("ca-file", "", "PEM CA for the private job API")
	mac := flags.String("mac", "", "registered device MAC")
	public := flags.String("public-key", "", "registered device WireGuard public key")
	address := flags.String("address", "", "registered device service IPv4")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if flags.NArg() != 0 || !filepath.IsAbs(*path) || *keyPath == "" || *caPath == "" ||
		*mac == "" || *public == "" || *address == "" {
		return usage
	}
	lock := os.NewFile(3, "service-lock")
	if lock == nil {
		return errors.New("WireGuard queue requires the OpenWrt service lock")
	}
	defer lock.Close()
	if !hasServiceLock(lock) {
		return errors.New("WireGuard queue requires the OpenWrt service lock")
	}
	plan, err := readPlan(*path)
	if err != nil {
		return err
	}
	source, err := netip.ParseAddr(*address)
	if err != nil || plan.Role != wgconfig.Client || plan.Address != netip.PrefixFrom(source, 32).String() ||
		!wgconfig.IsJobPort(plan.JobPort) {
		return errors.New("client plan does not match the queue registration")
	}
	keyBytes, err := readPrivateKey(*keyPath)
	if err != nil {
		return err
	}
	private, err := regprotocol.ParsePrivateKey(string(keyBytes))
	clear(keyBytes)
	if err != nil || base64.StdEncoding.EncodeToString(private.PublicKey().Bytes()) != *public {
		return errors.New("WireGuard key does not match the queue registration")
	}
	ca, err := readQueueCA(*caPath)
	if err != nil {
		return err
	}
	client, err := jobclient.New(source, plan.JobPort, ca, *mac, private)
	if err != nil {
		return err
	}
	defer client.Close()
	runner := queueRunner{
		journal: wgupdate.Journal{PlanPath: *path, StatePath: *path + ".job.json"},
		api:     client,
		mac:     *mac,
		public:  *public,
		runtime: queueRuntime,
		apply: func(ctx context.Context, planPath string) error {
			process := exec.CommandContext(ctx, queueHelper, "job-plan", planPath)
			process.ExtraFiles = []*os.File{lock}
			// Let the helper unwind its own transition after cancellation.
			process.Cancel = func() error { return process.Process.Signal(os.Interrupt) }
			process.WaitDelay = 20 * time.Second
			if err := process.Run(); err != nil {
				return errors.New("could not load the service WireGuard plan")
			}
			return nil
		},
	}
	status, err := runner.tick(ctx, plan)
	if err != nil {
		return err
	}
	return json.NewEncoder(out).Encode(map[string]string{"status": status})
}

func readQueueCA(path string) ([]byte, error) {
	info, err := os.Stat(path)
	const limit = 1024 * 1024
	if err != nil || !info.Mode().IsRegular() || info.Size() > limit {
		return nil, errors.New("the WireGuard job CA must be a regular PEM file")
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, errors.New("could not open the WireGuard job CA")
	}
	defer f.Close()
	opened, err := f.Stat()
	if err != nil || !opened.Mode().IsRegular() || !os.SameFile(info, opened) {
		return nil, errors.New("the WireGuard job CA must be a regular PEM file")
	}
	ca, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil || len(ca) > limit {
		return nil, errors.New("could not read the WireGuard job CA")
	}
	return ca, nil
}

type queueAPI interface {
	Claim(context.Context) (jobclient.Delivery, error)
	Permit(context.Context, string, string) error
	Final(context.Context, string, string, bool) error
}

type queueRunner struct {
	journal     wgupdate.Journal
	api         queueAPI
	mac, public string
	runtime     string
	apply       func(context.Context, string) error
}

func (r queueRunner) tick(ctx context.Context, plan wgconfig.Plan) (string, error) {
	record, err := r.journal.Read()
	if err == nil {
		if record.Job.MAC != r.mac || record.Job.PublicKey != r.public {
			return "", errors.New("journal belongs to a different WireGuard registration")
		}
		return r.recover(ctx)
	}
	if !errors.Is(err, os.ErrNotExist) {
		return "", err
	}
	requested := time.Now()
	delivery, err := r.api.Claim(ctx)
	if errors.Is(err, jobclient.ErrNoJob) {
		return "idle", nil
	}
	if err != nil {
		return "", err
	}
	planVersion := max(1, plan.JobVersion)
	if (delivery.State == "rollback_due" && delivery.ExpectedVersion == planVersion) ||
		(delivery.State == "issued" && delivery.ExpectedVersion != planVersion) {
		// The initial reply may have been lost before this device journaled a trial.
		// A mismatched version likewise leaves the current configuration intact.
		return "rolled_back", r.api.Final(ctx, delivery.JobID, delivery.Attempt, false)
	}
	candidate, err := updateCandidate(plan, delivery)
	if err != nil {
		return "", err
	}
	// The relative lifetime comes from the authenticated controller. Subtract
	// all time spent on the initial exchange and use the local monotonic clock.
	deadline := requested.Add(time.Duration(*delivery.RemainingMS)*time.Millisecond - queueRecoveryReserve)
	if !time.Now().Before(deadline) {
		return "rolled_back", r.api.Final(ctx, delivery.JobID, delivery.Attempt, false)
	}
	task := wgupdate.Job{
		ID: delivery.JobID, Attempt: delivery.Attempt, MAC: r.mac, PublicKey: r.public,
		ExpectedVersion: delivery.ExpectedVersion, CandidateVersion: delivery.CandidateVersion,
	}
	if _, err := r.journal.Begin(task, plan, candidate); err != nil {
		return "", err
	}
	trial, stop := context.WithDeadline(ctx, deadline)
	trialErr := r.tryPlan(trial, task, candidate)
	stop()
	if trialErr != nil {
		return r.recover(context.WithoutCancel(ctx))
	}
	return r.final(ctx, task, true)
}

func updateCandidate(plan wgconfig.Plan, delivery jobclient.Delivery) (wgconfig.Plan, error) {
	version := max(1, plan.JobVersion)
	if delivery.State != "issued" || delivery.Payload == nil || delivery.RemainingMS == nil ||
		delivery.ExpectedVersion != version || delivery.CandidateVersion != version+1 {
		return wgconfig.Plan{}, errors.New("queued change does not match the current WireGuard plan version")
	}
	candidate := plan
	candidate.Peers = slices.Clone(plan.Peers)
	candidate.Peers[0].Endpoint = delivery.Payload.Endpoint
	candidate.Peers[0].PublicKey = delivery.Payload.ServerPublicKey
	candidate.JobVersion = delivery.CandidateVersion
	return candidate, candidate.Validate()
}

func (r queueRunner) tryPlan(ctx context.Context, task wgupdate.Job, candidate wgconfig.Plan) error {
	file, err := os.CreateTemp(r.runtime, "job-plan.*")
	if err != nil {
		return err
	}
	defer os.Remove(file.Name())
	err = errors.Join(json.NewEncoder(file).Encode(candidate), file.Close())
	if err != nil {
		return err
	}
	if err := r.apply(ctx, file.Name()); err != nil {
		return err
	}
	for {
		err := r.api.Permit(ctx, task.ID, task.Attempt)
		if err == nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			_, err = r.journal.Commit()
			return err
		}
		if !errors.Is(err, jobclient.ErrUnavailable) {
			return err
		}
		timer := time.NewTimer(2 * time.Second)
		select {
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()
		case <-timer.C:
		}
	}
}

func (r queueRunner) recover(ctx context.Context) (string, error) {
	state, err := r.journal.Recover()
	if err != nil {
		return "", err
	}
	restore, cancel := context.WithTimeout(ctx, 25*time.Second)
	err = r.apply(restore, r.journal.PlanPath)
	cancel()
	if err != nil {
		return "", err
	}
	return r.final(ctx, state.Job, state.Phase == wgupdate.Confirmed)
}

func (r queueRunner) final(ctx context.Context, task wgupdate.Job, confirmed bool) (string, error) {
	finish, cancel := context.WithTimeout(ctx, 14*time.Second)
	defer cancel()
	if err := r.api.Final(finish, task.ID, task.Attempt, confirmed); err != nil {
		return "", err
	}
	if err := r.journal.Clear(); err != nil {
		return "", err
	}
	if confirmed {
		return "confirmed", nil
	}
	return "rolled_back", nil
}
