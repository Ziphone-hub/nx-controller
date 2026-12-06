package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"io"
	"time"

	"nx-controller/internal/registry"
)

func runWireGuardJob(ctx context.Context, args []string, in io.Reader, out io.Writer) error {
	flags := flag.NewFlagSet("wireguard-job", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	path := flags.String("database", "", "existing registry database")
	enqueue := flags.Bool("enqueue", false, "enqueue a WireGuard job from JSON on stdin")
	get := flags.String("get", "", "read a queued job by ID")
	cancelJob := flags.String("cancel", "", "cancel a job's pending targets")
	if err := flags.Parse(args); err != nil {
		return err
	}
	actions := 0
	for _, present := range []bool{*enqueue, *get != "", *cancelJob != ""} {
		if present {
			actions++
		}
	}
	if *path == "" || flags.NArg() != 0 || actions != 1 {
		return errors.New("supply -database PATH and exactly one of -enqueue, -get ID or -cancel ID")
	}

	var request registry.WireGuardJobRequest
	if *enqueue {
		const maxJobJSON = 128 * 1024
		data, err := io.ReadAll(io.LimitReader(in, maxJobJSON+1))
		if err != nil {
			return errors.New("read WireGuard job from stdin")
		}
		if len(data) > maxJobJSON {
			return errors.New("WireGuard job JSON is too large")
		}
		decoder := json.NewDecoder(bytes.NewReader(data))
		decoder.DisallowUnknownFields()
		if err := decoder.Decode(&request); err != nil || decoder.Decode(new(any)) != io.EOF {
			return errors.New("provide one WireGuard job JSON object on stdin")
		}
	}
	store, err := openExistingRegistry(ctx, *path)
	if err != nil {
		return err
	}
	defer store.Close()
	var job registry.WireGuardJob
	switch {
	case *enqueue:
		job, err = store.EnqueueWireGuardJob(ctx, request, time.Now())
	case *get != "":
		job, err = store.GetWireGuardJob(ctx, *get)
	default:
		job, err = store.CancelWireGuardJob(ctx, *cancelJob)
	}
	if err != nil {
		return err
	}
	return json.NewEncoder(out).Encode(job)
}
