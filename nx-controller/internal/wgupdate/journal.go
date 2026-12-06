// Package wgupdate journals a client WireGuard plan change across power loss.
package wgupdate

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"nx-controller/internal/jobapi/protocol"
	"nx-controller/internal/regprotocol"
	"nx-controller/internal/wgconfig"
)

type Phase string

const (
	Trial      Phase = "trial"
	Permit     Phase = "permit"
	Confirmed  Phase = "confirmed"
	RolledBack Phase = "rolled_back"
)

var (
	ErrPendingJob   = errors.New("another WireGuard job is already journaled")
	ErrPlanConflict = errors.New("the persisted WireGuard plan differs from the job journal")
)

type Job struct {
	ID               string `json:"id"`
	Attempt          string `json:"attempt"`
	MAC              string `json:"mac"`
	PublicKey        string `json:"public_key"`
	ExpectedVersion  int    `json:"expected_version"`
	CandidateVersion int    `json:"candidate_version"`
}

type State struct {
	Job       Job           `json:"job"`
	Previous  wgconfig.Plan `json:"previous"`
	Candidate wgconfig.Plan `json:"candidate"`
	Phase     Phase         `json:"phase"`
}

// Journal preserves the persisted boot plan during a trial. The caller must
// serialize journal and plan writes with the WireGuard service lock.
type Journal struct {
	PlanPath  string
	StatePath string
}

const maxJournalBytes = 32 * 1024

// Begin durably records the trial before the caller changes any runtime state.
func (j Journal) Begin(job Job, previous, candidate wgconfig.Plan) (State, error) {
	next := State{Job: job, Previous: previous, Candidate: candidate, Phase: Trial}
	if err := next.validate(); err != nil {
		return State{}, err
	}
	existing, err := j.Read()
	if err == nil {
		if existing.Job != job || !samePlan(existing.Previous, previous) || !samePlan(existing.Candidate, candidate) {
			return State{}, ErrPendingJob
		}
		plan, _, err := j.readPlan()
		if err != nil {
			return State{}, err
		}
		if _, err := existing.recoverPhase(plan); err != nil {
			return State{}, err
		}
		if err := syncPath(j.StatePath); err != nil {
			return State{}, err
		}
		return existing, nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return State{}, err
	}
	plan, _, err := j.readPlan()
	if err != nil {
		return State{}, err
	}
	if !samePlan(plan, previous) {
		return State{}, ErrPlanConflict
	}
	return j.writeState(next)
}

// Read returns the durable record, or an error matching os.ErrNotExist if absent.
func (j Journal) Read() (State, error) {
	var state State
	if !filepath.IsAbs(j.PlanPath) || !filepath.IsAbs(j.StatePath) || filepath.Clean(j.PlanPath) == filepath.Clean(j.StatePath) {
		return state, errors.New("journal and plan need distinct absolute paths")
	}
	if _, err := readJSON(j.StatePath, &state, true); err != nil {
		return State{}, err
	}
	if err := state.validate(); err != nil {
		return State{}, fmt.Errorf("invalid WireGuard journal: %w", err)
	}
	return state, nil
}

// Commit saves the candidate after the caller receives a valid permit. Recovery
// uses the on-disk boot plan to decide whether an interrupted commit took place.
func (j Journal) Commit() (State, error) {
	state, err := j.Read()
	if err != nil {
		return State{}, err
	}
	if state.Phase == RolledBack {
		return State{}, errors.New("cannot commit a rolled back WireGuard job")
	}
	plan, mode, err := j.readPlan()
	if err != nil {
		return State{}, err
	}
	if _, err := state.recoverPhase(plan); err != nil {
		return State{}, err
	}
	if state.Phase == Confirmed {
		return state, syncPath(j.StatePath)
	}
	if state.Phase == Trial {
		state.Phase = Permit
		if _, err := j.writeState(state); err != nil {
			return State{}, err
		}
	}
	if !samePlan(plan, state.Candidate) {
		if err := replaceJSON(j.PlanPath, state.Candidate, mode); err != nil {
			return State{}, err
		}
	} else if err := syncPath(j.PlanPath); err != nil {
		return State{}, err
	}
	state.Phase = Confirmed
	return j.writeState(state)
}

// Recover settles the journal without replacing the boot plan. A trial never
// changed that plan. A permit intent may have been interrupted during its change.
func (j Journal) Recover() (State, error) {
	state, err := j.Read()
	if err != nil {
		return State{}, err
	}
	plan, _, err := j.readPlan()
	if err != nil {
		return State{}, err
	}
	phase, err := state.recoverPhase(plan)
	if err != nil {
		return State{}, err
	}
	if phase == state.Phase {
		return state, syncPath(j.StatePath)
	}
	if err := syncPath(j.PlanPath); err != nil {
		return State{}, err
	}
	state.Phase = phase
	return j.writeState(state)
}

// Clear removes only a settled record, normally after its receipt is accepted.
func (j Journal) Clear() error {
	state, err := j.Read()
	if errors.Is(err, os.ErrNotExist) {
		err = syncFile(filepath.Dir(j.StatePath))
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	if err != nil {
		return err
	}
	if state.Phase != Confirmed && state.Phase != RolledBack {
		return errors.New("cannot clear an unsettled WireGuard job")
	}
	if _, err := j.Recover(); err != nil {
		return err
	}
	if err := os.Remove(j.StatePath); err != nil {
		return err
	}
	return syncFile(filepath.Dir(j.StatePath))
}

func (state State) validate() error {
	switch state.Phase {
	case Trial, Permit, Confirmed, RolledBack:
	default:
		return errors.New("invalid WireGuard job phase")
	}
	job := state.Job
	request := protocol.ChallengeRequest{MAC: job.MAC, PublicKey: job.PublicKey,
		Operation: protocol.Permit, JobID: job.ID, Attempt: job.Attempt}
	key, err := regprotocol.ParsePublicKey(job.PublicKey)
	if !request.Valid() || err != nil || bytes.Equal(key.Bytes(), make([]byte, 32)) ||
		job.ExpectedVersion < 1 || job.CandidateVersion <= job.ExpectedVersion || job.CandidateVersion != job.ExpectedVersion+1 {
		return errors.New("invalid WireGuard job identity or versions")
	}
	if state.Previous.Role != wgconfig.Client || state.Candidate.Role != wgconfig.Client {
		return errors.New("WireGuard job requires two client plans")
	}
	if err := state.Previous.Validate(); err != nil {
		return err
	}
	if err := state.Candidate.Validate(); err != nil {
		return err
	}
	previousVersion := state.Previous.JobVersion
	if previousVersion == 0 {
		previousVersion = 1
	}
	if previousVersion != job.ExpectedVersion || state.Candidate.JobVersion != job.CandidateVersion {
		return errors.New("wireGuard plan versions do not match the job")
	}
	if state.Previous.Peers[0].PublicKey == job.PublicKey || state.Candidate.Peers[0].PublicKey == job.PublicKey {
		return errors.New("WireGuard job cannot use the local key as the server key")
	}
	expected := state.Previous
	expected.JobVersion = job.CandidateVersion
	peer := state.Previous.Peers[0]
	peer.PublicKey, peer.Endpoint = state.Candidate.Peers[0].PublicKey, state.Candidate.Peers[0].Endpoint
	expected.Peers = []wgconfig.Peer{peer}
	if !samePlan(expected, state.Candidate) {
		return errors.New("WireGuard job can change only the server endpoint, public key and plan version")
	}
	return nil
}

func (state State) recoverPhase(plan wgconfig.Plan) (Phase, error) {
	if state.Phase != Trial && state.Phase != RolledBack && samePlan(plan, state.Candidate) {
		return Confirmed, nil
	}
	if state.Phase != Confirmed && samePlan(plan, state.Previous) {
		return RolledBack, nil
	}
	return "", ErrPlanConflict
}

func (j Journal) readPlan() (wgconfig.Plan, os.FileMode, error) {
	var plan wgconfig.Plan
	mode, err := readJSON(j.PlanPath, &plan, false)
	if err != nil {
		return wgconfig.Plan{}, 0, err
	}
	return plan, mode, plan.Validate()
}

func (j Journal) writeState(state State) (State, error) {
	if err := replaceJSON(j.StatePath, state, 0o600); err != nil {
		return State{}, err
	}
	return state, nil
}
