package wgupdate

import (
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"nx-controller/internal/wgconfig"
)

func testJournal(t *testing.T, noOpEndpoint bool) (Journal, Job, wgconfig.Plan, wgconfig.Plan) {
	t.Helper()
	key := func() string {
		t.Helper()
		private, err := ecdh.X25519().GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		return base64.StdEncoding.EncodeToString(private.PublicKey().Bytes())
	}
	job := Job{ID: "job-test", Attempt: "00000000000000000000000000000001", MAC: "02:00:00:00:00:01",
		PublicKey: key(), ExpectedVersion: 1, CandidateVersion: 2}
	server := key()
	previous, err := wgconfig.NewClient("10.250.0.2", server, "192.0.2.1:51820")
	if err != nil {
		t.Fatal(err)
	}
	endpoint := "192.0.2.2:51820"
	if noOpEndpoint {
		endpoint = previous.Peers[0].Endpoint
	}
	candidate, err := wgconfig.NewClient("10.250.0.2", server, endpoint)
	if err != nil {
		t.Fatal(err)
	}
	candidate.JobVersion = job.CandidateVersion
	dir := t.TempDir()
	journal := Journal{PlanPath: filepath.Join(dir, "plan.json"), StatePath: filepath.Join(dir, "journal.json")}
	if err := replaceJSON(journal.PlanPath, previous, 0o640); err != nil {
		t.Fatal(err)
	}
	return journal, job, previous, candidate
}

func TestRecoverTrialAndInterruptedCommit(t *testing.T) {
	for _, step := range []struct {
		name        string
		permit      bool
		planWritten bool
		want        Phase
	}{
		{name: "trial without permit", want: RolledBack},
		{name: "permit saved before plan replacement", permit: true, want: RolledBack},
		{name: "plan saved before final journal", permit: true, planWritten: true, want: Confirmed},
		{name: "unexpected candidate with no permit", planWritten: true},
	} {
		t.Run(step.name, func(t *testing.T) {
			journal, job, previous, candidate := testJournal(t, false)
			state, err := journal.Begin(job, previous, candidate)
			if err != nil || state.Phase != Trial {
				t.Fatalf("Begin returned %+v, %v", state, err)
			}
			if err := journal.Clear(); err == nil {
				t.Fatal("Clear accepted a trial")
			}
			if step.permit {
				state.Phase = Permit
				if _, err := journal.writeState(state); err != nil {
					t.Fatal(err)
				}
			}
			if step.planWritten {
				if err := replaceJSON(journal.PlanPath, candidate, 0o640); err != nil {
					t.Fatal(err)
				}
			}
			result, err := journal.Recover()
			if step.want == "" {
				if !errors.Is(err, ErrPlanConflict) {
					t.Fatalf("Recover returned %+v, %v instead of conflict", result, err)
				}
				return
			}
			if err != nil || result.Phase != step.want {
				t.Fatalf("Recover returned %+v, %v, want %s", result, err, step.want)
			}
			boot, _, err := journal.readPlan()
			if err != nil {
				t.Fatal(err)
			}
			wantPlan := previous
			if step.planWritten {
				wantPlan = candidate
			}
			if !samePlan(boot, wantPlan) {
				t.Fatalf("Recover changed the boot plan: %+v", boot)
			}
			result, err = journal.Recover()
			if err != nil || result.Phase != step.want {
				t.Fatalf("replayed Recover returned %+v, %v", result, err)
			}
			if err := journal.Clear(); err != nil {
				t.Fatal(err)
			}
			if _, err := journal.Read(); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("cleared journal returned %v", err)
			}
			if err := journal.Clear(); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestCommitPersistsVersionEvenWhenEndpointIsUnchanged(t *testing.T) {
	journal, job, previous, candidate := testJournal(t, true)
	if _, err := journal.Begin(job, previous, candidate); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		state, err := journal.Commit()
		if err != nil || state.Phase != Confirmed {
			t.Fatalf("Commit returned %+v, %v", state, err)
		}
	}
	mode, err := os.Stat(journal.StatePath)
	if err != nil || mode.Mode() != 0o600 {
		t.Fatalf("journal stat returned %v, %v", mode, err)
	}
	plan, planMode, err := journal.readPlan()
	if err != nil || !samePlan(plan, candidate) || planMode != 0o640 {
		t.Fatalf("persisted plan returned %+v, %o, %v", plan, planMode, err)
	}
}

func TestJournalRefusesStaleOrUnexpectedPlans(t *testing.T) {
	journal, job, previous, candidate := testJournal(t, false)
	wrong := candidate
	wrong.JobVersion++
	if _, err := journal.Begin(job, previous, wrong); err == nil {
		t.Fatal("Begin accepted a wrong candidate version")
	}
	wrong = candidate
	wrong.Address = "10.250.0.3/32"
	if _, err := journal.Begin(job, previous, wrong); err == nil {
		t.Fatal("Begin accepted a change to the client address")
	}
	if _, err := journal.Begin(job, previous, candidate); err != nil {
		t.Fatal(err)
	}
	different := job
	different.ID = "job-other"
	if _, err := journal.Begin(different, previous, candidate); !errors.Is(err, ErrPendingJob) {
		t.Fatalf("Begin with a different job returned %v", err)
	}
	manual, err := wgconfig.NewClient("10.250.0.2", previous.Peers[0].PublicKey, "192.0.2.9:51820")
	if err != nil {
		t.Fatal(err)
	}
	if err := replaceJSON(journal.PlanPath, manual, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := journal.Commit(); !errors.Is(err, ErrPlanConflict) {
		t.Fatalf("Commit after a manual edit returned %v", err)
	}
	if _, err := journal.Recover(); !errors.Is(err, ErrPlanConflict) {
		t.Fatalf("Recover after a manual edit returned %v", err)
	}
	persisted, _, err := journal.readPlan()
	if err != nil || !samePlan(persisted, manual) {
		t.Fatalf("journal replaced the manual plan: %+v, %v", persisted, err)
	}
}
