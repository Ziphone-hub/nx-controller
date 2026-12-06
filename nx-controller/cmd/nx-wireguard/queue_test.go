package main

import (
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"nx-controller/internal/jobclient"
	"nx-controller/internal/wgconfig"
	"nx-controller/internal/wgupdate"
)

type testQueue struct {
	job       jobclient.Delivery
	permit    func() error
	receipt   func(bool) error
	claimed   int
	finalized int
}

func (q *testQueue) Claim(context.Context) (jobclient.Delivery, error) {
	q.claimed++
	return q.job, nil
}

func (q *testQueue) Permit(_ context.Context, id, attempt string) error {
	if id != q.job.JobID || attempt != q.job.Attempt {
		return errors.New("incorrect permit identity")
	}
	return q.permit()
}

func (q *testQueue) Final(_ context.Context, id, attempt string, committed bool) error {
	if id != q.job.JobID || attempt != q.job.Attempt {
		return errors.New("incorrect receipt identity")
	}
	q.finalized++
	return q.receipt(committed)
}

func TestQueueRollsBackWhenPermitFailsAndReplaysReceipt(t *testing.T) {
	runner, plan, queue := testJobRunner(t)
	queue.permit = func() error { return jobclient.ErrRollbackRequired }
	queue.receipt = func(committed bool) error {
		if committed {
			t.Fatal("failed trial was confirmed")
		}
		return jobclient.ErrUnavailable
	}
	var endpoints []string
	runner.apply = func(_ context.Context, path string) error {
		next, err := readPlan(path)
		if err != nil {
			return err
		}
		persisted, err := readPlan(runner.journal.PlanPath)
		if err != nil || persisted.Peers[0].Endpoint != plan.Peers[0].Endpoint {
			t.Fatalf("boot plan was replaced by a trial: %+v, %v", persisted, err)
		}
		endpoints = append(endpoints, next.Peers[0].Endpoint)
		return nil
	}
	if _, err := runner.tick(t.Context(), plan); !errors.Is(err, jobclient.ErrUnavailable) {
		t.Fatal(err)
	}
	if len(endpoints) != 2 || endpoints[0] != queue.job.Payload.Endpoint || endpoints[1] != plan.Peers[0].Endpoint {
		t.Fatalf("runtime transitions: %v", endpoints)
	}
	state, err := runner.journal.Read()
	if err != nil || state.Phase != wgupdate.RolledBack {
		t.Fatalf("rollback receipt was lost: %+v %v", state, err)
	}
	queue.receipt = func(committed bool) error {
		if committed {
			t.Fatal("rollback retry sent a commit")
		}
		return nil
	}
	result, err := runner.tick(t.Context(), plan)
	if result != "rolled_back" || err != nil || queue.claimed != 1 || queue.finalized != 2 ||
		len(endpoints) != 3 || endpoints[2] != plan.Peers[0].Endpoint {
		t.Fatalf("retry result = %s, %v, endpoints %v", result, err, endpoints)
	}
	if _, err := runner.journal.Read(); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("acknowledged journal was not cleared")
	}
}

func TestQueueCommitsOnlyAfterPermit(t *testing.T) {
	runner, plan, queue := testJobRunner(t)
	applied := false
	runner.apply = func(_ context.Context, path string) error {
		candidate, err := readPlan(path)
		if err != nil || candidate.JobVersion != 2 || candidate.Peers[0].Endpoint != queue.job.Payload.Endpoint {
			t.Fatalf("trial plan = %+v, %v", candidate, err)
		}
		applied = true
		return nil
	}
	queue.permit = func() error {
		persisted, err := readPlan(runner.journal.PlanPath)
		if !applied || err != nil || persisted.JobVersion != 0 {
			t.Fatalf("plan committed before permit: %+v %v", persisted, err)
		}
		return nil
	}
	failReceipt := true
	queue.receipt = func(committed bool) error {
		persisted, err := readPlan(runner.journal.PlanPath)
		if !committed || err != nil || persisted.JobVersion != 2 || persisted.Peers[0].Endpoint != queue.job.Payload.Endpoint {
			t.Fatalf("commit receipt before durable plan: %+v %v", persisted, err)
		}
		if failReceipt {
			return jobclient.ErrUnavailable
		}
		return nil
	}
	if _, err := runner.tick(t.Context(), plan); !errors.Is(err, jobclient.ErrUnavailable) {
		t.Fatal(err)
	}
	state, err := runner.journal.Read()
	if err != nil || state.Phase != wgupdate.Confirmed {
		t.Fatalf("the lost receipt removed the commit record: %+v %v", state, err)
	}
	failReceipt = false
	result, err := runner.tick(t.Context(), state.Candidate)
	if result != "confirmed" || err != nil || queue.claimed != 1 || queue.finalized != 2 {
		t.Fatalf("commit receipt retry = %s, %v", result, err)
	}
}

func testJobRunner(t *testing.T) (queueRunner, wgconfig.Plan, *testQueue) {
	t.Helper()
	key := func() string {
		t.Helper()
		private, err := ecdh.X25519().GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		return base64.StdEncoding.EncodeToString(private.PublicKey().Bytes())
	}
	plan, err := wgconfig.NewClient("10.250.0.2", key(), "192.0.2.2:51820")
	if err != nil {
		t.Fatal(err)
	}
	plan.JobPort = 8444
	dir := t.TempDir()
	path := filepath.Join(dir, "plan.json")
	data, _ := json.Marshal(plan)
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
	const mac = "02:00:00:00:00:01"
	remaining := int64(180000)
	queue := &testQueue{job: jobclient.Delivery{
		JobID: "test-job", Attempt: "124567890abcdef0124567890abcdef0", MAC: mac, State: "issued",
		ExpectedVersion: 1, CandidateVersion: 2, RemainingMS: &remaining,
		Payload: &jobclient.Payload{Endpoint: "192.0.2.3:51820", ServerPublicKey: key()},
	}}
	return queueRunner{
		journal: wgupdate.Journal{PlanPath: path, StatePath: path + ".job.json"},
		api:     queue, mac: mac, public: key(), runtime: dir,
	}, plan, queue
}
