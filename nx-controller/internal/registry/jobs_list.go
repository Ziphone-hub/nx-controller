package registry

import (
	"context"
	"database/sql"
	"time"
)

type WireGuardJobSummary struct {
	ID          string                    `json:"id"`
	Mode        WireGuardJobMode          `json:"mode"`
	CreatedAt   time.Time                 `json:"created_at"`
	TargetCount int                       `json:"target_count"`
	States      map[WireGuardJobState]int `json:"states"`
}

type WireGuardJobList struct {
	Jobs   []WireGuardJobSummary `json:"jobs"`
	Total  int                   `json:"total"`
	Limit  int                   `json:"limit"`
	Offset int                   `json:"offset"`
}

// ListWireGuardJobs returns state counts for jobs in the requested page.
// The active filter includes jobs with any unfinished target.
func (s *Store) ListWireGuardJobs(ctx context.Context, state string, limit, offset int) (WireGuardJobList, error) {
	if limit < 1 || limit > 50 || offset < 0 {
		return WireGuardJobList{}, ErrInvalidListOptions
	}
	const active = `EXISTS (
		SELECT 1 FROM wireguard_job_targets AS t WHERE t.job_id = j.id
		AND t.state IN ('pending', 'issued', 'commit_offered', 'rollback_due')
	)`
	where := ""
	switch state {
	case "", "all":
	case "active":
		where = " WHERE " + active
	case "finished":
		where = " WHERE NOT " + active
	default:
		return WireGuardJobList{}, ErrInvalidListOptions
	}
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return WireGuardJobList{}, err
	}
	defer tx.Rollback()
	list := WireGuardJobList{Jobs: []WireGuardJobSummary{}, Limit: limit, Offset: offset}
	if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM wireguard_jobs AS j`+where).Scan(&list.Total); err != nil {
		return WireGuardJobList{}, err
	}
	rows, err := tx.QueryContext(ctx, `
		WITH page AS (
			SELECT j.id, j.mode, j.created_at_ms FROM wireguard_jobs AS j`+where+`
			ORDER BY j.created_at_ms DESC, j.id DESC LIMIT ? OFFSET ?
		)
		SELECT page.id, page.mode, page.created_at_ms, t.state, count(*)
		FROM page JOIN wireguard_job_targets AS t ON t.job_id = page.id
		GROUP BY page.id, page.mode, page.created_at_ms, t.state
		ORDER BY page.created_at_ms DESC, page.id DESC, t.state`, limit, offset)
	if err != nil {
		return WireGuardJobList{}, err
	}
	defer rows.Close()
	for rows.Next() {
		var summary WireGuardJobSummary
		var at int64
		var state WireGuardJobState
		var amount int
		if err := rows.Scan(&summary.ID, &summary.Mode, &at, &state, &amount); err != nil {
			return WireGuardJobList{}, err
		}
		if len(list.Jobs) == 0 || list.Jobs[len(list.Jobs)-1].ID != summary.ID {
			summary.CreatedAt = time.UnixMilli(at).UTC()
			summary.States = make(map[WireGuardJobState]int)
			list.Jobs = append(list.Jobs, summary)
		}
		last := &list.Jobs[len(list.Jobs)-1]
		last.TargetCount += amount
		last.States[state] = amount
	}
	return list, rows.Err()
}
