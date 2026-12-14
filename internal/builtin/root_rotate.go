package builtin

import (
	"context"
	"errors"
	"fmt"

	"github.com/entire-vc/evc-keep/internal/builtin/sealer"
	"github.com/jackc/pgx/v5/pgxpool"
)

// RootRotateResult summarizes a completed root-key rotation without exposing
// key bytes, paths, or secret metadata.
type RootRotateResult struct {
	Orgs      int
	Rewrapped int
}

// PurgeOrgKEKs destroys unused retired secret KEKs for org under its exclusive
// sealer advisory lock, reporting all sealer events to onEvent.
func PurgeOrgKEKs(ctx context.Context, pool *pgxpool.Pool, org, actor string, onEvent func(KeyEvent)) (int, error) {
	if pool == nil || org == "" || actor == "" {
		return 0, errors.New("builtin: purge keks: invalid arguments")
	}
	st := newStore(pool)
	s := sealer.New(nil, eventSink(onEvent), st)
	n, err := s.Purge(ctx, org, actor, st)
	return n, scrubDB("purge keks", err)
}

// RotateRootKey atomically rewraps every active, retired, and PKI KEK record
// per organization from (oldFile, oldID) to (newFile, newID) inside a single
// transaction under each organization's exclusive advisory lock. If orgFilter
// is empty, every organization present in keep_kek is rotated.
func RotateRootKey(ctx context.Context, pool *pgxpool.Pool, oldFile, oldID, newFile, newID, orgFilter string) (RootRotateResult, error) {
	if pool == nil {
		return RootRotateResult{}, errors.New("builtin: rotate root key: database unavailable")
	}
	if oldFile == "" || oldID == "" {
		return RootRotateResult{}, errors.New("builtin: rotate root key: existing root key file and id are required")
	}
	if newFile == "" || newID == "" {
		return RootRotateResult{}, errors.New("builtin: rotate root key: new root key file and id are required")
	}
	if newID == oldID {
		return RootRotateResult{}, errors.New("builtin: rotate root key: new root key id must differ from current root key id")
	}
	oldRoot, err := OpenTransferRoot(oldFile, oldID)
	if err != nil {
		return RootRotateResult{}, errors.New("builtin: rotate root key: cannot open current root key")
	}
	newRoot, err := OpenTransferRoot(newFile, newID)
	if err != nil {
		return RootRotateResult{}, errors.New("builtin: rotate root key: cannot open new root key")
	}

	orgs, err := targetKEKOrgs(ctx, pool, orgFilter)
	if err != nil {
		return RootRotateResult{}, scrubDB("rotate root key", err)
	}

	st := newStore(pool)
	var totalRewrapped int
	for _, org := range orgs {
		n, err := rotateOrgKEKs(ctx, st, org, oldRoot.k, newRoot.k)
		if err != nil {
			return RootRotateResult{}, err
		}
		totalRewrapped += n
	}
	return RootRotateResult{Orgs: len(orgs), Rewrapped: totalRewrapped}, nil
}

func targetKEKOrgs(ctx context.Context, pool *pgxpool.Pool, orgFilter string) ([]string, error) {
	if orgFilter != "" {
		var exists bool
		if err := pool.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM organizations WHERE id = $1)`, orgFilter).Scan(&exists); err != nil {
			return nil, err
		}
		if !exists {
			return nil, errors.New("organization not found")
		}
		return []string{orgFilter}, nil
	}
	rows, err := pool.Query(ctx, `SELECT DISTINCT org_id FROM keep_kek ORDER BY org_id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var orgs []string
	for rows.Next() {
		var org string
		if err := rows.Scan(&org); err != nil {
			return nil, err
		}
		orgs = append(orgs, org)
	}
	return orgs, rows.Err()
}

func rotateOrgKEKs(ctx context.Context, st *store, org string, oldRoot, newRoot sealer.RootKey) (int, error) {
	locked, release, err := st.Lock(ctx, org, true)
	if err != nil {
		return 0, scrubDB("rotate root key lock", err)
	}
	defer func() { _ = release(ctx) }()

	ls, ok := locked.(*store)
	if !ok {
		return 0, errors.New("builtin: rotate root key: unexpected lock store")
	}
	conn, ok := ls.db.(*pgxpool.Conn)
	if !ok {
		return 0, errors.New("builtin: rotate root key: missing lock connection")
	}

	tx, err := conn.Begin(ctx)
	if err != nil {
		return 0, scrubDB("rotate root key begin", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()

	rows, err := tx.Query(ctx,
		`SELECT `+kekColumns+` FROM keep_kek WHERE org_id = $1 ORDER BY id FOR UPDATE`,
		org,
	)
	if err != nil {
		return 0, scrubDB("rotate root key select", err)
	}
	var records []sealer.KEKRecord
	for rows.Next() {
		rec, scanErr := scanKEK(rows)
		if scanErr != nil {
			rows.Close()
			return 0, scrubDB("rotate root key scan", scanErr)
		}
		records = append(records, rec)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return 0, scrubDB("rotate root key rows", err)
	}

	rewrapped := make([]sealer.KEKRecord, 0, len(records))
	for _, rec := range records {
		out, err := sealer.RewrapKEK(org, rec, oldRoot, newRoot)
		clear(rec.Wrapped)
		if err != nil {
			for _, prev := range rewrapped {
				clear(prev.Wrapped)
			}
			return 0, fmt.Errorf("builtin: rotate root key: %w", err)
		}
		rewrapped = append(rewrapped, out)
	}

	for _, out := range rewrapped {
		_, err := tx.Exec(ctx,
			`UPDATE keep_kek SET root_key_id = $3, wrapped = $4 WHERE org_id = $1 AND id = $2`,
			org, out.ID, out.RootKeyID, out.Wrapped,
		)
		clear(out.Wrapped)
		if err != nil {
			return 0, scrubDB("rotate root key update", err)
		}
	}

	if err := tx.Commit(ctx); err != nil {
		return 0, scrubDB("rotate root key commit", err)
	}
	return len(rewrapped), nil
}
