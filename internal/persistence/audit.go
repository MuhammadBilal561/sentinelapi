package persistence

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/MuhammadBilal561/sentinelapi/internal/audit"
)

// AppendContext appends one audit event in a serialized PostgreSQL
// transaction.
func (s *Store) AppendContext(ctx context.Context, ev audit.Event) (audit.Record, error) {
	if !s.Available() {
		return audit.Record{}, audit.ErrUnavailable
	}
	var record audit.Record
	err := s.withTx(ctx, func(ctx context.Context, tx *sql.Tx) error {
		rec, err := appendAuditTx(ctx, tx, ev)
		if err != nil {
			return err
		}
		record = rec
		return nil
	})
	if err != nil {
		if errors.Is(err, audit.ErrInvalidEvent) {
			return audit.Record{}, err
		}
		return audit.Record{}, audit.ErrUnavailable
	}
	return record, nil
}

func appendAuditTx(ctx context.Context, tx *sql.Tx, ev audit.Event) (audit.Record, error) {
	if err := ev.Validate(); err != nil {
		return audit.Record{}, err
	}
	if err := (audit.Record{FormatVersion: audit.FormatV2, Event: ev}).ValidateMetadata(); err != nil {
		return audit.Record{}, err
	}
	var headSequence int64
	var headHash string
	var headVersion int64
	err := tx.QueryRowContext(ctx,
		`SELECT sequence, hash, format_version FROM public.audit_chain_head WHERE id = 1 FOR UPDATE`,
	).Scan(&headSequence, &headHash, &headVersion)
	if errors.Is(err, sql.ErrNoRows) {
		return audit.Record{}, ErrUnavailable
	}
	if err != nil {
		return audit.Record{}, ErrUnavailable
	}
	if headSequence < 0 || !audit.ValidActionFingerprint(headHash) || headVersion < 2 || headVersion > 3 {
		return audit.Record{}, ErrUnavailable
	}

	var latestSequence int64
	var latestHash string
	var latestVersion int64
	err = tx.QueryRowContext(ctx,
		`SELECT sequence, hash, format_version FROM public.audit_events ORDER BY sequence DESC LIMIT 1`,
	).Scan(&latestSequence, &latestHash, &latestVersion)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		if headSequence != 0 || headHash != audit.GenesisHash || headVersion != int64(audit.FormatV2) {
			return audit.Record{}, ErrUnavailable
		}
	case err != nil:
		return audit.Record{}, ErrUnavailable
	default:
		if latestSequence != headSequence || latestHash != headHash || latestVersion != headVersion {
			return audit.Record{}, ErrUnavailable
		}
	}

	var at time.Time
	if err := tx.QueryRowContext(ctx, `SELECT clock_timestamp()`).Scan(&at); err != nil || at.IsZero() {
		return audit.Record{}, ErrUnavailable
	}
	record := audit.Record{
		Sequence:      uint64(headSequence) + 1,
		FormatVersion: audit.FormatV2,
		At:            at.UTC(),
		Event:         ev,
		PreviousHash:  headHash,
	}
	record.Hash, err = audit.HashRecord(record)
	if err != nil {
		return audit.Record{}, ErrUnavailable
	}
	if _, err := tx.ExecContext(ctx,
		`INSERT INTO public.audit_events
		 (sequence, at, type, approval_id, agent_id, tool_name, action_fingerprint,
		  reviewer_id, reason_code, previous_hash, hash, format_version, tenant_id)
		 VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13)`,
		int64(record.Sequence), record.At, string(record.Event.Type), record.Event.ApprovalID,
		record.Event.AgentID, record.Event.ToolName, record.Event.ActionFingerprint,
		record.Event.ReviewerID, string(record.Event.ReasonCode), record.PreviousHash, record.Hash,
		int64(record.FormatVersion), nil,
	); err != nil {
		return audit.Record{}, ErrUnavailable
	}
	result, err := tx.ExecContext(ctx,
		`UPDATE public.audit_chain_head
		 SET sequence = $1, hash = $2, format_version = GREATEST(format_version, $3),
		     updated_at = clock_timestamp()
		 WHERE id = 1`, int64(record.Sequence), record.Hash, int64(record.FormatVersion))
	if err != nil {
		return audit.Record{}, ErrUnavailable
	}
	affected, err := result.RowsAffected()
	if err != nil || affected != 1 {
		return audit.Record{}, ErrUnavailable
	}
	return record, nil
}

// SnapshotContext reads the complete durable audit chain in sequence order.
func (s *Store) SnapshotContext(ctx context.Context) (records []audit.Record, err error) {
	if !s.Available() {
		return nil, audit.ErrUnavailable
	}
	opCtx, cancel, err := s.operationContext(ctx)
	if err != nil {
		return nil, audit.ErrUnavailable
	}
	defer cancel()
	rows, err := s.db.QueryContext(opCtx,
		`SELECT `+auditEventColumns+`
		 FROM public.audit_events ORDER BY sequence`)
	if err != nil {
		return nil, audit.ErrUnavailable
	}
	defer func() {
		if closeErr := rows.Close(); closeErr != nil && err == nil {
			records = nil
			err = audit.ErrUnavailable
		}
	}()
	records = make([]audit.Record, 0)
	for rows.Next() {
		record, err := scanAuditRecord(rows)
		if err != nil {
			return nil, audit.ErrUnavailable
		}
		records = append(records, record)
	}
	if err := rows.Err(); err != nil {
		return nil, audit.ErrUnavailable
	}
	return records, nil
}

// HeadContext returns the newest durable audit record.
func (s *Store) HeadContext(ctx context.Context) (audit.Record, bool, error) {
	if !s.Available() {
		return audit.Record{}, false, audit.ErrUnavailable
	}
	opCtx, cancel, err := s.operationContext(ctx)
	if err != nil {
		return audit.Record{}, false, audit.ErrUnavailable
	}
	defer cancel()
	var sequence int64
	var hash string
	var headVersion int64
	err = s.db.QueryRowContext(opCtx,
		`SELECT sequence, hash, format_version FROM public.audit_chain_head WHERE id = 1`).Scan(&sequence, &hash, &headVersion)
	if err != nil {
		return audit.Record{}, false, audit.ErrUnavailable
	}
	if sequence == 0 {
		if hash != audit.GenesisHash || headVersion != int64(audit.FormatV2) {
			return audit.Record{}, false, audit.ErrTampered
		}
		return audit.Record{}, false, nil
	}
	if sequence < 0 {
		return audit.Record{}, false, audit.ErrUnavailable
	}
	record, err := scanAuditRecord(s.db.QueryRowContext(opCtx,
		`SELECT `+auditEventColumns+` FROM public.audit_events WHERE sequence = $1`, sequence))
	if err != nil {
		return audit.Record{}, false, audit.ErrUnavailable
	}
	if int64(record.FormatVersion) != headVersion {
		return audit.Record{}, false, audit.ErrTampered
	}
	record.Hash = hash
	return record, true, nil
}

// LenContext returns the durable record count.
func (s *Store) LenContext(ctx context.Context) (int, error) {
	if !s.Available() {
		return 0, audit.ErrUnavailable
	}
	opCtx, cancel, err := s.operationContext(ctx)
	if err != nil {
		return 0, audit.ErrUnavailable
	}
	defer cancel()
	var sequence int64
	if err := s.db.QueryRowContext(opCtx,
		`SELECT sequence FROM public.audit_chain_head WHERE id = 1`).Scan(&sequence); err != nil {
		return 0, audit.ErrUnavailable
	}
	if sequence < 0 || uint64(sequence) > uint64(^uint(0)>>1) {
		return 0, audit.ErrUnavailable
	}
	return int(sequence), nil
}

// VerifyContext verifies the complete durable chain against the chain head.
const auditEventColumns = `sequence, format_version, at, type, approval_id, agent_id, tool_name,
	tenant_id, action_fingerprint, reviewer_id, reason_code, previous_hash, hash`

func scanAuditRecord(row scanner) (audit.Record, error) {
	var sequence int64
	var version int64
	var at time.Time
	var eventType, approvalID, agentID, toolName, fingerprint, reviewerID, reason, previous, hash string
	var tenant sql.NullString
	if err := row.Scan(&sequence, &version, &at, &eventType, &approvalID, &agentID, &toolName,
		&tenant, &fingerprint, &reviewerID, &reason, &previous, &hash); err != nil {
		return audit.Record{}, err
	}
	if sequence <= 0 || version < 0 || version > int64(^uint16(0)) {
		return audit.Record{}, ErrUnavailable
	}
	record := audit.Record{
		Sequence:      uint64(sequence),
		FormatVersion: audit.FormatVersion(version),
		At:            at.UTC(),
		Event: audit.Event{
			Type: audit.EventType(eventType), ApprovalID: approvalID, AgentID: agentID,
			ToolName: toolName, ActionFingerprint: fingerprint, ReviewerID: reviewerID,
			ReasonCode: audit.ReasonCode(reason),
		},
		PreviousHash: previous,
		Hash:         hash,
	}
	if tenant.Valid {
		record.Event.TenantID = tenant.String
	}
	if err := record.ValidateMetadata(); err != nil {
		return audit.Record{}, ErrUnavailable
	}
	return record, nil
}

// VerifyContext streams the complete durable chain through the incremental
// verifier and compares it with the singleton head in one repeatable-read
// snapshot.
// VerifyContext checks the complete durable chain using the runtime query
// timeout.
func (s *Store) VerifyContext(ctx context.Context) error {
	_, err := s.verifyContext(ctx, true)
	return err
}

// verifyStartupContext uses the caller's startup deadline directly. It must not
// reapply the shorter runtime query timeout.
func (s *Store) verifyStartupContext(ctx context.Context) (uint64, error) {
	return s.verifyContext(ctx, false)
}

func (s *Store) verifyContext(ctx context.Context, runtimeTimeout bool) (verified uint64, err error) {
	if !s.Available() {
		return 0, audit.ErrUnavailable
	}
	var opCtx context.Context
	if runtimeTimeout {
		var cancel context.CancelFunc
		opCtx, cancel, err = s.operationContext(ctx)
		if err != nil {
			return 0, audit.ErrUnavailable
		}
		defer cancel()
	} else {
		if ctx == nil {
			return 0, audit.ErrUnavailable
		}
		if err := ctx.Err(); err != nil {
			return 0, audit.ErrUnavailable
		}
		opCtx = ctx
	}
	tx, err := s.db.BeginTx(opCtx, &sql.TxOptions{Isolation: sql.LevelRepeatableRead, ReadOnly: true})
	if err != nil {
		return 0, audit.ErrUnavailable
	}
	defer func() { _ = tx.Rollback() }()

	rows, err := tx.QueryContext(opCtx,
		`SELECT `+auditEventColumns+`
		 FROM public.audit_events ORDER BY sequence`)
	if err != nil {
		return 0, audit.ErrUnavailable
	}
	defer rows.Close()
	verifier := audit.NewVerifier()
	var lastFormat audit.FormatVersion
	for rows.Next() {
		record, err := scanAuditRecord(rows)
		if err != nil {
			return 0, audit.ErrUnavailable
		}
		if err := verifier.Add(record); err != nil {
			return 0, fmt.Errorf("%w: persisted chain", audit.ErrTampered)
		}
		lastFormat = record.FormatVersion
	}
	if err := rows.Err(); err != nil {
		return 0, audit.ErrUnavailable
	}
	if err := rows.Close(); err != nil {
		return 0, audit.ErrUnavailable
	}
	if err := verifier.Finish(); err != nil {
		return 0, fmt.Errorf("%w: persisted chain", audit.ErrTampered)
	}

	var headRows int
	if err := tx.QueryRowContext(opCtx, `SELECT count(*) FROM public.audit_chain_head`).Scan(&headRows); err != nil {
		return 0, audit.ErrUnavailable
	}
	if headRows != 1 {
		return 0, fmt.Errorf("%w: chain head is not a singleton", audit.ErrTampered)
	}
	var headSequence int64
	var headHash string
	var headVersion int64
	if err := tx.QueryRowContext(opCtx,
		`SELECT sequence, hash, format_version FROM public.audit_chain_head WHERE id = 1`).Scan(&headSequence, &headHash, &headVersion); err != nil {
		return 0, audit.ErrUnavailable
	}
	if headSequence < 0 {
		return 0, audit.ErrUnavailable
	}
	finalSequence, finalHash, ok := verifier.Head()
	if !ok {
		if headSequence != 0 || headHash != audit.GenesisHash || headVersion != int64(audit.FormatV2) {
			return 0, fmt.Errorf("%w: empty chain has an invalid head", audit.ErrTampered)
		}
		return 0, nil
	}
	if headSequence != int64(finalSequence) || headHash != finalHash || headVersion != int64(lastFormat) {
		return 0, fmt.Errorf("%w: chain head mismatch", audit.ErrTampered)
	}
	return finalSequence, nil
}
