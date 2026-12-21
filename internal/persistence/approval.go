package persistence

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"io"
	"strings"
	"time"

	"github.com/MuhammadBilal561/sentinelapi/internal/approval"
	"github.com/MuhammadBilal561/sentinelapi/internal/audit"
	"github.com/MuhammadBilal561/sentinelapi/internal/registry"
)

const approvalColumns = `id, status, agent_id, tool_name, tool_version, tool_risk,
	tool_executor, fingerprint, binding_fingerprint, review_data, created_at, expires_at, reviewer_id, consumed_at`

const approvalSummaryColumns = `id, status, agent_id, tool_name, tool_version, tool_risk,
	tool_executor, fingerprint, binding_fingerprint, created_at, expires_at, reviewer_id, consumed_at`

type scanner interface {
	Scan(dest ...any) error
}

func scanApproval(row scanner, withReview bool) (approval.Approval, error) {
	var a approval.Approval
	var status, risk string
	var createdAt, expiresAt time.Time
	var consumedAt sql.NullTime
	var review sql.NullString
	var binding sql.NullString
	dest := []any{
		&a.ID, &status, &a.AgentID, &a.ToolName, &a.ToolVersion, &risk,
		&a.ToolExecutor, &a.Fingerprint, &binding,
	}
	if withReview {
		dest = append(dest, &review)
	}
	dest = append(dest, &createdAt, &expiresAt, &a.ReviewerID, &consumedAt)
	if err := row.Scan(dest...); err != nil {
		return approval.Approval{}, err
	}
	a.Status = approval.Status(status)
	a.ToolRisk = registry.Risk(risk)
	a.CreatedAt = createdAt.UTC()
	a.ExpiresAt = expiresAt.UTC()
	if consumedAt.Valid {
		a.ConsumedAt = consumedAt.Time.UTC()
	}
	if binding.Valid {
		a.BindingFingerprint = approval.BindingFingerprint(binding.String)
		if !a.BindingFingerprint.Valid() {
			return approval.Approval{}, ErrUnavailable
		}
	}
	if withReview && review.Valid && review.String != "" && review.String != "null" {
		decoder := json.NewDecoder(strings.NewReader(review.String))
		decoder.UseNumber()
		if err := decoder.Decode(&a.ReviewData); err != nil {
			return approval.Approval{}, ErrUnavailable
		}
		var trailing any
		if err := decoder.Decode(&trailing); err != io.EOF {
			return approval.Approval{}, ErrUnavailable
		}
	}
	return a, nil
}

func reviewParam(review map[string]any) any {
	if review == nil {
		return nil
	}
	return review
}

// Create inserts an approval and its requested event in one transaction.
func (s *Store) Create(ctx context.Context, a approval.Approval, event audit.Event) (approval.Approval, error) {
	err := s.withTx(ctx, func(ctx context.Context, tx *sql.Tx) error {
		result, err := tx.ExecContext(ctx,
			`INSERT INTO public.approval_records
			 (id, status, agent_id, tool_name, tool_version, tool_risk, tool_executor,
			  fingerprint, binding_fingerprint, review_data, created_at, expires_at, reviewer_id, consumed_at)
			 VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14)`,
			a.ID, string(a.Status), a.AgentID, a.ToolName, a.ToolVersion, string(a.ToolRisk),
			a.ToolExecutor, string(a.Fingerprint), nullableBinding(a.BindingFingerprint),
			reviewParam(a.ReviewData), a.CreatedAt, a.ExpiresAt, a.ReviewerID, nullableTime(a.ConsumedAt))
		if err != nil {
			return ErrUnavailable
		}
		affected, err := result.RowsAffected()
		if err != nil || affected != 1 {
			return ErrUnavailable
		}
		if _, err := appendAuditTx(ctx, tx, event); err != nil {
			return approvalAuditFailure()
		}
		return nil
	})
	if err != nil {
		if errors.Is(err, approval.ErrAudit) {
			return approval.Approval{}, err
		}
		return approval.Approval{}, approval.ErrUnavailable
	}
	return a, nil
}

func nullableBinding(f approval.BindingFingerprint) any {
	if f == "" {
		return nil
	}
	return string(f)
}

func nullableTime(t time.Time) any {
	if t.IsZero() {
		return nil
	}
	return t.UTC()
}

// Get returns one persisted approval with its review snapshot.
func (s *Store) Get(ctx context.Context, id string) (approval.Approval, error) {
	if !s.Available() {
		return approval.Approval{}, approval.ErrUnavailable
	}
	opCtx, cancel, err := s.operationContext(ctx)
	if err != nil {
		return approval.Approval{}, approval.ErrUnavailable
	}
	defer cancel()
	a, err := scanApproval(s.db.QueryRowContext(opCtx,
		`SELECT `+approvalColumns+` FROM public.approval_records WHERE id = $1`, id), true)
	if errors.Is(err, sql.ErrNoRows) {
		return approval.Approval{}, approval.ErrNotFound
	}
	if err != nil {
		return approval.Approval{}, approval.ErrUnavailable
	}
	return a, nil
}

// ListSummaries returns every persisted approval without review data.
func (s *Store) ListSummaries(ctx context.Context) (out []approval.Approval, err error) {
	if !s.Available() {
		return nil, approval.ErrUnavailable
	}
	opCtx, cancel, err := s.operationContext(ctx)
	if err != nil {
		return nil, approval.ErrUnavailable
	}
	defer cancel()
	rows, err := s.db.QueryContext(opCtx,
		`SELECT `+approvalSummaryColumns+` FROM public.approval_records ORDER BY id`)
	if err != nil {
		return nil, approval.ErrUnavailable
	}
	defer func() {
		if closeErr := rows.Close(); closeErr != nil && err == nil {
			out = nil
			err = approval.ErrUnavailable
		}
	}()
	out = make([]approval.Approval, 0)
	for rows.Next() {
		a, err := scanApproval(rows, false)
		if err != nil {
			return nil, approval.ErrUnavailable
		}
		out = append(out, a)
	}
	if err := rows.Err(); err != nil {
		return nil, approval.ErrUnavailable
	}
	return out, nil
}

// ApprovalListPageSQL is the bounded durable listing query. Its first two
// parameters are trusted reviewer scopes; later parameters are optional
// narrowing filters, a cursor and Limit+1.
const ApprovalListPageSQL = `SELECT ` + approvalSummaryColumns + `
	FROM public.approval_records
	WHERE agent_id = ANY($1::text[])
	  AND tool_name = ANY($2::text[])
	  AND ($3::text IS NULL OR status = $3)
	  AND ($4::text IS NULL OR agent_id = $4)
	  AND ($5::text IS NULL OR tool_name = $5)
	  AND ($6::text IS NULL OR id > $6)
	ORDER BY id
	LIMIT $7`

// ListPage returns a bounded reviewer-scoped page from PostgreSQL.
func (s *Store) ListPage(ctx context.Context, options approval.ListOptions) (page approval.ListPage, err error) {
	options, err = options.Normalize()
	if err != nil {
		return approval.ListPage{}, err
	}
	if len(options.AgentScope) == 0 || len(options.ToolScope) == 0 {
		return approval.ListPage{Approvals: []approval.Summary{}}, nil
	}
	if !s.Available() {
		return approval.ListPage{}, approval.ErrUnavailable
	}
	opCtx, cancel, err := s.operationContext(ctx)
	if err != nil {
		return approval.ListPage{}, approval.ErrUnavailable
	}
	defer cancel()

	var status, agentID, toolName, cursor any
	if options.Status != "" {
		status = string(options.Status)
	}
	if options.AgentID != "" {
		agentID = options.AgentID
	}
	if options.ToolName != "" {
		toolName = options.ToolName
	}
	if options.Cursor != "" {
		cursor = options.Cursor
	}
	rows, err := s.db.QueryContext(opCtx, ApprovalListPageSQL,
		options.AgentScope, options.ToolScope, status, agentID, toolName, cursor, options.Limit+1)
	if err != nil {
		return approval.ListPage{}, approval.ErrUnavailable
	}
	defer func() {
		if closeErr := rows.Close(); closeErr != nil && err == nil {
			page = approval.ListPage{}
			err = approval.ErrUnavailable
		}
	}()
	page.Approvals = make([]approval.Summary, 0, options.Limit+1)
	for rows.Next() {
		a, scanErr := scanApproval(rows, false)
		if scanErr != nil {
			return approval.ListPage{}, approval.ErrUnavailable
		}
		page.Approvals = append(page.Approvals, a.Summary())
	}
	if err := rows.Err(); err != nil {
		return approval.ListPage{}, approval.ErrUnavailable
	}
	if len(page.Approvals) > options.Limit {
		page.Approvals = page.Approvals[:options.Limit]
		page.NextCursor = page.Approvals[len(page.Approvals)-1].ID
	}
	return page, nil
}
func (s *Store) Approve(ctx context.Context, id string, reviewer approval.Reviewer, now time.Time) (approval.Approval, error) {
	if reviewer.IsZero() {
		return approval.Approval{}, approval.ErrInvalidReviewer
	}
	return s.decide(ctx, id, reviewer, now, true)
}

func (s *Store) Reject(ctx context.Context, id string, reviewer approval.Reviewer, now time.Time) (approval.Approval, error) {
	if reviewer.IsZero() {
		return approval.Approval{}, approval.ErrInvalidReviewer
	}
	return s.decide(ctx, id, reviewer, now, false)
}

func (s *Store) decide(ctx context.Context, id string, reviewer approval.Reviewer, now time.Time, approve bool) (approval.Approval, error) {
	var out approval.Approval
	var resultErr error
	err := s.withTx(ctx, func(ctx context.Context, tx *sql.Tx) error {
		expired, expiredApproval, err := expirePendingTx(ctx, tx, id, now)
		if err != nil {
			return err
		}
		if expired {
			out, resultErr = expiredApproval, approval.ErrExpired
			return nil
		}
		status := approval.Approved
		eventType := audit.EventApprovalApproved
		if !approve {
			status = approval.Rejected
			eventType = audit.EventApprovalRejected
		}
		a, err := scanApproval(tx.QueryRowContext(ctx,
			`UPDATE public.approval_records SET status = $2, reviewer_id = $3
			 WHERE id = $1 AND status = 'PENDING' AND expires_at > $4
			 RETURNING `+approvalColumns,
			id, string(status), reviewer.ID(), now.UTC()), true)
		if errors.Is(err, sql.ErrNoRows) {
			return mapDecisionMiss(ctx, tx, id, now, &out, &resultErr)
		}
		if err != nil {
			return ErrUnavailable
		}
		if _, err := appendAuditTx(ctx, tx, approval.EventFor(a, eventType, reviewer.ID())); err != nil {
			return approvalAuditFailure()
		}
		out = a
		return nil
	})
	if err != nil {
		if errors.Is(err, approval.ErrAudit) {
			return approval.Approval{}, err
		}
		return approval.Approval{}, approval.ErrUnavailable
	}
	return out, resultErr
}

func mapDecisionMiss(ctx context.Context, tx *sql.Tx, id string, now time.Time, out *approval.Approval, resultErr *error) error {
	status, expiresAt, err := approvalState(ctx, tx, id)
	if errors.Is(err, sql.ErrNoRows) {
		*resultErr = approval.ErrNotFound
		return nil
	}
	if err != nil {
		return ErrUnavailable
	}
	if status == approval.Pending && !now.Before(expiresAt) {
		expired, expiredApproval, err := expirePendingTx(ctx, tx, id, now)
		if err != nil {
			return err
		}
		if expired {
			*out, *resultErr = expiredApproval, approval.ErrExpired
			return nil
		}
	}
	*resultErr = approval.PendingStatusError(status)
	return nil
}

// Expire transitions a pending approval at or after its deadline.
func (s *Store) Expire(ctx context.Context, id string, now time.Time) (approval.Approval, error) {
	var out approval.Approval
	var resultErr error
	err := s.withTx(ctx, func(ctx context.Context, tx *sql.Tx) error {
		expired, a, err := expirePendingTx(ctx, tx, id, now)
		if err != nil {
			return err
		}
		if expired {
			out = a
			return nil
		}
		status, expiresAt, err := approvalState(ctx, tx, id)
		if errors.Is(err, sql.ErrNoRows) {
			resultErr = approval.ErrNotFound
			return nil
		}
		if err != nil {
			return ErrUnavailable
		}
		if status != approval.Pending {
			resultErr = approval.PendingStatusError(status)
		} else if now.Before(expiresAt) {
			resultErr = approval.ErrNotExpired
		} else {
			resultErr = approval.ErrUnavailable
		}
		return nil
	})
	if err != nil {
		if errors.Is(err, approval.ErrAudit) {
			return approval.Approval{}, err
		}
		return approval.Approval{}, approval.ErrUnavailable
	}
	return out, resultErr
}

// Consume uses an approved approval exactly once.
func (s *Store) Consume(ctx context.Context, id string, action approval.Action, now time.Time) (approval.Approval, error) {
	return s.consume(ctx, id, action, "", now, false)
}

func (s *Store) ConsumeBound(ctx context.Context, id string, action approval.Action, binding approval.BindingFingerprint, now time.Time) (approval.Approval, error) {
	if !binding.Valid() {
		return approval.Approval{}, approval.ErrInvalidBinding
	}
	return s.consume(ctx, id, action, binding, now, true)
}

func (s *Store) consume(ctx context.Context, id string, action approval.Action, binding approval.BindingFingerprint, now time.Time, bound bool) (approval.Approval, error) {
	fingerprint, fingerprintErr := approval.ComputeFingerprint(action)
	var out approval.Approval
	var resultErr error
	err := s.withTx(ctx, func(ctx context.Context, tx *sql.Tx) error {
		expired, expiredApproval, err := expirePendingTx(ctx, tx, id, now)
		if err != nil {
			return err
		}
		if expired {
			out, resultErr = expiredApproval, approval.ErrExpired
			return nil
		}
		if fingerprintErr != nil {
			return mapConsumeMiss(ctx, tx, id, now, fingerprintErr, &out, &resultErr)
		}
		query := `UPDATE public.approval_records
			 SET status = 'CONSUMED', consumed_at = $2
			 WHERE id = $1 AND status = 'APPROVED' AND expires_at > $2 AND fingerprint = $3`
		args := []any{id, now.UTC(), string(fingerprint)}
		if bound {
			query += ` AND binding_fingerprint = $4`
			args = append(args, string(binding))
		} else {
			query += ` AND binding_fingerprint IS NULL`
		}
		a, err := scanApproval(tx.QueryRowContext(ctx, query+` RETURNING `+approvalColumns, args...), true)
		if errors.Is(err, sql.ErrNoRows) {
			return mapConsumeMiss(ctx, tx, id, now, approval.ErrFingerprintMismatch, &out, &resultErr)
		}
		if err != nil {
			return ErrUnavailable
		}
		if _, err := appendAuditTx(ctx, tx, approval.EventFor(a, audit.EventApprovalConsumed, "")); err != nil {
			return approvalAuditFailure()
		}
		out = a
		return nil
	})
	if err != nil {
		if errors.Is(err, approval.ErrAudit) {
			return approval.Approval{}, err
		}
		return approval.Approval{}, approval.ErrUnavailable
	}
	return out, resultErr
}

func mapConsumeMiss(ctx context.Context, tx *sql.Tx, id string, now time.Time, fingerprintErr error, out *approval.Approval, resultErr *error) error {
	status, expiresAt, err := approvalState(ctx, tx, id)
	if errors.Is(err, sql.ErrNoRows) {
		*resultErr = approval.ErrNotFound
		return nil
	}
	if err != nil {
		return ErrUnavailable
	}
	switch status {
	case approval.Rejected, approval.Expired, approval.Consumed:
		*resultErr = approval.PendingStatusError(status)
	case approval.Pending:
		if !now.Before(expiresAt) {
			expired, expiredApproval, err := expirePendingTx(ctx, tx, id, now)
			if err != nil {
				return err
			}
			if expired {
				*out, *resultErr = expiredApproval, approval.ErrExpired
				return nil
			}
		}
		*resultErr = approval.ErrNotApproved
	case approval.Approved:
		if !now.Before(expiresAt) {
			*resultErr = approval.ErrExpired
		} else {
			*resultErr = fingerprintErr
		}
	default:
		*resultErr = approval.ErrNotApproved
	}
	return nil
}

func expirePendingTx(ctx context.Context, tx *sql.Tx, id string, now time.Time) (bool, approval.Approval, error) {
	a, err := scanApproval(tx.QueryRowContext(ctx,
		`UPDATE public.approval_records SET status = 'EXPIRED'
		 WHERE id = $1 AND status = 'PENDING' AND expires_at <= $2
		 RETURNING `+approvalColumns,
		id, now.UTC()), true)
	if errors.Is(err, sql.ErrNoRows) {
		return false, approval.Approval{}, nil
	}
	if err != nil {
		return false, approval.Approval{}, ErrUnavailable
	}
	if _, err := appendAuditTx(ctx, tx, approval.EventFor(a, audit.EventApprovalExpired, "")); err != nil {
		return false, approval.Approval{}, approvalAuditFailure()
	}
	return true, a, nil
}

func approvalState(ctx context.Context, tx *sql.Tx, id string) (approval.Status, time.Time, error) {
	var status string
	var expiresAt time.Time
	err := tx.QueryRowContext(ctx,
		`SELECT status, expires_at FROM public.approval_records WHERE id = $1`, id).
		Scan(&status, &expiresAt)
	return approval.Status(status), expiresAt.UTC(), err
}

func approvalAuditFailure() error {
	return approval.ErrAudit
}
