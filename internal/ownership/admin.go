package ownership

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"
)

var (
	// ErrInvalidInput means an operator-supplied ownership value is invalid.
	ErrInvalidInput = errors.New("ownership: invalid input")
	// ErrAlreadyExists means an insert-only creation found an existing record.
	ErrAlreadyExists = errors.New("ownership: record already exists")
	// ErrPrecondition means a conditional transfer or delete changed no row.
	ErrPrecondition = errors.New("ownership: precondition failed")
)

// OwnershipRecord is one authoritative ownership row.
type OwnershipRecord struct {
	ResourceType string
	ResourceID   string
	TenantID     string
	UpdatedAt    time.Time
}

type adminQueryer interface {
	QueryRowContext(ctx context.Context, query string, args ...any) rowScanner
	ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error)
}

type sqlAdminQueryer struct {
	db *sql.DB
}

func (q sqlAdminQueryer) QueryRowContext(ctx context.Context, query string, args ...any) rowScanner {
	return q.db.QueryRowContext(ctx, query, args...)
}

func (q sqlAdminQueryer) ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error) {
	return q.db.ExecContext(ctx, query, args...)
}

// AdminStore is the operator-side ownership database abstraction. It performs
// only parameterized operations on public.resource_ownership.
type AdminStore struct {
	db           *sql.DB
	queryer      adminQueryer
	queryTimeout time.Duration
}

func newAdminStore(db *sql.DB, q adminQueryer, queryTimeout time.Duration) *AdminStore {
	if queryTimeout <= 0 {
		queryTimeout = defaultQueryTimeout
	}
	return &AdminStore{db: db, queryer: q, queryTimeout: queryTimeout}
}

// OpenPostgresAdmin opens the writer database using the same hardened URL and
// TLS parsing as the runtime provider.
func OpenPostgresAdmin(ctx context.Context, cfg PostgresConfig) (*AdminStore, error) {
	db, err := openPostgresDB(ctx, cfg)
	if err != nil {
		return nil, err
	}
	return newAdminStore(db, sqlAdminQueryer{db: db}, cfg.QueryTimeout), nil
}

// Close closes the connection pool.
func (s *AdminStore) Close() error {
	if s == nil || s.db == nil {
		return nil
	}
	if err := s.db.Close(); err != nil {
		return ErrUnavailable
	}
	return nil
}

const (
	insertOwnershipSQL = `INSERT INTO public.resource_ownership (resource_type, resource_id, tenant_id, updated_at)
		VALUES ($1, $2, $3, now())
		ON CONFLICT (resource_type, resource_id) DO NOTHING
		RETURNING resource_type, resource_id, tenant_id, updated_at`
	getOwnershipSQL = `SELECT resource_type, resource_id, tenant_id, updated_at
		FROM public.resource_ownership WHERE resource_type = $1 AND resource_id = $2`
	transferOwnershipSQL = `UPDATE public.resource_ownership
		SET tenant_id = $3, updated_at = clock_timestamp()
		WHERE resource_type = $1 AND resource_id = $2 AND tenant_id = $4
		RETURNING resource_type, resource_id, tenant_id, updated_at`
	deleteOwnershipSQL = `DELETE FROM public.resource_ownership
		WHERE resource_type = $1 AND resource_id = $2 AND tenant_id = $3`
)

// Create inserts a new ownership row and never overwrites an existing one.
func (s *AdminStore) Create(ctx context.Context, resource ResourceRef, tenantID string) (OwnershipRecord, error) {
	if !validResourceRef(resource) || !ValidTenantID(tenantID) {
		return OwnershipRecord{}, ErrInvalidInput
	}
	queryCtx, cancel, err := s.operationContext(ctx)
	if err != nil {
		return OwnershipRecord{}, err
	}
	defer cancel()
	var record OwnershipRecord
	err = s.queryer.QueryRowContext(queryCtx, insertOwnershipSQL, resource.Type, resource.ID, tenantID).
		Scan(&record.ResourceType, &record.ResourceID, &record.TenantID, &record.UpdatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return OwnershipRecord{}, ErrAlreadyExists
	}
	if err != nil {
		return OwnershipRecord{}, adminDBError(queryCtx, err)
	}
	if !validOwnershipRecord(record) {
		return OwnershipRecord{}, ErrUnavailable
	}
	return record, nil
}

// Get returns one ownership row.
func (s *AdminStore) Get(ctx context.Context, resource ResourceRef) (OwnershipRecord, error) {
	if !validResourceRef(resource) {
		return OwnershipRecord{}, ErrInvalidInput
	}
	queryCtx, cancel, err := s.operationContext(ctx)
	if err != nil {
		return OwnershipRecord{}, err
	}
	defer cancel()
	var record OwnershipRecord
	err = s.queryer.QueryRowContext(queryCtx, getOwnershipSQL, resource.Type, resource.ID).
		Scan(&record.ResourceType, &record.ResourceID, &record.TenantID, &record.UpdatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return OwnershipRecord{}, ErrNotFound
	}
	if err != nil {
		return OwnershipRecord{}, adminDBError(queryCtx, err)
	}
	if !validOwnershipRecord(record) {
		return OwnershipRecord{}, ErrUnavailable
	}
	return record, nil
}

// Transfer atomically changes the owner only when the current owner matches
// fromTenant.
func (s *AdminStore) Transfer(ctx context.Context, resource ResourceRef, fromTenant, toTenant string) (OwnershipRecord, error) {
	if !validResourceRef(resource) || !ValidTenantID(fromTenant) || !ValidTenantID(toTenant) || fromTenant == toTenant {
		return OwnershipRecord{}, ErrInvalidInput
	}
	queryCtx, cancel, err := s.operationContext(ctx)
	if err != nil {
		return OwnershipRecord{}, err
	}
	defer cancel()
	var record OwnershipRecord
	err = s.queryer.QueryRowContext(queryCtx, transferOwnershipSQL, resource.Type, resource.ID, toTenant, fromTenant).
		Scan(&record.ResourceType, &record.ResourceID, &record.TenantID, &record.UpdatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return OwnershipRecord{}, ErrPrecondition
	}
	if err != nil {
		return OwnershipRecord{}, adminDBError(queryCtx, err)
	}
	if !validOwnershipRecord(record) {
		return OwnershipRecord{}, ErrUnavailable
	}
	return record, nil
}

// Delete removes a row only when its current owner matches expectedTenant.
func (s *AdminStore) Delete(ctx context.Context, resource ResourceRef, expectedTenant string) error {
	if !validResourceRef(resource) || !ValidTenantID(expectedTenant) {
		return ErrInvalidInput
	}
	queryCtx, cancel, err := s.operationContext(ctx)
	if err != nil {
		return err
	}
	defer cancel()
	result, err := s.queryer.ExecContext(queryCtx, deleteOwnershipSQL, resource.Type, resource.ID, expectedTenant)
	if err != nil {
		return adminDBError(queryCtx, err)
	}
	affected, err := result.RowsAffected()
	if err != nil {
		return ErrUnavailable
	}
	if affected == 0 {
		return ErrPrecondition
	}
	return nil
}

func validResourceRef(resource ResourceRef) bool {
	return ValidResourceType(resource.Type) && ValidResourceID(resource.ID)
}

func validOwnershipRecord(record OwnershipRecord) bool {
	return ValidResourceType(record.ResourceType) && ValidResourceID(record.ResourceID) &&
		ValidTenantID(record.TenantID) && !record.UpdatedAt.IsZero()
}

func (s *AdminStore) operationContext(ctx context.Context) (context.Context, context.CancelFunc, error) {
	if s == nil || s.queryer == nil {
		return nil, nil, ErrUnavailable
	}
	if ctx == nil {
		return nil, nil, fmt.Errorf("%w: nil context", ErrUnavailable)
	}
	if err := ctx.Err(); err != nil {
		return nil, nil, fmt.Errorf("%w: %w", ErrUnavailable, err)
	}
	if s.queryTimeout > 0 {
		queryCtx, cancel := context.WithTimeout(ctx, s.queryTimeout)
		return queryCtx, cancel, nil
	}
	return ctx, func() {}, nil
}

func adminDBError(ctx context.Context, err error) error {
	if ctxErr := ctx.Err(); ctxErr != nil {
		return fmt.Errorf("%w: %w", ErrUnavailable, ctxErr)
	}
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return fmt.Errorf("%w: %w", ErrUnavailable, err)
	}
	return ErrUnavailable
}
