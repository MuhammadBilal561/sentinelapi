package audit

import "context"

// Backend supplies durable audit storage. Implementations must preserve the
// hash-chain and contiguous-sequence contract of Ledger.
type Backend interface {
	Available() bool
	AppendContext(ctx context.Context, ev Event) (Record, error)
	SnapshotContext(ctx context.Context) ([]Record, error)
	HeadContext(ctx context.Context) (Record, bool, error)
	LenContext(ctx context.Context) (int, error)
	VerifyContext(ctx context.Context) error
}
