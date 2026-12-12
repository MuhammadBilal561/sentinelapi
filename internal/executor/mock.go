package executor

import (
	"context"
	"encoding/json"
	"fmt"
)

// Executor IDs used by the shipped example registry.
const (
	MockOrdersID   = "mock.orders"
	MockPaymentsID = "mock.payments"
	MockAccountsID = "mock.accounts"
)

// NewMockRegistry returns an immutable registry containing the three mock
// executors used by examples/config/tools.json.
func NewMockRegistry() (*Registry, error) {
	return NewRegistry(
		Registration{ID: MockOrdersID, Executor: MockOrders{}},
		Registration{ID: MockPaymentsID, Executor: MockPayments{}},
		Registration{ID: MockAccountsID, Executor: MockAccounts{}},
	)
}

// MockOrders simulates orders.lookup. It never reads an order from anywhere.
type MockOrders struct{}

// Execute returns a synthetic order lookup result.
func (MockOrders) Execute(ctx context.Context, in Input) (Result, error) {
	if err := checkContext(ctx); err != nil {
		return Result{}, err
	}
	tenantID, err := requiredString(in.Arguments, "tenant_id")
	if err != nil {
		return Result{}, err
	}
	orderID, err := requiredString(in.Arguments, "order_id")
	if err != nil {
		return Result{}, err
	}
	return simulated(map[string]any{
		"operation":    "orders.lookup",
		"tenant_id":    tenantID,
		"order_id":     orderID,
		"order_status": "simulated",
	}), nil
}

// MockPayments simulates payments.refund. It moves no money and contacts no
// payment service.
type MockPayments struct{}

// Execute returns a synthetic refund result marked as not applied.
func (MockPayments) Execute(ctx context.Context, in Input) (Result, error) {
	if err := checkContext(ctx); err != nil {
		return Result{}, err
	}
	tenantID, err := requiredString(in.Arguments, "tenant_id")
	if err != nil {
		return Result{}, err
	}
	orderID, err := requiredString(in.Arguments, "order_id")
	if err != nil {
		return Result{}, err
	}
	if _, err := stringArgument(in.Arguments, "reason"); err != nil {
		return Result{}, err
	}
	amount, err := numberArgument(in.Arguments, "amount_cents")
	if err != nil {
		return Result{}, err
	}
	return simulated(map[string]any{
		"operation":     "payments.refund",
		"tenant_id":     tenantID,
		"order_id":      orderID,
		"amount_cents":  amount,
		"refund_status": "refund_simulated",
		"applied":       false,
	}), nil
}

// MockAccounts simulates accounts.close. It closes no real account.
type MockAccounts struct{}

// Execute returns a synthetic account-close result marked as not applied.
func (MockAccounts) Execute(ctx context.Context, in Input) (Result, error) {
	if err := checkContext(ctx); err != nil {
		return Result{}, err
	}
	tenantID, err := requiredString(in.Arguments, "tenant_id")
	if err != nil {
		return Result{}, err
	}
	accountID, err := requiredString(in.Arguments, "account_id")
	if err != nil {
		return Result{}, err
	}
	if _, err := requiredString(in.Arguments, "reason"); err != nil {
		return Result{}, err
	}
	return simulated(map[string]any{
		"operation":      "accounts.close",
		"tenant_id":      tenantID,
		"account_id":     accountID,
		"account_status": "close_simulated",
		"applied":        false,
	}), nil
}

// checkContext rejects a nil context and reports cancellation. A nil context
// is a contract violation, but turning it into ErrInvalidInput keeps mock
// implementations from panicking on programmer error.
func checkContext(ctx context.Context) error {
	if ctx == nil {
		return fmt.Errorf("%w: context must not be nil", ErrInvalidInput)
	}
	return ctx.Err()
}

// simulated returns a result that marks the operation as a simulation.
func simulated(fields map[string]any) Result {
	out := make(map[string]any, len(fields)+1)
	out["simulated"] = true
	for k, v := range fields {
		out[k] = v
	}
	return Result{Output: out}
}

// stringArgument returns the string argument name. The empty string is
// allowed; use requiredString when it is not.
func stringArgument(args map[string]any, name string) (string, error) {
	v, ok := args[name]
	if !ok {
		return "", fmt.Errorf("%w: missing %s", ErrInvalidInput, name)
	}
	s, ok := v.(string)
	if !ok {
		return "", fmt.Errorf("%w: %s must be a string", ErrInvalidInput, name)
	}
	return s, nil
}

// requiredString returns a string argument that must not be empty.
func requiredString(args map[string]any, name string) (string, error) {
	s, err := stringArgument(args, name)
	if err != nil {
		return "", err
	}
	if s == "" {
		return "", fmt.Errorf("%w: %s must not be empty", ErrInvalidInput, name)
	}
	return s, nil
}

// numberArgument returns a number argument without converting it. A float64
// is refused rather than converted, so exact values cannot be lost.
func numberArgument(args map[string]any, name string) (json.Number, error) {
	v, ok := args[name]
	if !ok {
		return "", fmt.Errorf("%w: missing %s", ErrInvalidInput, name)
	}
	n, ok := v.(json.Number)
	if !ok || !validJSONNumber(n) {
		return "", fmt.Errorf("%w: %s must be a JSON number", ErrInvalidInput, name)
	}
	return n, nil
}

// validJSONNumber reports whether n is the text of one JSON number. It checks
// syntax only and never converts the value, so large integers stay exact.
func validJSONNumber(n json.Number) bool {
	s := string(n)
	if len(s) == 0 || !json.Valid([]byte(s)) {
		return false
	}
	first, last := s[0], s[len(s)-1]
	if first != '-' && (first < '0' || first > '9') {
		return false
	}
	return last >= '0' && last <= '9'
}
