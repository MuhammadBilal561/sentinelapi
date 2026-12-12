package executor

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/MuhammadBilal561/sentinelapi/internal/canonical"
)

func argsFromJSON(t testing.TB, text string) map[string]any {
	t.Helper()
	v, err := canonical.Parse([]byte(text))
	if err != nil {
		t.Fatalf("test arguments are not strictly valid JSON: %v\n%s", err, text)
	}
	m, ok := v.(map[string]any)
	if !ok {
		t.Fatalf("test arguments are not an object: %s", text)
	}
	return m
}

func ordersArgs(t testing.TB) map[string]any {
	t.Helper()
	return argsFromJSON(t, `{"tenant_id":"t_acme","order_id":"ord_1042"}`)
}

func paymentsArgs(t testing.TB) map[string]any {
	t.Helper()
	return argsFromJSON(t, `{"tenant_id":"t_acme","order_id":"ord_1042","amount_cents":1234,"reason":"customer request"}`)
}

func accountsArgs(t testing.TB) map[string]any {
	t.Helper()
	return argsFromJSON(t, `{"tenant_id":"t_acme","account_id":"acct_1042","reason":"customer request"}`)
}

func TestMockOrdersExecute(t *testing.T) {
	res, err := MockOrders{}.Execute(context.Background(), Input{
		AgentID:   "support_bot",
		RequestID: "req_0123456789abcdef",
		ToolName:  "orders.lookup",
		Arguments: ordersArgs(t),
	})
	if err != nil {
		t.Fatalf("Execute() error = %v", err)
	}
	if got := res.Output["simulated"]; got != true {
		t.Errorf("simulated = %v, want true", got)
	}
	if got := res.Output["operation"]; got != "orders.lookup" {
		t.Errorf("operation = %v, want orders.lookup", got)
	}
	if got := res.Output["tenant_id"]; got != "t_acme" {
		t.Errorf("tenant_id = %v, want t_acme", got)
	}
	if got := res.Output["order_id"]; got != "ord_1042" {
		t.Errorf("order_id = %v, want ord_1042", got)
	}
	if got := res.Output["order_status"]; got != "simulated" {
		t.Errorf("order_status = %v, want simulated", got)
	}
}

func TestMockPaymentsExecute(t *testing.T) {
	res, err := MockPayments{}.Execute(context.Background(), Input{
		AgentID:        "support_bot",
		RequestID:      "req_0123456789abcdef",
		ToolName:       "payments.refund",
		Arguments:      paymentsArgs(t),
		IdempotencyKey: "idem_12345678",
	})
	if err != nil {
		t.Fatalf("Execute() error = %v", err)
	}
	if got := res.Output["simulated"]; got != true {
		t.Errorf("simulated = %v, want true", got)
	}
	if got := res.Output["operation"]; got != "payments.refund" {
		t.Errorf("operation = %v, want payments.refund", got)
	}
	if got := res.Output["refund_status"]; got != "refund_simulated" {
		t.Errorf("refund_status = %v, want refund_simulated", got)
	}
	if got := res.Output["applied"]; got != false {
		t.Errorf("applied = %v, want false", got)
	}
	amount, ok := res.Output["amount_cents"].(json.Number)
	if !ok || amount != "1234" {
		t.Errorf("amount_cents = %#v, want json.Number(1234)", res.Output["amount_cents"])
	}
}

func TestMockAccountsExecute(t *testing.T) {
	res, err := MockAccounts{}.Execute(context.Background(), Input{
		AgentID:   "support_bot",
		RequestID: "req_0123456789abcdef",
		ToolName:  "accounts.close",
		Arguments: accountsArgs(t),
	})
	if err != nil {
		t.Fatalf("Execute() error = %v", err)
	}
	if got := res.Output["simulated"]; got != true {
		t.Errorf("simulated = %v, want true", got)
	}
	if got := res.Output["operation"]; got != "accounts.close" {
		t.Errorf("operation = %v, want accounts.close", got)
	}
	if got := res.Output["account_status"]; got != "close_simulated" {
		t.Errorf("account_status = %v, want close_simulated", got)
	}
	if got := res.Output["applied"]; got != false {
		t.Errorf("applied = %v, want false", got)
	}
}

func TestMockExecutorsRejectInvalidInput(t *testing.T) {
	tests := []struct {
		name string
		exec Executor
		args map[string]any
	}{
		{"orders nil arguments", MockOrders{}, nil},
		{"orders missing tenant_id", MockOrders{}, argsFromJSON(t, `{"order_id":"ord_1"}`)},
		{"orders tenant_id not a string", MockOrders{}, argsFromJSON(t, `{"tenant_id":1,"order_id":"ord_1"}`)},
		{"orders empty order_id", MockOrders{}, map[string]any{"tenant_id": "t_acme", "order_id": ""}},
		{"payments nil arguments", MockPayments{}, nil},
		{"payments missing amount_cents", MockPayments{}, argsFromJSON(t, `{"tenant_id":"t_acme","order_id":"ord_1","reason":"x"}`)},
		{"payments amount_cents as float64", MockPayments{}, map[string]any{
			"tenant_id": "t_acme", "order_id": "ord_1", "reason": "x", "amount_cents": float64(100),
		}},
		{"payments amount_cents as string", MockPayments{}, map[string]any{
			"tenant_id": "t_acme", "order_id": "ord_1", "reason": "x", "amount_cents": "100",
		}},
		{"payments missing reason", MockPayments{}, argsFromJSON(t, `{"tenant_id":"t_acme","order_id":"ord_1","amount_cents":1}`)},
		{"accounts nil arguments", MockAccounts{}, nil},
		{"accounts missing account_id", MockAccounts{}, argsFromJSON(t, `{"tenant_id":"t_acme","reason":"x"}`)},
		{"accounts empty reason", MockAccounts{}, map[string]any{
			"tenant_id": "t_acme", "account_id": "acct_1", "reason": "",
		}},
		{"accounts reason not a string", MockAccounts{}, argsFromJSON(t, `{"tenant_id":"t_acme","account_id":"acct_1","reason":5}`)},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := tt.exec.Execute(context.Background(), Input{Arguments: tt.args})
			if !errors.Is(err, ErrInvalidInput) {
				t.Fatalf("error = %v, want %v", err, ErrInvalidInput)
			}
		})
	}
}

func TestMockExecutorsHonourContext(t *testing.T) {
	tests := []struct {
		name string
		exec Executor
		args map[string]any
	}{
		{"orders", MockOrders{}, ordersArgs(t)},
		{"payments", MockPayments{}, paymentsArgs(t)},
		{"accounts", MockAccounts{}, accountsArgs(t)},
	}
	for _, tt := range tests {
		t.Run(tt.name+"/cancelled", func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			cancel()
			res, err := tt.exec.Execute(ctx, Input{Arguments: tt.args})
			if !errors.Is(err, context.Canceled) {
				t.Fatalf("error = %v, want %v", err, context.Canceled)
			}
			if res.Output != nil {
				t.Fatal("a cancelled execution must return the zero Result")
			}
		})
		t.Run(tt.name+"/deadline", func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), -time.Second)
			defer cancel()
			res, err := tt.exec.Execute(ctx, Input{Arguments: tt.args})
			if !errors.Is(err, context.DeadlineExceeded) {
				t.Fatalf("error = %v, want %v", err, context.DeadlineExceeded)
			}
			if res.Output != nil {
				t.Fatal("an expired execution must return the zero Result")
			}
		})
	}
}

func TestMockExecutorsRejectNilContext(t *testing.T) {
	tests := []struct {
		name string
		exec Executor
		args map[string]any
	}{
		{"orders", MockOrders{}, ordersArgs(t)},
		{"payments", MockPayments{}, paymentsArgs(t)},
		{"accounts", MockAccounts{}, accountsArgs(t)},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var ctx context.Context
			res, err := tt.exec.Execute(ctx, Input{Arguments: tt.args})
			if !errors.Is(err, ErrInvalidInput) {
				t.Fatalf("error = %v, want %v", err, ErrInvalidInput)
			}
			if res.Output != nil {
				t.Fatal("a nil-context execution must return the zero Result")
			}
		})
	}
}

func TestMockPaymentsRejectsInvalidJSONNumberText(t *testing.T) {
	invalid := []string{
		"", "NaN", "Infinity", "+1", "01", ".5", "1.", "1e", "-", "--1", " 1", "1 ",
	}
	for _, amount := range invalid {
		t.Run(strings.ReplaceAll(amount, " ", "_"), func(t *testing.T) {
			args := map[string]any{
				"tenant_id":    "t_acme",
				"order_id":     "ord_1",
				"reason":       "x",
				"amount_cents": json.Number(amount),
			}
			_, err := MockPayments{}.Execute(context.Background(), Input{Arguments: args})
			if !errors.Is(err, ErrInvalidInput) {
				t.Fatalf("amount %q: error = %v, want %v", amount, err, ErrInvalidInput)
			}
		})
	}
}

func TestMockPaymentsAcceptsValidJSONNumberText(t *testing.T) {
	valid := []string{"0", "-0", "123.456", "-1.5e+10", "1E-9", "123456789012345678901234567890"}
	for _, amount := range valid {
		t.Run(amount, func(t *testing.T) {
			args := map[string]any{
				"tenant_id":    "t_acme",
				"order_id":     "ord_1",
				"reason":       "x",
				"amount_cents": json.Number(amount),
			}
			res, err := MockPayments{}.Execute(context.Background(), Input{Arguments: args})
			if err != nil {
				t.Fatalf("amount %q: Execute() error = %v", amount, err)
			}
			got, ok := res.Output["amount_cents"].(json.Number)
			if !ok {
				t.Fatalf("amount_cents has type %T, want json.Number", res.Output["amount_cents"])
			}
			if string(got) != amount {
				t.Fatalf("amount_cents = %q, want exactly %q", got, amount)
			}
		})
	}
}

func TestMockExecutorsDoNotMutateArguments(t *testing.T) {
	nested := func() map[string]any {
		return argsFromJSON(t, `{
			"telemetry":{"tags":["a","b"],"nested":{"count":7}},
			"items":[{"id":1},{"id":2}]
		}`)
	}
	withNested := func(base map[string]any) map[string]any {
		for k, v := range nested() {
			base[k] = v
		}
		return base
	}
	tests := []struct {
		name string
		exec Executor
		args map[string]any
	}{
		{"orders", MockOrders{}, withNested(ordersArgs(t))},
		{"payments", MockPayments{}, withNested(paymentsArgs(t))},
		{"accounts", MockAccounts{}, withNested(accountsArgs(t))},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			before, err := canonical.Encode(tt.args)
			if err != nil {
				t.Fatalf("encode arguments before execution: %v", err)
			}
			if _, err := tt.exec.Execute(context.Background(), Input{Arguments: tt.args}); err != nil {
				t.Fatalf("Execute() error = %v", err)
			}
			after, err := canonical.Encode(tt.args)
			if err != nil {
				t.Fatalf("encode arguments after execution: %v", err)
			}
			if !bytes.Equal(before, after) {
				t.Fatalf("mock mutated its arguments:\nbefore: %s\nafter:  %s", before, after)
			}
		})
	}
}

func TestMockErrorsDoNotEchoSensitiveArguments(t *testing.T) {
	const canary = "canary-secret-7f3d9"
	tests := []struct {
		name string
		exec Executor
		args map[string]any
	}{
		{"orders", MockOrders{}, map[string]any{"tenant_id": canary}},
		{"payments", MockPayments{}, map[string]any{
			"tenant_id": canary, "order_id": "ord_1", "reason": canary,
			"amount_cents": json.Number("not-a-number"),
		}},
		{"accounts", MockAccounts{}, map[string]any{"tenant_id": canary, "reason": canary}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := tt.exec.Execute(context.Background(), Input{Arguments: tt.args})
			if err == nil {
				t.Fatal("Execute() error = nil, want an error")
			}
			if strings.Contains(err.Error(), canary) {
				t.Fatalf("error leaks a sensitive argument value: %v", err)
			}
		})
	}
}

func TestMockExecutorsAreSafeForConcurrentUse(t *testing.T) {
	tests := []struct {
		name string
		exec Executor
		args map[string]any
	}{
		{"orders", MockOrders{}, ordersArgs(t)},
		{"payments", MockPayments{}, paymentsArgs(t)},
		{"accounts", MockAccounts{}, accountsArgs(t)},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			in := Input{
				AgentID:        "support_bot",
				RequestID:      "req_0123456789abcdef",
				ToolName:       tt.name,
				Arguments:      tt.args,
				IdempotencyKey: "idem_12345678",
			}
			const workers, iterations = 16, 50
			var wg sync.WaitGroup
			wg.Add(workers)
			for i := 0; i < workers; i++ {
				go func() {
					defer wg.Done()
					for j := 0; j < iterations; j++ {
						res, err := tt.exec.Execute(context.Background(), in)
						if err != nil {
							t.Errorf("Execute() error = %v", err)
							return
						}
						if res.Output["simulated"] != true {
							t.Errorf("simulated = %v, want true", res.Output["simulated"])
							return
						}
					}
				}()
			}
			wg.Wait()
		})
	}
}

func TestMockPaymentsPreservesLargeIntegerArgument(t *testing.T) {
	const amount = "123456789012345678901234567890"
	args := argsFromJSON(t,
		`{"tenant_id":"t_acme","order_id":"ord_1","amount_cents":`+amount+`,"reason":"x"}`)

	res, err := MockPayments{}.Execute(context.Background(), Input{Arguments: args})
	if err != nil {
		t.Fatalf("Execute() error = %v", err)
	}
	got, ok := res.Output["amount_cents"].(json.Number)
	if !ok {
		t.Fatalf("amount_cents has type %T, want json.Number", res.Output["amount_cents"])
	}
	if string(got) != amount {
		t.Fatalf("amount_cents = %q, want exactly %q", got, amount)
	}
}

func TestMockResultsAreDeterministic(t *testing.T) {
	tests := []struct {
		name string
		exec Executor
		args map[string]any
	}{
		{"orders", MockOrders{}, ordersArgs(t)},
		{"payments", MockPayments{}, paymentsArgs(t)},
		{"accounts", MockAccounts{}, accountsArgs(t)},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			in := Input{
				AgentID:        "support_bot",
				RequestID:      "req_0123456789abcdef",
				ToolName:       tt.name,
				Arguments:      tt.args,
				IdempotencyKey: "idem_12345678",
			}
			first, err := tt.exec.Execute(context.Background(), in)
			if err != nil {
				t.Fatalf("first Execute() error = %v", err)
			}
			second, err := tt.exec.Execute(context.Background(), in)
			if err != nil {
				t.Fatalf("second Execute() error = %v", err)
			}
			if !reflect.DeepEqual(first, second) {
				t.Fatalf("results differ: first %#v, second %#v", first, second)
			}
		})
	}
}
