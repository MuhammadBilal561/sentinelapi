package executor

import (
	"context"
	"errors"
	"reflect"
	"strings"
	"sync"
	"testing"
	"unsafe"
)

// stubExecutor is a test implementation that returns fixed values.
type stubExecutor struct {
	result Result
	err    error
}

func (s *stubExecutor) Execute(ctx context.Context, in Input) (Result, error) {
	if err := checkContext(ctx); err != nil {
		return Result{}, err
	}
	return s.result, s.err
}

// nilableExecutor types exercise the typed-nil check for every nil-capable
// kind the registry must reject.
type nilMapExecutor map[string]struct{}

func (nilMapExecutor) Execute(context.Context, Input) (Result, error) { return Result{}, nil }

type nilSliceExecutor []struct{}

func (nilSliceExecutor) Execute(context.Context, Input) (Result, error) { return Result{}, nil }

type nilFuncExecutor func()

func (nilFuncExecutor) Execute(context.Context, Input) (Result, error) { return Result{}, nil }

type nilChanExecutor chan struct{}

func (nilChanExecutor) Execute(context.Context, Input) (Result, error) { return Result{}, nil }

func mustRegistry(t *testing.T, regs ...Registration) *Registry {
	t.Helper()
	r, err := NewRegistry(regs...)
	if err != nil {
		t.Fatalf("NewRegistry() error = %v", err)
	}
	if r == nil {
		t.Fatal("NewRegistry() returned a nil registry and a nil error")
	}
	return r
}

func TestNewRegistryRegistersExecutors(t *testing.T) {
	orders := &stubExecutor{result: Result{Output: map[string]any{"orders": true}}}
	payments := &stubExecutor{}

	reg, err := NewRegistry(
		Registration{ID: MockOrdersID, Executor: orders},
		Registration{ID: "a.b_c1", Executor: payments},
	)
	if err != nil {
		t.Fatalf("NewRegistry() error = %v", err)
	}
	if got := reg.Len(); got != 2 {
		t.Fatalf("Len() = %d, want 2", got)
	}

	got, err := reg.Lookup(MockOrdersID)
	if err != nil {
		t.Fatalf("Lookup(%q) error = %v", MockOrdersID, err)
	}
	if got != orders {
		t.Fatalf("Lookup(%q) returned a different implementation", MockOrdersID)
	}
	if !reg.Has(MockOrdersID) || !reg.Has("a.b_c1") {
		t.Fatal("Has() does not report registered IDs")
	}
}

func TestNewRegistryRejectsInvalidRegistrations(t *testing.T) {
	tests := []struct {
		name string
		regs []Registration
		want error
	}{
		{"empty ID", []Registration{{ID: "", Executor: &stubExecutor{}}}, ErrInvalidExecutorID},
		{"uppercase ID", []Registration{{ID: "Mock.orders", Executor: &stubExecutor{}}}, ErrInvalidExecutorID},
		{"leading dot", []Registration{{ID: ".mock", Executor: &stubExecutor{}}}, ErrInvalidExecutorID},
		{"trailing dot", []Registration{{ID: "mock.", Executor: &stubExecutor{}}}, ErrInvalidExecutorID},
		{"empty segment", []Registration{{ID: "mock..orders", Executor: &stubExecutor{}}}, ErrInvalidExecutorID},
		{"slash", []Registration{{ID: "mock/orders", Executor: &stubExecutor{}}}, ErrInvalidExecutorID},
		{"space", []Registration{{ID: "mock orders", Executor: &stubExecutor{}}}, ErrInvalidExecutorID},
		{"leading digit", []Registration{{ID: "1mock", Executor: &stubExecutor{}}}, ErrInvalidExecutorID},
		{"overlong ID", []Registration{{ID: strings.Repeat("a", MaxIDLen+1), Executor: &stubExecutor{}}}, ErrInvalidExecutorID},
		{"nil executor", []Registration{{ID: MockOrdersID}}, ErrNilExecutor},
		{
			"duplicate ID",
			[]Registration{
				{ID: MockOrdersID, Executor: &stubExecutor{}},
				{ID: MockOrdersID, Executor: &stubExecutor{}},
			},
			ErrDuplicateExecutor,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			reg, err := NewRegistry(tt.regs...)
			if reg != nil {
				t.Fatal("a rejected registration must return a nil registry")
			}
			if !errors.Is(err, tt.want) {
				t.Fatalf("error = %v, want %v", err, tt.want)
			}
		})
	}
}

func TestNewRegistryRejectsTypedNilExecutors(t *testing.T) {
	var (
		typedNilPointer *stubExecutor
		nilMap          nilMapExecutor
		nilSlice        nilSliceExecutor
		nilFunc         nilFuncExecutor
		nilChan         nilChanExecutor
	)
	tests := []struct {
		name string
		exec Executor
	}{
		{"nil interface", nil},
		{"typed-nil pointer", typedNilPointer},
		{"typed-nil map", nilMap},
		{"typed-nil slice", nilSlice},
		{"typed-nil function", nilFunc},
		{"typed-nil channel", nilChan},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			reg, err := NewRegistry(Registration{ID: MockOrdersID, Executor: tt.exec})
			if reg != nil {
				t.Fatal("a nil executor must not produce a registry")
			}
			if !errors.Is(err, ErrNilExecutor) {
				t.Fatalf("error = %v, want %v", err, ErrNilExecutor)
			}
		})
	}
}

func TestIsNilValueCoversNilCapableKinds(t *testing.T) {
	var (
		nilPtr       *stubExecutor
		nilInterface any
		nilMap       nilMapExecutor
		nilSlice     nilSliceExecutor
		nilFunc      nilFuncExecutor
		nilChan      nilChanExecutor
	)
	tests := []struct {
		name string
		val  reflect.Value
		want bool
	}{
		{"pointer", reflect.ValueOf(nilPtr), true},
		{"interface", reflect.ValueOf(&nilInterface).Elem(), true},
		{"map", reflect.ValueOf(nilMap), true},
		{"slice", reflect.ValueOf(nilSlice), true},
		{"function", reflect.ValueOf(nilFunc), true},
		{"channel", reflect.ValueOf(nilChan), true},
		{"unsafe pointer", reflect.ValueOf(unsafe.Pointer(nil)), true},
		{"non-nil pointer", reflect.ValueOf(&stubExecutor{}), false},
		{"struct", reflect.ValueOf(struct{}{}), false},
		{"string", reflect.ValueOf("x"), false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := isNilValue(tt.val); got != tt.want {
				t.Fatalf("isNilValue(%v) = %v, want %v", tt.val.Kind(), got, tt.want)
			}
		})
	}
}

func TestNewRegistryAcceptsMaximumIDLength(t *testing.T) {
	id := strings.Repeat("a", MaxIDLen)
	reg, err := NewRegistry(Registration{ID: id, Executor: MockOrders{}})
	if err != nil {
		t.Fatalf("NewRegistry() error = %v", err)
	}
	if !reg.Has(id) {
		t.Fatalf("Lookup of a %d-character ID failed", MaxIDLen)
	}
}

func TestNewRegistryAllowsEmptyRegistrationList(t *testing.T) {
	reg, err := NewRegistry()
	if err != nil {
		t.Fatalf("NewRegistry() error = %v", err)
	}
	if reg.Len() != 0 {
		t.Fatalf("Len() = %d, want 0", reg.Len())
	}
	if reg.Has(MockOrdersID) {
		t.Fatal("Has() reports an ID in an empty registry")
	}
	if _, err := reg.Lookup(MockOrdersID); !errors.Is(err, ErrUnknownExecutor) {
		t.Fatalf("Lookup() error = %v, want %v", err, ErrUnknownExecutor)
	}

	var nilReg *Registry
	if nilReg.Len() != 0 || nilReg.Has(MockOrdersID) {
		t.Fatal("a nil registry must be empty")
	}
	if _, err := nilReg.Lookup(MockOrdersID); !errors.Is(err, ErrUnknownExecutor) {
		t.Fatalf("nil Registry Lookup() error = %v, want %v", err, ErrUnknownExecutor)
	}

	var zero Registry
	if _, err := zero.Lookup(MockOrdersID); !errors.Is(err, ErrUnknownExecutor) {
		t.Fatalf("zero Registry Lookup() error = %v, want %v", err, ErrUnknownExecutor)
	}
}

func TestRegistryLookupIsExact(t *testing.T) {
	reg := mustRegistry(t,
		Registration{ID: MockOrdersID, Executor: MockOrders{}},
		Registration{ID: MockPaymentsID, Executor: MockPayments{}},
	)
	for _, id := range []string{
		"", "Mock.orders", "MOCK.ORDERS", "mock.orders.extra", "mock", "mock.orders ",
		" mock.orders", "mock.payment", "mock.accounts",
	} {
		if reg.Has(id) {
			t.Errorf("Has(%q) = true, want false", id)
		}
		if _, err := reg.Lookup(id); !errors.Is(err, ErrUnknownExecutor) {
			t.Errorf("Lookup(%q) error = %v, want %v", id, err, ErrUnknownExecutor)
		}
	}
}

func TestRegistryIsImmutable(t *testing.T) {
	first := &stubExecutor{}
	regs := []Registration{{ID: MockOrdersID, Executor: first}}
	reg := mustRegistry(t, regs...)

	// Changing the caller's slice after construction must not affect the
	// registry built from it.
	regs[0] = Registration{ID: "mock.other", Executor: &stubExecutor{}}

	got, err := reg.Lookup(MockOrdersID)
	if err != nil {
		t.Fatalf("Lookup() error = %v", err)
	}
	if got != first {
		t.Fatal("registry changed after the caller mutated its registration slice")
	}
	if reg.Has("mock.other") {
		t.Fatal("registry picked up a registration added after construction")
	}
	if reg.Len() != 1 {
		t.Fatalf("Len() = %d, want 1", reg.Len())
	}
}

func TestRegistryConcurrentLookup(t *testing.T) {
	orders := &stubExecutor{}
	reg := mustRegistry(t, Registration{ID: MockOrdersID, Executor: orders})

	const goroutines = 16
	const iterations = 200
	var wg sync.WaitGroup
	wg.Add(goroutines)
	for i := 0; i < goroutines; i++ {
		go func() {
			defer wg.Done()
			for j := 0; j < iterations; j++ {
				got, err := reg.Lookup(MockOrdersID)
				if err != nil || got != orders {
					t.Errorf("Lookup(%q) = %v, %v", MockOrdersID, got, err)
					return
				}
				if _, err := reg.Lookup("mock.unknown"); !errors.Is(err, ErrUnknownExecutor) {
					t.Errorf("Lookup(unknown) error = %v, want %v", err, ErrUnknownExecutor)
					return
				}
				if !reg.Has(MockOrdersID) || reg.Len() != 1 {
					t.Error("Has() or Len() changed during concurrent lookups")
					return
				}
			}
		}()
	}
	wg.Wait()
}

func TestExecutionErrorsAreDistinguishable(t *testing.T) {
	reg := mustRegistry(t, Registration{ID: "mock.internal", Executor: &stubExecutor{err: ErrInternal}})
	exec, err := reg.Lookup("mock.internal")
	if err != nil {
		t.Fatalf("Lookup() error = %v", err)
	}
	_, err = exec.Execute(context.Background(), Input{})
	if !errors.Is(err, ErrInternal) {
		t.Fatalf("error = %v, want %v", err, ErrInternal)
	}
	if errors.Is(err, ErrInvalidInput) {
		t.Fatalf("internal error %v must not look like invalid input", err)
	}
}

func TestNewMockRegistry(t *testing.T) {
	reg, err := NewMockRegistry()
	if err != nil {
		t.Fatalf("NewMockRegistry() error = %v", err)
	}
	want := map[string]Executor{
		MockOrdersID:   MockOrders{},
		MockPaymentsID: MockPayments{},
		MockAccountsID: MockAccounts{},
	}
	if reg.Len() != len(want) {
		t.Fatalf("Len() = %d, want %d", reg.Len(), len(want))
	}
	for id, wantExec := range want {
		got, err := reg.Lookup(id)
		if err != nil {
			t.Fatalf("Lookup(%q) error = %v", id, err)
		}
		if got != wantExec {
			t.Errorf("Lookup(%q) returned %T, want %T", id, got, wantExec)
		}
	}
}
