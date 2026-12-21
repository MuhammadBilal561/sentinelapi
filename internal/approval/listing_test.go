package approval

import (
	"context"
	"errors"
	"reflect"
	"sort"
	"testing"

	"github.com/MuhammadBilal561/sentinelapi/internal/registry"
)

func createListApproval(t *testing.T, mgr *Manager, principal string, tool registry.ToolInfo) Approval {
	t.Helper()
	p := mustPrincipal(t, principal)
	args := map[string]any{"tenant_id": "t_demo"}
	if tool.Name == "payments.refund" {
		args = refundArguments()
	}
	a, err := mgr.Create(Request{
		Decision: requireApproval(),
		Action:   Action{Principal: p, Tool: tool, Arguments: args},
	})
	if err != nil {
		t.Fatal(err)
	}
	return a
}

func listingFixture(t *testing.T) (*Manager, map[string]Approval) {
	t.Helper()
	mgr, _, _ := newHarness(t)
	payments := refundTool()
	orders := registry.ToolInfo{Name: "orders.lookup", Version: 1, Risk: registry.RiskRead, Executor: "mock.orders"}
	items := map[string]Approval{
		"a": createListApproval(t, mgr, "support_bot", payments),
		"b": createListApproval(t, mgr, "support_bot", payments),
		"c": createListApproval(t, mgr, "reader_bot", orders),
		"d": createListApproval(t, mgr, "reader_bot", orders),
		"e": createListApproval(t, mgr, "support_bot", orders),
		"f": createListApproval(t, mgr, "reader_bot", payments),
	}
	reviewer, _ := NewReviewer("reviewer_1")
	if _, err := mgr.Approve(items["b"].ID, reviewer); err != nil {
		t.Fatal(err)
	}
	if _, err := mgr.Reject(items["d"].ID, reviewer); err != nil {
		t.Fatal(err)
	}
	return mgr, items
}

func listingIDs(page ListPage) []string {
	out := make([]string, len(page.Approvals))
	for i, a := range page.Approvals {
		out[i] = a.ID
	}
	return out
}

func allFixtureIDs(items map[string]Approval) []string {
	ids := make([]string, 0, len(items))
	for _, a := range items {
		ids = append(ids, a.ID)
	}
	sort.Strings(ids)
	return ids
}

func TestListPageContextMemoryFilteringAndPaging(t *testing.T) {
	mgr, items := listingFixture(t)
	scope := ListOptions{
		AgentScope: []string{"support_bot", "reader_bot"},
		ToolScope:  []string{"payments.refund", "orders.lookup"},
	}
	all := allFixtureIDs(items)

	page, err := mgr.ListPageContext(context.Background(), scope)
	if err != nil {
		t.Fatal(err)
	}
	if got := listingIDs(page); !reflect.DeepEqual(got, all) || page.NextCursor != "" {
		t.Fatalf("all = %v, next %q", got, page.NextCursor)
	}

	filtered, err := mgr.ListPageContext(context.Background(), ListOptions{AgentScope: scope.AgentScope, ToolScope: scope.ToolScope, Status: Pending})
	if err != nil || len(filtered.Approvals) != 4 {
		t.Fatalf("pending = %v, %v", listingIDs(filtered), err)
	}
	filtered, err = mgr.ListPageContext(context.Background(), ListOptions{AgentScope: scope.AgentScope, ToolScope: scope.ToolScope, AgentID: "support_bot", ToolName: "orders.lookup"})
	if err != nil || len(filtered.Approvals) != 1 || filtered.Approvals[0].ID != items["e"].ID {
		t.Fatalf("narrowed = %v, %v", listingIDs(filtered), err)
	}
	filtered, err = mgr.ListPageContext(context.Background(), ListOptions{AgentScope: []string{"support_bot"}, ToolScope: scope.ToolScope, AgentID: "reader_bot"})
	if err != nil || len(filtered.Approvals) != 0 {
		t.Fatalf("filter widened scope: %v, %v", listingIDs(filtered), err)
	}

	first, _ := mgr.ListPageContext(context.Background(), ListOptions{AgentScope: scope.AgentScope, ToolScope: scope.ToolScope, Limit: 2})
	if !reflect.DeepEqual(listingIDs(first), all[:2]) || first.NextCursor != all[1] {
		t.Fatalf("first page = %v, next %q", listingIDs(first), first.NextCursor)
	}
	middle, _ := mgr.ListPageContext(context.Background(), ListOptions{AgentScope: scope.AgentScope, ToolScope: scope.ToolScope, Limit: 2, Cursor: first.NextCursor})
	if !reflect.DeepEqual(listingIDs(middle), all[2:4]) || middle.NextCursor != all[3] {
		t.Fatalf("middle page = %v, next %q", listingIDs(middle), middle.NextCursor)
	}
	final, _ := mgr.ListPageContext(context.Background(), ListOptions{AgentScope: scope.AgentScope, ToolScope: scope.ToolScope, Limit: 2, Cursor: middle.NextCursor})
	if !reflect.DeepEqual(listingIDs(final), all[4:]) || final.NextCursor != "" {
		t.Fatalf("final page = %v, next %q", listingIDs(final), final.NextCursor)
	}
}

func TestListPageContextAdminSemantics(t *testing.T) {
	mgr, items := listingFixture(t)
	page, err := mgr.ListPageContext(context.Background(), ListOptions{})
	if err != nil || len(page.Approvals) != 0 {
		t.Fatalf("empty scope = %v, %v", listingIDs(page), err)
	}
	if _, err := mgr.ListPageContext(context.Background(), ListOptions{AgentScope: []string{"Bad Agent"}, ToolScope: []string{"payments.refund"}}); !errors.Is(err, ErrInvalidScope) {
		t.Fatalf("invalid scope = %v", err)
	}
	for _, limit := range []int{-1, MaxListLimit + 1} {
		if _, err := mgr.ListPageContext(context.Background(), ListOptions{AgentScope: []string{"support_bot"}, ToolScope: []string{"payments.refund"}, Limit: limit}); !errors.Is(err, ErrInvalidListOptions) {
			t.Fatalf("limit %d error = %v", limit, err)
		}
	}
	if _, err := mgr.ListPageContext(context.Background(), ListOptions{AgentScope: []string{"support_bot"}, ToolScope: []string{"payments.refund"}, Cursor: "bad"}); !errors.Is(err, ErrInvalidListOptions) {
		t.Fatalf("bad cursor = %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := mgr.ListPageContext(ctx, ListOptions{AgentScope: []string{"support_bot"}, ToolScope: []string{"payments.refund"}}); !errors.Is(err, ErrUnavailable) || !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled error = %v", err)
	}
	page, err = mgr.ListPageContext(context.Background(), ListOptions{AgentScope: []string{"support_bot"}, ToolScope: []string{"payments.refund"}, Limit: MaxListLimit})
	if err != nil || len(page.Approvals) != 2 {
		t.Fatalf("support scope = %v, %v (fixture %v)", listingIDs(page), err, items)
	}
}

func TestListPageContextCopiesScope(t *testing.T) {
	options := ListOptions{AgentScope: []string{"support_bot"}, ToolScope: []string{"payments.refund"}, Limit: 1}
	normalized, err := options.Normalize()
	if err != nil {
		t.Fatal(err)
	}
	options.AgentScope[0] = "reader_bot"
	options.ToolScope[0] = "orders.lookup"
	if normalized.AgentScope[0] != "support_bot" || normalized.ToolScope[0] != "payments.refund" {
		t.Fatal("normalized options alias caller slices")
	}
}

func TestListPageContextMatchesLegacyListing(t *testing.T) {
	mgr, _ := listingFixture(t)
	options, _ := (ListOptions{AgentScope: []string{"support_bot", "reader_bot"}, ToolScope: []string{"payments.refund", "orders.lookup"}, Limit: 3}).Normalize()
	page, err := mgr.ListPageContext(context.Background(), options)
	if err != nil {
		t.Fatal(err)
	}
	legacy, err := mgr.ListSummaries()
	if err != nil {
		t.Fatal(err)
	}
	want := make([]string, 0, 4)
	for _, a := range legacy {
		if !inScope(options.AgentScope, a.AgentID) || !inScope(options.ToolScope, a.ToolName) || a.ID <= "" {
			continue
		}
		want = append(want, a.ID)
	}
	sort.Strings(want)
	if len(want) > options.Limit+1 {
		want = want[:options.Limit+1]
	}
	got := listingIDs(page)
	if len(got) > options.Limit {
		got = got[:options.Limit]
	}
	if !reflect.DeepEqual(got, want[:min(len(want), options.Limit)]) {
		t.Fatalf("page = %v, legacy = %v", got, want)
	}
}
