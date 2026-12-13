package api

import (
	"encoding/json"
	"net/http"
	"slices"
	"sort"
	"testing"
)

func TestApprovalListIsScopedAndStablyPaginated(t *testing.T) {
	f := newReviewerFixture(t, 100)
	inAgent := f.createApproval(t, agentReader, "orders.lookup",
		map[string]any{"tenant_id": "t_acme", "order_id": "ord_1"}, 0)
	inTool := f.createApproval(t, agentSupport, "payments.refund",
		map[string]any{"tenant_id": "t_acme", "order_id": "ord_2", "amount_cents": json.Number("500"), "reason": "x"}, 0)
	outAgent := f.createApproval(t, agentTester, "orders.lookup",
		map[string]any{"tenant_id": "t_acme", "order_id": "ord_3"}, 0)
	outTool := f.createApproval(t, agentSupport, "accounts.close",
		map[string]any{"tenant_id": "t_acme", "account_id": "acct_1", "reason": "x"}, 0)

	want := []string{inAgent.ID, inTool.ID}
	sort.Strings(want)

	all := decodeApprovalList(t, f.do(t, http.MethodGet, "/v1/approvals", f.token, ""))
	if len(all.Approvals) != 2 {
		t.Fatalf("approvals = %+v; out-of-scope: %s %s", all.Approvals, outAgent.ID, outTool.ID)
	}
	for i, a := range all.Approvals {
		if a.ID != want[i] {
			t.Fatalf("approval %d = %s, want %s", i, a.ID, want[i])
		}
	}

	first := decodeApprovalList(t, f.do(t, http.MethodGet, "/v1/approvals?limit=1", f.token, ""))
	if len(first.Approvals) != 1 || first.Approvals[0].ID != want[0] || first.NextCursor != want[0] {
		t.Fatalf("first page = %+v", first)
	}
	second := decodeApprovalList(t, f.do(t, http.MethodGet, "/v1/approvals?limit=1&cursor="+first.NextCursor, f.token, ""))
	if len(second.Approvals) != 1 || second.Approvals[0].ID != want[1] || second.NextCursor != "" {
		t.Fatalf("second page = %+v", second)
	}

	if got := decodeApprovalList(t, f.do(t, http.MethodGet, "/v1/approvals?agent_id="+agentReader, f.token, "")); len(got.Approvals) != 1 || got.Approvals[0].ID != inAgent.ID {
		t.Fatalf("agent filter = %+v", got)
	}
	if got := decodeApprovalList(t, f.do(t, http.MethodGet, "/v1/approvals?tool_name=payments.refund", f.token, "")); len(got.Approvals) != 1 || got.Approvals[0].ID != inTool.ID {
		t.Fatalf("tool filter = %+v", got)
	}
	if got := decodeApprovalList(t, f.do(t, http.MethodGet, "/v1/approvals?agent_id="+agentTester, f.token, "")); len(got.Approvals) != 0 {
		t.Fatalf("out-of-scope filter leaked approvals: %+v", got)
	}
	if got := decodeApprovalList(t, f.do(t, http.MethodGet, "/v1/approvals?status=APPROVED", f.token, "")); len(got.Approvals) != 0 {
		t.Fatalf("status filter = %+v", got)
	}
}

func listIDs(body approvalListBody) []string {
	ids := make([]string, len(body.Approvals))
	for i, a := range body.Approvals {
		ids[i] = a.ID
	}
	return ids
}

func sortedIDs(ids ...string) []string {
	out := append([]string(nil), ids...)
	sort.Strings(out)
	return out
}

func afterCursor(ids []string, cursor string) []string {
	out := make([]string, 0, len(ids))
	for _, id := range ids {
		if id > cursor {
			out = append(out, id)
		}
	}
	return out
}

func TestApprovalCursorIsScopeIsolatedAndFilterConsistent(t *testing.T) {
	f := newReviewerFixture(t, 100)
	readerA := f.createApproval(t, agentReader, "orders.lookup",
		map[string]any{"tenant_id": "t_acme", "order_id": "ord_1"}, 0)
	support := f.createApproval(t, agentSupport, "payments.refund",
		map[string]any{"tenant_id": "t_acme", "order_id": "ord_2", "amount_cents": json.Number("500"), "reason": "x"}, 0)
	readerB := f.createApproval(t, agentReader, "orders.lookup",
		map[string]any{"tenant_id": "t_acme", "order_id": "ord_3"}, 0)
	out := f.createApproval(t, agentTester, "orders.lookup",
		map[string]any{"tenant_id": "t_acme", "order_id": "ord_4"}, 0)

	all := sortedIDs(readerA.ID, support.ID, readerB.ID)
	reader := sortedIDs(readerA.ID, readerB.ID)

	t.Run("out-of-scope cursor is only a lexical bound", func(t *testing.T) {
		want := afterCursor(all, out.ID)
		got := decodeApprovalList(t, f.do(t, http.MethodGet,
			"/v1/approvals?limit=100&cursor="+out.ID, f.token, ""))
		if ids := listIDs(got); !slices.Equal(ids, want) {
			t.Fatalf("IDs = %v, want %v", ids, want)
		}
		for _, a := range got.Approvals {
			if a.ID == out.ID {
				t.Fatal("out-of-scope cursor approval was returned")
			}
			if (a.AgentID != agentReader && a.AgentID != agentSupport) ||
				(a.ToolName != "orders.lookup" && a.ToolName != "payments.refund") {
				t.Fatalf("out-of-scope approval metadata leaked: %+v", a)
			}
		}
	})

	t.Run("cursor approval excluded by agent filter", func(t *testing.T) {
		want := afterCursor(reader, support.ID)
		got := decodeApprovalList(t, f.do(t, http.MethodGet,
			"/v1/approvals?agent_id="+agentReader+"&cursor="+support.ID, f.token, ""))
		if ids := listIDs(got); !slices.Equal(ids, want) {
			t.Fatalf("IDs = %v, want %v", ids, want)
		}
	})

	t.Run("filter change reuses cursor as documented lower bound", func(t *testing.T) {
		first := decodeApprovalList(t, f.do(t, http.MethodGet, "/v1/approvals?limit=1", f.token, ""))
		if len(first.Approvals) != 1 || first.NextCursor != all[0] {
			t.Fatalf("first page = %+v", first)
		}
		want := afterCursor(reader, first.NextCursor)
		got := decodeApprovalList(t, f.do(t, http.MethodGet,
			"/v1/approvals?agent_id="+agentReader+"&cursor="+first.NextCursor, f.token, ""))
		if ids := listIDs(got); !slices.Equal(ids, want) {
			t.Fatalf("IDs = %v, want %v", ids, want)
		}
	})

	t.Run("pagination from out-of-scope cursor stays bounded", func(t *testing.T) {
		cursor := out.ID
		var collected []string
		for page := 0; page <= len(all); page++ {
			got := decodeApprovalList(t, f.do(t, http.MethodGet,
				"/v1/approvals?limit=1&cursor="+cursor, f.token, ""))
			collected = append(collected, listIDs(got)...)
			if got.NextCursor == "" {
				break
			}
			if got.NextCursor <= cursor {
				t.Fatalf("cursor did not advance: %s -> %s", cursor, got.NextCursor)
			}
			cursor = got.NextCursor
		}
		if want := afterCursor(all, out.ID); !slices.Equal(collected, want) {
			t.Fatalf("collected = %v, want %v", collected, want)
		}
	})
}
func TestApprovalListRejectsUnsafeQueries(t *testing.T) {
	f := newReviewerFixture(t, 100)
	for name, query := range map[string]string{
		"unknown":        "foo=1",
		"bad status":     "status=WAITING",
		"bad agent":      "agent_id=Bad%20Agent",
		"bad tool":       "tool_name=Bad%20Tool",
		"zero limit":     "limit=0",
		"large limit":    "limit=101",
		"text limit":     "limit=x",
		"duplicate":      "limit=1&limit=2",
		"bad cursor":     "cursor=not-an-approval",
		"reviewer spoof": "reviewer_id=mallory",
	} {
		t.Run(name, func(t *testing.T) {
			rec := f.do(t, http.MethodGet, approvalFilter(query), f.token, "")
			expectError(t, rec, http.StatusBadRequest, CodeInvalidRequest, "")
		})
	}
}

func TestReviewerCannotDecideOutOfScopeApproval(t *testing.T) {
	f := newReviewerFixture(t, 100)
	out := f.createApproval(t, agentTester, "orders.lookup",
		map[string]any{"tenant_id": "t_acme", "order_id": "ord_1"}, 0)
	for _, path := range []string{approvePath(out.ID), rejectPath(out.ID)} {
		expectError(t, f.do(t, http.MethodPost, path, f.token, ""), http.StatusNotFound, CodeApprovalNotFound, "")
	}
	stored, err := f.approvals.Get(out.ID)
	if err != nil {
		t.Fatal(err)
	}
	if stored.Status != "PENDING" {
		t.Fatalf("out-of-scope approval changed to %s", stored.Status)
	}
	if events := eventTypeStrings(f.ledger); len(events) != 1 || events[0] != "approval.requested" {
		t.Fatalf("events = %v", events)
	}
}

func TestApprovalDetailReturnsConsistentNotFoundForInaccessibleIDs(t *testing.T) {
	f := newReviewerFixture(t, 100)
	inScope := f.createApproval(t, agentReader, "orders.lookup",
		map[string]any{"tenant_id": "t_acme", "order_id": "ord_1"}, 0)
	if rec := f.do(t, http.MethodGet, approvalPath(inScope.ID), f.token, ""); rec.Code != http.StatusOK {
		t.Fatalf("in-scope detail: %d %s", rec.Code, rec.Body.String())
	}

	outAgent := f.createApproval(t, agentTester, "orders.lookup",
		map[string]any{"tenant_id": "t_acme", "order_id": "ord_2"}, 0)
	outTool := f.createApproval(t, agentSupport, "accounts.close",
		map[string]any{"tenant_id": "t_acme", "account_id": "acct_1", "reason": "x"}, 0)
	for name, id := range map[string]string{
		"other agent": outAgent.ID,
		"other tool":  outTool.ID,
		"nonexistent": "apr_ffffffffffffffff",
		"malformed":   "not-an-approval",
	} {
		t.Run(name, func(t *testing.T) {
			rec := f.do(t, http.MethodGet, approvalPath(id), f.token, "")
			expectError(t, rec, http.StatusNotFound, CodeApprovalNotFound, "")
			code, message := decodeErrorDetail(t, rec)
			spec, _ := errorSpecFor(CodeApprovalNotFound)
			if code != CodeApprovalNotFound || message != spec.Message {
				t.Fatalf("error = %s %q", code, message)
			}
		})
	}
}
