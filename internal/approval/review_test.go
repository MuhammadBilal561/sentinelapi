package approval

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

func TestReviewDataIsSnapshottedAndDefensivelyCopied(t *testing.T) {
	mgr, _, _ := newHarness(t)
	tool := refundTool()
	tool.ReviewFields = []string{"meta", "order_id"}
	args := refundArguments()
	args["meta"] = map[string]any{"n": json.Number("1"), "list": []any{map[string]any{"n": json.Number("2")}}}
	args["unreviewed_secret"] = "must-not-appear"
	created, err := mgr.Create(Request{
		Decision: requireApproval(),
		Action:   Action{Principal: mustPrincipal(t, "support_bot"), Tool: tool, Arguments: args},
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(created.ReviewData) != 2 {
		t.Fatalf("review data = %#v", created.ReviewData)
	}
	if _, ok := created.ReviewData["unreviewed_secret"]; ok {
		t.Fatal("an unlisted argument was exposed")
	}

	args["meta"].(map[string]any)["n"] = json.Number("999")
	args["meta"].(map[string]any)["list"].([]any)[0].(map[string]any)["n"] = json.Number("999")
	stored, err := mgr.Get(created.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got := stored.ReviewData["meta"].(map[string]any)["n"]; got != json.Number("1") {
		t.Fatalf("mutating the caller changed review data: %v", got)
	}
	if got := stored.ReviewData["meta"].(map[string]any)["list"].([]any)[0].(map[string]any)["n"]; got != json.Number("2") {
		t.Fatalf("mutating the caller changed nested review data: %v", got)
	}

	stored.ReviewData["order_id"] = "ord_tampered"
	again, err := mgr.Get(created.ID)
	if err != nil {
		t.Fatal(err)
	}
	if again.ReviewData["order_id"] != "ord_1001" {
		t.Fatalf("returned review data aliases stored state: %v", again.ReviewData["order_id"])
	}
}

func TestListSummariesOmitsReviewDataAndReturnsCopies(t *testing.T) {
	mgr, _, _ := newHarness(t)
	created, err := mgr.Create(Request{Decision: requireApproval(), Action: mustAction(t)})
	if err != nil {
		t.Fatal(err)
	}
	list, err := mgr.ListSummaries()
	if err != nil {
		t.Fatal(err)
	}
	if len(list) != 1 || list[0].ID != created.ID {
		t.Fatalf("list = %+v", list)
	}
	if list[0].ReviewData != nil {
		t.Fatalf("summary contains review data: %#v", list[0].ReviewData)
	}
	list[0].Status = Consumed
	stored, err := mgr.Get(created.ID)
	if err != nil {
		t.Fatal(err)
	}
	if stored.Status != Pending {
		t.Fatalf("ListSummaries aliased stored state: %s", stored.Status)
	}
	if stored.ReviewData["order_id"] != "ord_1001" {
		t.Fatalf("Get review data = %v", stored.ReviewData["order_id"])
	}
}

func TestReviewDataSizeLimitFailsClosed(t *testing.T) {
	mgr, ledger, _ := newHarness(t)
	tool := refundTool()
	tool.ReviewFields = []string{"reason"}
	args := refundArguments()
	args["reason"] = strings.Repeat("a", MaxReviewDataBytes)
	if _, err := mgr.Create(Request{
		Decision: requireApproval(),
		Action:   Action{Principal: mustPrincipal(t, "support_bot"), Tool: tool, Arguments: args},
	}); !errors.Is(err, ErrReviewDataTooLarge) {
		t.Fatalf("Create error = %v, want ErrReviewDataTooLarge", err)
	}
	if ledger.Len() != 0 {
		t.Fatalf("oversized review data appended %d audit records", ledger.Len())
	}
}
