package api

import (
	"net/http"
	"strings"
	"testing"
)

func TestApprovalDetailExposesOnlySnapshottedReviewFields(t *testing.T) {
	f := newReviewerFixture(t, 100)
	const secret = "UNREVIEWED-CANARY-5521"
	args := map[string]any{
		"tenant_id": "t_acme",
		"order_id":  "ord_1",
		"note":      secret,
	}
	a := f.createApproval(t, agentReader, "orders.lookup", args, 0)
	rec := f.do(t, http.MethodGet, approvalPath(a.ID), f.token, "")
	if rec.Code != http.StatusOK {
		t.Fatalf("detail: %d %s", rec.Code, rec.Body.String())
	}
	detail := decodeApprovalDetail(t, rec)
	if len(detail.Review) != 1 || detail.Review["order_id"] != "ord_1" {
		t.Fatalf("review = %#v", detail.Review)
	}
	if _, ok := detail.Review["tenant_id"]; ok {
		t.Fatal("a non-review field was exposed")
	}
	if strings.Contains(rec.Body.String(), secret) || strings.Contains(rec.Body.String(), f.token) {
		t.Fatalf("response exposed sensitive data: %s", rec.Body.String())
	}
	list := f.do(t, http.MethodGet, "/v1/approvals", f.token, "")
	if strings.Contains(list.Body.String(), secret) || strings.Contains(list.Body.String(), `"review"`) {
		t.Fatalf("list exposed review data: %s", list.Body.String())
	}

	args["order_id"] = "ord_2"
	after := decodeApprovalDetail(t, f.do(t, http.MethodGet, approvalPath(a.ID), f.token, ""))
	if after.Review["order_id"] != "ord_1" {
		t.Fatalf("review snapshot changed: %#v", after.Review)
	}
}
