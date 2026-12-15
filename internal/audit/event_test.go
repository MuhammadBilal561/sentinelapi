package audit

import (
	"errors"
	"testing"
	"time"
)

func eventWith(eventType EventType, reason ReasonCode) Event {
	return Event{
		Type:              eventType,
		AgentID:           "support_bot",
		ToolName:          "payments.refund",
		ActionFingerprint: validEvent("apr_0000000000000001").ActionFingerprint,
		ReasonCode:        reason,
	}
}

func policyEvent(reason ReasonCode) Event {
	return eventWith(EventPolicyAllowed, reason)
}

func TestEveryValidEventReasonCombination(t *testing.T) {
	approvalBase := func(eventType EventType) Event {
		ev := validEvent("apr_0000000000000001")
		ev.Type = eventType
		if eventType == EventApprovalApproved || eventType == EventApprovalRejected {
			ev.ReviewerID = "reviewer_1"
		}
		return ev
	}
	cases := []struct {
		name string
		ev   Event
	}{
		{"approval requested", approvalBase(EventApprovalRequested)},
		{"approval approved", approvalBase(EventApprovalApproved)},
		{"approval rejected", approvalBase(EventApprovalRejected)},
		{"approval expired", approvalBase(EventApprovalExpired)},
		{"approval consumed", approvalBase(EventApprovalConsumed)},
		{"policy allowed", eventWith(EventPolicyAllowed, ReasonAllowed)},
		{"policy approval required", eventWith(EventPolicyApprovalRequired, ReasonApprovalRequired)},
		{"execution started", eventWith(EventExecutionStarted, ReasonExecutionStarted)},
		{"execution succeeded", eventWith(EventExecutionSucceeded, ReasonExecutionSucceeded)},
		{"execution failed", eventWith(EventExecutionFailed, ReasonExecutionFailed)},
		{"ownership allowed", eventWith(EventOwnershipAllowed, ReasonOwnershipAllowed)},
		{"ownership denied", eventWith(EventOwnershipDenied, ReasonOwnershipDenied)},
		{"ownership unavailable", eventWith(EventOwnershipUnavailable, ReasonOwnershipUnavailable)},
	}
	for _, reason := range []ReasonCode{
		ReasonEngineUnavailable, ReasonInvalidPrincipal, ReasonAgentNotConfigured,
		ReasonToolNotMapped, ReasonInvalidArguments, ReasonTenantMissing,
		ReasonTenantNotString, ReasonTenantNotAllowed, ReasonUnsupportedRisk,
	} {
		cases = append(cases, struct {
			name string
			ev   Event
		}{"policy denied " + string(reason), eventWith(EventPolicyDenied, reason)})
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if err := tc.ev.Validate(); err != nil {
				t.Fatalf("Validate() = %v", err)
			}
		})
	}
}

func TestInvalidEventReasonCombinations(t *testing.T) {
	policyAllowedWithTenantDenial := eventWith(EventPolicyAllowed, ReasonTenantNotAllowed)
	policyDeniedWithAllow := eventWith(EventPolicyDenied, ReasonAllowed)
	approvalRequiredWithExecution := eventWith(EventPolicyApprovalRequired, ReasonExecutionFailed)
	executionStartedWithAllow := eventWith(EventExecutionStarted, ReasonAllowed)
	executionSucceededWithStarted := eventWith(EventExecutionSucceeded, ReasonExecutionStarted)
	executionFailedWithApproval := eventWith(EventExecutionFailed, ReasonApprovalRequired)
	ownershipAllowedWithDenial := eventWith(EventOwnershipAllowed, ReasonOwnershipDenied)
	ownershipDeniedWithAllow := eventWith(EventOwnershipDenied, ReasonAllowed)
	approvalRequestedWithReason := validEvent("apr_0000000000000001")
	approvalRequestedWithReason.ReasonCode = ReasonAllowed
	cases := []struct {
		name string
		ev   Event
	}{
		{"policy allowed with tenant denial", policyAllowedWithTenantDenial},
		{"policy denied with allow", policyDeniedWithAllow},
		{"approval required with execution reason", approvalRequiredWithExecution},
		{"execution started with allow", executionStartedWithAllow},
		{"execution succeeded with started", executionSucceededWithStarted},
		{"execution failed with approval", executionFailedWithApproval},
		{"ownership allowed with denial", ownershipAllowedWithDenial},
		{"ownership denied with allow", ownershipDeniedWithAllow},
		{"approval event with reason", approvalRequestedWithReason},
		{"policy missing reason", eventWith(EventPolicyAllowed, "")},
		{"execution missing reason", eventWith(EventExecutionStarted, "")},
		{"unknown reason", eventWith(EventPolicyAllowed, ReasonCode("NOT_A_REASON"))},
		{"unknown event", eventWith(EventType("policy.unknown"), ReasonAllowed)},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if err := tc.ev.Validate(); !errors.Is(err, ErrInvalidEvent) {
				t.Fatalf("Validate() = %v, want ErrInvalidEvent", err)
			}
		})
	}
}

func TestReasonCodeIsPartOfTheRecordHash(t *testing.T) {
	at := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	missing := Record{Sequence: 1, At: at, Event: eventWith(EventPolicyDenied, ReasonTenantMissing), PreviousHash: GenesisHash}
	notAllowed := Record{Sequence: 1, At: at, Event: eventWith(EventPolicyDenied, ReasonTenantNotAllowed), PreviousHash: GenesisHash}
	missingHash, err := hashRecord(missing)
	if err != nil {
		t.Fatal(err)
	}
	notAllowedHash, err := hashRecord(notAllowed)
	if err != nil {
		t.Fatal(err)
	}
	if missingHash == notAllowedHash {
		t.Fatal("changing only the reason code did not change the record hash")
	}
}
