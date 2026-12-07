package zerotrust.workforce

import rego.v1

# Default fail-closed decision
default allow := false

# Separation of Duties (SOD-FIN-001): Requester cannot approve their own JIT elevation
violation contains "SOD_SELF_APPROVAL_DENIED" if {
	input.policies.enforceSodFin001 == true
	input.operation == "jit_approve"
	lower(input.requester) == lower(input.approver)
}

# Zero Standing Privilege (ZSP-001): Standing admin export blocked when ZSP is enforced
violation contains "STANDING_PRIVILEGE_REVOKED" if {
	input.policies.zeroStandingPrivilege == true
	input.operation == "erp_export"
	input.auth.authMode == "STANDING_ADMIN"
}

# OpenID CAEP Continuous Access Evaluation (CAEP-001): Revoked sessions rejected (401)
violation contains "CAEP_SESSION_REVOKED" if {
	input.operation == "erp_export"
	input.auth.caepRevoked == true
}

# Impossible Travel Anomaly Detection (ITP-001)
violation contains "IMPOSSIBLE_TRAVEL_BLOCKED" if {
	input.policies.impossibleTravelDetection == true
	input.operation == "erp_export"
	input.context.impossibleTravel == true
	input.auth.caepRevoked == false
}

# Break-Glass 2-of-2 Dual-Custody Quorum (QUORUM-001)
violation contains "BREAK_GLASS_QUORUM_INCOMPLETE" if {
	input.policies.requireDualCustodyFido2 == true
	input.operation == "break_glass_failover"
	not all_custodians_signed
}

all_custodians_signed if {
	input.quorum.custodian1Signed == true
	input.quorum.custodian2Fido2Verified == true
}

allow if {
	count(violation) == 0
}

http_status := 200 if {
	allow
} else := 401 if {
	"CAEP_SESSION_REVOKED" in violation
} else := 403

outcome_code := "POLICY_ALLOWED" if {
	allow
} else := "CAEP_SESSION_REVOKED" if {
	"CAEP_SESSION_REVOKED" in violation
} else := "SOD_SELF_APPROVAL_DENIED" if {
	"SOD_SELF_APPROVAL_DENIED" in violation
} else := "STANDING_PRIVILEGE_REVOKED" if {
	"STANDING_PRIVILEGE_REVOKED" in violation
} else := "IMPOSSIBLE_TRAVEL_BLOCKED" if {
	"IMPOSSIBLE_TRAVEL_BLOCKED" in violation
} else := "BREAK_GLASS_QUORUM_INCOMPLETE" if {
	"BREAK_GLASS_QUORUM_INCOMPLETE" in violation
} else := "POLICY_DENIED"

decision := {
	"allow": allow,
	"http_status": http_status,
	"outcome_code": outcome_code,
	"violations": sort(violation),
	"rule_ids": ["SOD-FIN-001", "ZSP-001", "CAEP-001", "QUORUM-001"],
}
