package zerotrust.workforce

import rego.v1

test_sod_blocks_self_approval if {
	res := decision with input as {
		"operation": "jit_approve",
		"requester": "maya.lin",
		"approver": "maya.lin",
		"policies": {
			"enforceSodFin001": true,
			"zeroStandingPrivilege": true,
			"impossibleTravelDetection": true,
			"requireDualCustodyFido2": true,
		},
		"auth": {"authMode": "JIT_JWT", "caepRevoked": false},
		"context": {"impossibleTravel": false},
		"quorum": {"custodian1Signed": false, "custodian2Fido2Verified": false},
	}
	res.allow == false
	res.http_status == 403
	res.outcome_code == "SOD_SELF_APPROVAL_DENIED"
}

test_sod_allows_manager_approval if {
	res := decision with input as {
		"operation": "jit_approve",
		"requester": "maya.lin",
		"approver": "marcus.chen",
		"policies": {
			"enforceSodFin001": true,
			"zeroStandingPrivilege": true,
			"impossibleTravelDetection": true,
			"requireDualCustodyFido2": true,
		},
		"auth": {"authMode": "JIT_JWT", "caepRevoked": false},
		"context": {"impossibleTravel": false},
		"quorum": {"custodian1Signed": false, "custodian2Fido2Verified": false},
	}
	res.allow == true
	res.http_status == 200
}

test_zsp_blocks_standing_admin if {
	res := decision with input as {
		"operation": "erp_export",
		"requester": "maya.lin",
		"approver": "",
		"policies": {
			"enforceSodFin001": true,
			"zeroStandingPrivilege": true,
			"impossibleTravelDetection": true,
			"requireDualCustodyFido2": true,
		},
		"auth": {"authMode": "STANDING_ADMIN", "caepRevoked": false},
		"context": {"impossibleTravel": false},
		"quorum": {"custodian1Signed": false, "custodian2Fido2Verified": false},
	}
	res.allow == false
	res.http_status == 403
	res.outcome_code == "STANDING_PRIVILEGE_REVOKED"
}

test_caep_revoked_returns_401 if {
	res := decision with input as {
		"operation": "erp_export",
		"requester": "maya.lin",
		"approver": "marcus.chen",
		"policies": {
			"enforceSodFin001": true,
			"zeroStandingPrivilege": true,
			"impossibleTravelDetection": true,
			"requireDualCustodyFido2": true,
		},
		"auth": {"authMode": "JIT_JWT", "caepRevoked": true},
		"context": {"impossibleTravel": true},
		"quorum": {"custodian1Signed": false, "custodian2Fido2Verified": false},
	}
	res.allow == false
	res.http_status == 401
	res.outcome_code == "CAEP_SESSION_REVOKED"
}

test_quorum_blocks_unilateral_and_allows_2of2 if {
	denied := decision with input as {
		"operation": "break_glass_failover",
		"requester": "alex.rivera",
		"approver": "",
		"policies": {
			"enforceSodFin001": true,
			"zeroStandingPrivilege": true,
			"impossibleTravelDetection": true,
			"requireDualCustodyFido2": true,
		},
		"auth": {"authMode": "BREAK_GLASS", "caepRevoked": false},
		"context": {"impossibleTravel": false},
		"quorum": {"custodian1Signed": true, "custodian2Fido2Verified": false},
	}
	denied.allow == false
	denied.http_status == 403
	denied.outcome_code == "BREAK_GLASS_QUORUM_INCOMPLETE"

	allowed := decision with input as {
		"operation": "break_glass_failover",
		"requester": "alex.rivera",
		"approver": "ciso.fido2",
		"policies": {
			"enforceSodFin001": true,
			"zeroStandingPrivilege": true,
			"impossibleTravelDetection": true,
			"requireDualCustodyFido2": true,
		},
		"auth": {"authMode": "BREAK_GLASS", "caepRevoked": false},
		"context": {"impossibleTravel": false},
		"quorum": {"custodian1Signed": true, "custodian2Fido2Verified": true},
	}
	allowed.allow == true
	allowed.http_status == 200
}
