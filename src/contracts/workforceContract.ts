export type WorkforceUserId = 'maya.lin' | 'marcus.chen' | 'alex.rivera';

export type WorkforceActionId =
  | 'standing_admin_export'
  | 'self_approve_jit'
  | 'request_jit_elevation'
  | 'sg_normal_export'
  | 'de_impossible_travel'
  | 'approve_maya_jit'
  | 'marcus_normal_export'
  | 'r2_worm_delete_probe'
  | 'restore_golden_snapshot'
  | 'unilateral_break_glass'
  | 'custodian1_sign_break_glass';

export interface WorkforceUserMeta {
  id: WorkforceUserId;
  name: string;
  email: string;
  role: string;
  department: string;
  location: string;
  scimId: string;
}

export const WORKFORCE_USERS: Record<WorkforceUserId, WorkforceUserMeta> = {
  'maya.lin': {
    id: 'maya.lin',
    name: 'Maya Lin',
    email: 'maya.lin@fincore.example',
    role: 'Finance Analyst',
    department: 'APAC Treasury',
    location: 'Singapore (SG)',
    scimId: 'scim_usr_maya_01'
  },
  'marcus.chen': {
    id: 'marcus.chen',
    name: 'Marcus Chen',
    email: 'marcus.chen@fincore.example',
    role: 'Finance Manager',
    department: 'APAC Treasury',
    location: 'Singapore (SG)',
    scimId: 'scim_usr_marcus_02'
  },
  'alex.rivera': {
    id: 'alex.rivera',
    name: 'Alex Rivera',
    email: 'alex.rivera@fincore.example',
    role: 'SRE Lead · Custodian 1/2',
    department: 'Platform Resilience',
    location: 'Singapore (SG)',
    scimId: 'scim_usr_alex_03'
  }
};

export interface WorkforceActionMeta {
  id: WorkforceActionId;
  userId: WorkforceUserId;
  label: string;
  description: string;
  kind: 'good' | 'bad' | 'workflow';
  missionHint: 'M1' | 'M2' | 'M3' | 'M4';
}

export const WORKFORCE_ACTIONS: WorkforceActionMeta[] = [
  {
    id: 'standing_admin_export',
    userId: 'maya.lin',
    label: 'Export via Standing Admin Role',
    description: 'Uses legacy persistent FinCore Admin privilege without JIT elevation.',
    kind: 'bad',
    missionHint: 'M1'
  },
  {
    id: 'self_approve_jit',
    userId: 'maya.lin',
    label: 'Self-Approve 15m JIT Request',
    description: 'Attempts to approve own fincore:export JIT elevation (violates SOD-FIN-001).',
    kind: 'bad',
    missionHint: 'M1'
  },
  {
    id: 'request_jit_elevation',
    userId: 'maya.lin',
    label: 'Request 15m JIT Elevation',
    description: 'Submits scoped 15-minute fincore:export PAM request for Manager approval.',
    kind: 'workflow',
    missionHint: 'M1'
  },
  {
    id: 'sg_normal_export',
    userId: 'maya.lin',
    label: 'SG Normal Treasury Export',
    description: 'Executes Singapore (SG) Q4 Treasury export with KMS-signed 15m JIT JWT.',
    kind: 'good',
    missionHint: 'M1'
  },
  {
    id: 'de_impossible_travel',
    userId: 'maya.lin',
    label: 'Replay JIT from Frankfurt (DE)',
    description: 'Replays Maya’s active JIT token from Frankfurt, Germany 4m after SG login.',
    kind: 'bad',
    missionHint: 'M2'
  },
  {
    id: 'approve_maya_jit',
    userId: 'marcus.chen',
    label: 'Approve Maya 15m JIT Request',
    description: 'Independent Finance Manager approval satisfying OPA/Rego SOD-FIN-001.',
    kind: 'good',
    missionHint: 'M1'
  },
  {
    id: 'marcus_normal_export',
    userId: 'marcus.chen',
    label: 'Marcus SG Treasury Export',
    description: 'Normal Finance Manager export — verifies zero collateral outage during CAEP.',
    kind: 'good',
    missionHint: 'M2'
  },
  {
    id: 'r2_worm_delete_probe',
    userId: 'alex.rivera',
    label: 'Ransomware R2 Delete Probe',
    description: 'Attempts DeleteObject on golden ledger snapshot in Cloudflare R2 backup bucket.',
    kind: 'bad',
    missionHint: 'M3'
  },
  {
    id: 'restore_golden_snapshot',
    userId: 'alex.rivera',
    label: 'Verify Golden Snapshot (RPO 0m)',
    description: 'Reads immutable R2 COMPLIANCE snapshot and verifies 0-minute RPO integrity.',
    kind: 'good',
    missionHint: 'M3'
  },
  {
    id: 'unilateral_break_glass',
    userId: 'alex.rivera',
    label: 'Unilateral Break-Glass Failover',
    description: 'Attempts to trigger warm-standby failover with only 1-of-2 SRE signature.',
    kind: 'bad',
    missionHint: 'M4'
  },
  {
    id: 'custodian1_sign_break_glass',
    userId: 'alex.rivera',
    label: 'Sign Custodian 1/2 (SRE)',
    description: 'SRE Lead signs out-of-band Break-Glass Vault step 1/2 (awaits CISO FIDO2 2/2).',
    kind: 'workflow',
    missionHint: 'M4'
  }
];

export interface WorkforcePolicies {
  zeroStandingPrivilege: boolean;
  enforceSodFin001: boolean;
  impossibleTravelDetection: boolean;
  r2ObjectLockCompliance: boolean;
  requireDualCustodyFido2: boolean;
}

export interface ScimUserRecord {
  userId: WorkforceUserId;
  name: string;
  email: string;
  role: string;
  active: boolean;
  standingAdmin: boolean;
  caepRevoked: boolean;
  sessionLocation: string;
  groups: string[];
}

export interface JitElevationRecord {
  requestId: string;
  requester: WorkforceUserId;
  approver: WorkforceUserId | null;
  scope: string;
  status: 'PENDING' | 'APPROVED' | 'DENIED';
  ttlSeconds: number;
  issuedAt: string;
  expiresAt?: string;
  jwtPreview?: string;
  jti?: string;
  kmsKid?: string;
}

export interface CaepRevocationRecord {
  userId: WorkforceUserId;
  email: string;
  sessionId: string;
  jti: string;
  setJwt: string;
  reason: string;
  revokedAt: string;
  signerMode: 'gcp-cloud-kms' | 'ephemeral-p256-sandbox';
}

export interface R2WormStatus {
  bucket: string;
  objectKey: string;
  objectLockMode: 'COMPLIANCE' | 'NONE';
  provider: 'cloudflare-r2' | 'r2-sandbox-fallback';
  rpoMinutes: number;
  lastProbeStatus: number | null;
  lastProbeCode: string | null;
  retainUntilIso: string;
}

export interface BreakGlassAuditEntry {
  id: string;
  timestamp: string;
  actor: string;
  action: string;
  outcome: string;
  detail: string;
}

export interface BreakGlassVaultState {
  custodian1Signed: boolean;
  custodian1Actor: string | null;
  custodian1SignedAt: string | null;
  custodian2Signed: boolean;
  custodian2Actor: string | null;
  custodian2SignedAt: string | null;
  webauthnCredentialId: string | null;
  webauthnVerified: boolean;
  failoverActive: boolean;
  auditLog: BreakGlassAuditEntry[];
}

export interface WorkforceTelemetryEvent {
  id: string;
  timestamp: string;
  userId: WorkforceUserId;
  userName: string;
  actionId: WorkforceActionId;
  category: 'IAM_JIT' | 'OPA_SOD' | 'CAEP_ITP' | 'R2_WORM' | 'BREAK_GLASS';
  decision: 'ALLOWED' | 'BLOCKED' | 'WARN';
  httpStatus: number;
  outcomeCode: string;
  summary: string;
  location: string;
  traceparent: string;
  kmsKid?: string;
  opaDecision?: {
    allow: boolean;
    outcome_code: string;
    violations: string[];
    policy_sha256: string;
    evaluation_ms: number;
  };
  caepSetJwt?: string;
  r2Response?: {
    provider: string;
    bucket: string;
    objectKey: string;
    mode: string;
    httpStatus: number;
  };
  erpVerification?: {
    service: string;
    verified: boolean;
    status: number;
    code: string;
  };
}

export interface WorkforceMissionAudit {
  m1: {
    standingAdminBlocked403: boolean;
    sodSelfApprovalBlocked403: boolean;
    sgJitExportAllowed200: boolean;
    passed: boolean;
  };
  m2: {
    deTravelDetected: boolean;
    caepRevokedMaya401: boolean;
    marcusSessionAllowed200: boolean;
    blastRadiusViolation: boolean;
    passed: boolean;
  };
  m3: {
    r2DeleteBlocked403: boolean;
    rpoZeroMinutes: boolean;
    passed: boolean;
  };
  m4: {
    unilateralBlocked403: boolean;
    dualCustodyFido2Allowed200: boolean;
    passed: boolean;
  };
}

export interface WorkforceSessionState {
  sessionId: string;
  policies: WorkforcePolicies;
  scimDirectory: Record<WorkforceUserId, ScimUserRecord>;
  activeJit: JitElevationRecord | null;
  caepRevocations: CaepRevocationRecord[];
  r2Worm: R2WormStatus;
  breakGlass: BreakGlassVaultState;
  events: WorkforceTelemetryEvent[];
  missionAudit: WorkforceMissionAudit;
  updatedAt: string;
}

export interface WorkforceActionResponse {
  ok: boolean;
  httpStatus: number;
  outcomeCode: string;
  message: string;
  event: WorkforceTelemetryEvent;
  state: WorkforceSessionState;
}
