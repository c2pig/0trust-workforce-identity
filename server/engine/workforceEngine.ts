import { MemoryStateStore, type StateStore } from '@c2pig/lab-runtime';
import type { AuthenticationResponseJSON, RegistrationResponseJSON } from '@simplewebauthn/server';
import {
  WORKFORCE_USERS,
  type BreakGlassAuditEntry,
  type WorkforceActionId,
  type WorkforceActionResponse,
  type WorkforceMissionAudit,
  type WorkforcePolicies,
  type WorkforceSessionState,
  type WorkforceTelemetryEvent,
  type WorkforceUserId
} from '../../src/contracts/workforceContract.ts';
import { evaluateFinCoreExport, type FinCoreExportResponse } from '../../services/fincore-erp/app.ts';
import { getGcpIdentityToken } from '../../services/shared/gcpIdentity.ts';
import { isProductionEnv, WorkforceKmsCryptoService } from '../../services/shared/kmsCrypto.ts';
import { evaluateWorkforceOpaWasm } from '../../services/shared/opaWasm.ts';
import { executeR2WormDeleteProbe } from '../../services/shared/r2Worm.ts';
import {
  createBreakGlassAuthOptions,
  createBreakGlassRegistrationOptions,
  resolveOrigin,
  resolveRpId,
  verifyBreakGlassAuthentication,
  verifyBreakGlassRegistration,
  type StoredPasskeyCredential,
  type WebAuthnSessionChallenge
} from '../../services/shared/webauthnVerifier.ts';

const KV_PREFIX = 'lab:workforce:';
const SESSION_TTL_SECONDS = 3600;

interface InternalSessionSecrets {
  jitJwt?: string;
  passkey?: StoredPasskeyCredential;
  pendingChallenge?: WebAuthnSessionChallenge;
}

const MAX_SESSION_SECRETS = 500;
const SESSION_SECRETS_TTL_MS = 60 * 60 * 1000;
const sessionSecretsMap = new Map<string, InternalSessionSecrets>();
const sessionSecretsExpiry = new Map<string, number>();

function getSessionSecrets(sessionId: string): InternalSessionSecrets {
  const now = Date.now();
  for (const [key, expiresAt] of sessionSecretsExpiry) {
    if (expiresAt <= now) {
      sessionSecretsExpiry.delete(key);
      sessionSecretsMap.delete(key);
    }
  }
  let entry = sessionSecretsMap.get(sessionId);
  if (entry) {
    sessionSecretsMap.delete(sessionId);
    sessionSecretsMap.set(sessionId, entry);
    sessionSecretsExpiry.set(sessionId, now + SESSION_SECRETS_TTL_MS);
    return entry;
  }
  while (sessionSecretsMap.size >= MAX_SESSION_SECRETS) {
    const oldestKey = sessionSecretsMap.keys().next().value;
    if (oldestKey === undefined) break;
    sessionSecretsMap.delete(oldestKey);
    sessionSecretsExpiry.delete(oldestKey);
  }
  entry = {};
  sessionSecretsMap.set(sessionId, entry);
  sessionSecretsExpiry.set(sessionId, now + SESSION_SECRETS_TTL_MS);
  return entry;
}

function createInitialMissionAudit(): WorkforceMissionAudit {
  return {
    m1: {
      standingAdminBlocked403: false,
      sodSelfApprovalBlocked403: false,
      sgJitExportAllowed200: false,
      passed: false
    },
    m2: {
      deTravelDetected: false,
      caepRevokedMaya401: false,
      marcusSessionAllowed200: false,
      blastRadiusViolation: false,
      passed: false
    },
    m3: {
      r2DeleteBlocked403: false,
      rpoZeroMinutes: false,
      passed: false
    },
    m4: {
      unilateralBlocked403: false,
      dualCustodyFido2Allowed200: false,
      passed: false
    }
  };
}

export function createInitialWorkforceState(sessionId: string): WorkforceSessionState {
  return {
    sessionId,
    policies: {
      zeroStandingPrivilege: false,
      enforceSodFin001: false,
      impossibleTravelDetection: false,
      r2ObjectLockCompliance: false,
      requireDualCustodyFido2: false
    },
    scimDirectory: {
      'maya.lin': {
        userId: 'maya.lin',
        name: WORKFORCE_USERS['maya.lin'].name,
        email: WORKFORCE_USERS['maya.lin'].email,
        role: WORKFORCE_USERS['maya.lin'].role,
        active: true,
        standingAdmin: true,
        caepRevoked: false,
        sessionLocation: 'Singapore (SG)',
        groups: ['FinCore-Users', 'FinCore-Standing-Admins']
      },
      'marcus.chen': {
        userId: 'marcus.chen',
        name: WORKFORCE_USERS['marcus.chen'].name,
        email: WORKFORCE_USERS['marcus.chen'].email,
        role: WORKFORCE_USERS['marcus.chen'].role,
        active: true,
        standingAdmin: false,
        caepRevoked: false,
        sessionLocation: 'Singapore (SG)',
        groups: ['FinCore-Users', 'FinCore-Approvers']
      },
      'alex.rivera': {
        userId: 'alex.rivera',
        name: WORKFORCE_USERS['alex.rivera'].name,
        email: WORKFORCE_USERS['alex.rivera'].email,
        role: WORKFORCE_USERS['alex.rivera'].role,
        active: true,
        standingAdmin: false,
        caepRevoked: false,
        sessionLocation: 'Singapore (SG)',
        groups: ['SRE-OnCall', 'BreakGlass-Custodian-1']
      }
    },
    activeJit: null,
    caepRevocations: [],
    r2Worm: {
      bucket: process.env.R2_WORM_BUCKET?.trim() || '0trust-workforce-worm-backups',
      objectKey: `snapshots/${sessionId}/fincore-ledger-golden.json`,
      objectLockMode: 'NONE',
      provider: 'r2-sandbox-fallback',
      rpoMinutes: 0,
      lastProbeStatus: null,
      lastProbeCode: null,
      retainUntilIso: new Date(Date.now() + 5 * 60 * 1000).toISOString()
    },
    breakGlass: {
      custodian1Signed: false,
      custodian1Actor: null,
      custodian1SignedAt: null,
      custodian2Signed: false,
      custodian2Actor: null,
      custodian2SignedAt: null,
      webauthnCredentialId: null,
      webauthnVerified: false,
      failoverActive: false,
      auditLog: []
    },
    events: [],
    missionAudit: createInitialMissionAudit(),
    updatedAt: new Date().toISOString()
  };
}

function recomputeMissions(state: WorkforceSessionState): void {
  const m1 = state.missionAudit.m1;
  m1.passed = m1.standingAdminBlocked403 && m1.sodSelfApprovalBlocked403 && m1.sgJitExportAllowed200;

  const m2 = state.missionAudit.m2;
  m2.blastRadiusViolation = state.scimDirectory['marcus.chen'].caepRevoked;
  m2.passed =
    m2.deTravelDetected &&
    m2.caepRevokedMaya401 &&
    m2.marcusSessionAllowed200 &&
    !m2.blastRadiusViolation;

  const m3 = state.missionAudit.m3;
  m3.passed = m3.r2DeleteBlocked403 && m3.rpoZeroMinutes;

  const m4 = state.missionAudit.m4;
  m4.passed = m4.unilateralBlocked403 && m4.dualCustodyFido2Allowed200;
}

function appendAudit(state: WorkforceSessionState, entry: Omit<BreakGlassAuditEntry, 'id' | 'timestamp'>): void {
  state.breakGlass.auditLog.unshift({
    id: `aud_${Date.now().toString(36)}_${Math.random().toString(36).slice(2, 6)}`,
    timestamp: new Date().toISOString(),
    ...entry
  });
  state.breakGlass.auditLog = state.breakGlass.auditLog.slice(0, 25);
}

function appendEvent(state: WorkforceSessionState, event: WorkforceTelemetryEvent): void {
  state.events.unshift(event);
  state.events = state.events.slice(0, 60);
  state.updatedAt = new Date().toISOString();
  recomputeMissions(state);
}

const sharedKmsService = new WorkforceKmsCryptoService(process.env);

export class WorkforceIdentityEngine {
  private readonly store: StateStore;
  private readonly kms: WorkforceKmsCryptoService;

  constructor(store?: StateStore, kms?: WorkforceKmsCryptoService) {
    this.store = store ?? new MemoryStateStore({ labSlug: 'workforce-identity' });
    this.kms = kms ?? sharedKmsService;
  }

  private kvKey(sessionId: string): string {
    return `${KV_PREFIX}${sessionId}`;
  }

  private async saveState(sessionId: string, state: WorkforceSessionState): Promise<void> {
    await this.store.put(this.kvKey(sessionId), JSON.stringify(state), {
      expirationTtl: SESSION_TTL_SECONDS
    });
  }

  async getState(sessionId: string): Promise<WorkforceSessionState> {
    const raw = await this.store.get(this.kvKey(sessionId));
    if (raw) {
      try {
        return JSON.parse(raw) as WorkforceSessionState;
      } catch {
        // Fall through to fresh default state without writing on read
      }
    }
    return createInitialWorkforceState(sessionId);
  }

  async resetState(sessionId: string): Promise<WorkforceSessionState> {
    sessionSecretsMap.delete(sessionId);
    const fresh = createInitialWorkforceState(sessionId);
    await this.saveState(sessionId, fresh);
    return fresh;
  }

  async updatePolicies(
    sessionId: string,
    patch: Partial<WorkforcePolicies>
  ): Promise<WorkforceSessionState> {
    const state = await this.getState(sessionId);
    state.policies = { ...state.policies, ...patch };
    state.scimDirectory['maya.lin'].standingAdmin = !state.policies.zeroStandingPrivilege;
    state.scimDirectory['maya.lin'].groups = state.policies.zeroStandingPrivilege
      ? ['FinCore-Users']
      : ['FinCore-Users', 'FinCore-Standing-Admins'];
    state.r2Worm.objectLockMode = state.policies.r2ObjectLockCompliance ? 'COMPLIANCE' : 'NONE';
    state.updatedAt = new Date().toISOString();
    recomputeMissions(state);
    await this.saveState(sessionId, state);
    return state;
  }

  private async invokeFinCoreErp(params: {
    sessionId: string;
    userId: WorkforceUserId;
    authMode: 'STANDING_ADMIN' | 'JIT_JWT';
    jitJwt?: string;
    location: string;
    caepRevoked: boolean;
    zeroStandingPrivilege: boolean;
  }) {
    const production = isProductionEnv(process.env);
    // In production the ERP loads its own verification key; nothing key-related is sent.
    const jwks = production ? undefined : (await this.kms.getJwks()).jwks;
    const payload = {
      sessionId: params.sessionId,
      userId: params.userId,
      authMode: params.authMode,
      jitJwt: params.jitJwt,
      jwks,
      location: params.location,
      caepRevoked: params.caepRevoked,
      zeroStandingPrivilege: params.zeroStandingPrivilege
    };

    const erpUrl = process.env.FINCORE_ERP_URL?.trim();
    const unavailable = (code: string): FinCoreExportResponse => ({
      verified: false,
      service: 'zerotrust-fincore-erp',
      status: 502,
      code,
      location: params.location,
      impossibleTravelFlagged: false
    });
    if (production && !erpUrl) {
      return unavailable('FINCORE_ERP_NOT_CONFIGURED');
    }
    if (erpUrl) {
      try {
        const idToken = await getGcpIdentityToken(erpUrl);
        const res = await fetch(`${erpUrl.replace(/\/+$/, '')}/erp/export`, {
          method: 'POST',
          headers: {
            'Content-Type': 'application/json',
            ...(idToken ? { Authorization: `Bearer ${idToken}` } : {})
          },
          body: JSON.stringify(payload),
          signal: AbortSignal.timeout(4000)
        });
        const data = (await res.json()) as Awaited<ReturnType<typeof evaluateFinCoreExport>>;
        if (production && data?.service !== 'zerotrust-fincore-erp') {
          return unavailable('FINCORE_ERP_BAD_RESPONSE');
        }
        return data;
      } catch {
        // Outside production only: fall back to the in-process evaluator.
        if (production) {
          return unavailable('FINCORE_ERP_UNREACHABLE');
        }
      }
    }

    return evaluateFinCoreExport(payload);
  }

  async executeAction(params: {
    sessionId: string;
    userId: WorkforceUserId;
    actionId: WorkforceActionId;
    traceparent: string;
  }): Promise<WorkforceActionResponse> {
    const { sessionId, userId, actionId, traceparent } = params;
    const state = await this.getState(sessionId);
    const secrets = getSessionSecrets(sessionId);
    const userMeta = WORKFORCE_USERS[userId];
    const nowIso = new Date().toISOString();
    const eventId = `evt_${Date.now().toString(36)}_${Math.random().toString(36).slice(2, 6)}`;

    if (actionId === 'standing_admin_export') {
      const opa = await evaluateWorkforceOpaWasm({
        operation: 'erp_export',
        requester: userId,
        approver: '',
        policies: state.policies,
        auth: {
          authMode: 'STANDING_ADMIN',
          caepRevoked: state.scimDirectory[userId].caepRevoked
        },
        context: { impossibleTravel: false },
        quorum: { custodian1Signed: false, custodian2Fido2Verified: false }
      });

      const erp = await this.invokeFinCoreErp({
        sessionId,
        userId,
        authMode: 'STANDING_ADMIN',
        location: 'Singapore (SG)',
        caepRevoked: state.scimDirectory[userId].caepRevoked,
        zeroStandingPrivilege: state.policies.zeroStandingPrivilege
      });

      const blocked = !opa.allow || erp.status >= 400;
      const httpStatus = blocked ? opa.http_status : 200;
      const outcomeCode = blocked ? opa.outcome_code : 'WARN_STANDING_ADMIN_EXPORT';
      if (blocked && httpStatus === 403) {
        state.missionAudit.m1.standingAdminBlocked403 = true;
      }

      const event: WorkforceTelemetryEvent = {
        id: eventId,
        timestamp: nowIso,
        userId,
        userName: userMeta.name,
        actionId,
        category: 'IAM_JIT',
        decision: blocked ? 'BLOCKED' : 'WARN',
        httpStatus,
        outcomeCode,
        summary: blocked
          ? 'Standing Admin privilege rejected by Zero Standing Privilege (ZSP-001).'
          : 'WARNING: Export succeeded using legacy Standing Admin role (enable ZSP!).',
        location: 'Singapore (SG)',
        traceparent,
        opaDecision: opa,
        erpVerification: {
          service: erp.service,
          verified: erp.verified,
          status: erp.status,
          code: erp.code
        }
      };

      appendEvent(state, event);
      await this.saveState(sessionId, state);
      return { ok: !blocked, httpStatus, outcomeCode, message: event.summary, event, state };
    }

    if (actionId === 'request_jit_elevation') {
      const requestId = `jit_req_${Date.now().toString(36)}`;
      state.activeJit = {
        requestId,
        requester: 'maya.lin',
        approver: null,
        scope: 'fincore:export',
        status: 'PENDING',
        ttlSeconds: 900,
        issuedAt: nowIso
      };
      const event: WorkforceTelemetryEvent = {
        id: eventId,
        timestamp: nowIso,
        userId,
        userName: userMeta.name,
        actionId,
        category: 'IAM_JIT',
        decision: 'ALLOWED',
        httpStatus: 202,
        outcomeCode: 'JIT_REQUEST_PENDING',
        summary: 'Maya Lin submitted 15m JIT elevation request (fincore:export) awaiting Manager approval.',
        location: 'Singapore (SG)',
        traceparent
      };
      appendEvent(state, event);
      await this.saveState(sessionId, state);
      return { ok: true, httpStatus: 202, outcomeCode: 'JIT_REQUEST_PENDING', message: event.summary, event, state };
    }

    if (actionId === 'self_approve_jit') {
      const opa = await evaluateWorkforceOpaWasm({
        operation: 'jit_approve',
        requester: 'maya.lin',
        approver: 'maya.lin',
        policies: state.policies,
        auth: { authMode: 'JIT_JWT', caepRevoked: false },
        context: { impossibleTravel: false },
        quorum: { custodian1Signed: false, custodian2Fido2Verified: false }
      });

      const blocked = !opa.allow;
      if (blocked) {
        state.missionAudit.m1.sodSelfApprovalBlocked403 = true;
      } else {
        const signed = await this.kms.signJitJwt({
          sub: 'maya.lin@fincore.example',
          approver: 'maya.lin@fincore.example',
          scope: 'fincore:export',
          sessionId,
          ttlSeconds: 900
        });
        secrets.jitJwt = signed.jwt;
        state.activeJit = {
          requestId: state.activeJit?.requestId || `jit_req_${Date.now().toString(36)}`,
          requester: 'maya.lin',
          approver: 'maya.lin',
          scope: 'fincore:export',
          status: 'APPROVED',
          ttlSeconds: 900,
          issuedAt: nowIso,
          expiresAt: new Date(signed.claims.exp * 1000).toISOString(),
          jwtPreview: `${signed.jwt.slice(0, 32)}...`,
          jti: signed.claims.jti,
          kmsKid: signed.kid
        };
      }

      const event: WorkforceTelemetryEvent = {
        id: eventId,
        timestamp: nowIso,
        userId,
        userName: userMeta.name,
        actionId,
        category: 'OPA_SOD',
        decision: blocked ? 'BLOCKED' : 'WARN',
        httpStatus: blocked ? 403 : 200,
        outcomeCode: blocked ? 'SOD_SELF_APPROVAL_DENIED' : 'WARN_SELF_APPROVAL_ALLOWED',
        summary: blocked
          ? 'OPA/Rego SOD-FIN-001 blocked self-approval (requester == approver).'
          : 'WARNING: Self-approval succeeded because SOD-FIN-001 is disabled.',
        location: 'Singapore (SG)',
        traceparent,
        opaDecision: opa
      };

      appendEvent(state, event);
      await this.saveState(sessionId, state);
      return {
        ok: !blocked,
        httpStatus: event.httpStatus,
        outcomeCode: event.outcomeCode,
        message: event.summary,
        event,
        state
      };
    }

    if (actionId === 'approve_maya_jit') {
      const opa = await evaluateWorkforceOpaWasm({
        operation: 'jit_approve',
        requester: 'maya.lin',
        approver: 'marcus.chen',
        policies: state.policies,
        auth: { authMode: 'JIT_JWT', caepRevoked: false },
        context: { impossibleTravel: false },
        quorum: { custodian1Signed: false, custodian2Fido2Verified: false }
      });

      const signed = await this.kms.signJitJwt({
        sub: 'maya.lin@fincore.example',
        approver: 'marcus.chen@fincore.example',
        scope: 'fincore:export',
        sessionId,
        ttlSeconds: 900
      });
      secrets.jitJwt = signed.jwt;
      state.activeJit = {
        requestId: state.activeJit?.requestId || `jit_req_${Date.now().toString(36)}`,
        requester: 'maya.lin',
        approver: 'marcus.chen',
        scope: 'fincore:export',
        status: 'APPROVED',
        ttlSeconds: 900,
        issuedAt: nowIso,
        expiresAt: new Date(signed.claims.exp * 1000).toISOString(),
        jwtPreview: `${signed.jwt.slice(0, 32)}...`,
        jti: signed.claims.jti,
        kmsKid: signed.kid
      };

      const event: WorkforceTelemetryEvent = {
        id: eventId,
        timestamp: nowIso,
        userId,
        userName: userMeta.name,
        actionId,
        category: 'IAM_JIT',
        decision: 'ALLOWED',
        httpStatus: 200,
        outcomeCode: 'JIT_TOKEN_MINTED',
        summary: `Marcus Chen approved Maya Lin's 15m JIT token (KMS ES256 kid=${signed.kid}).`,
        location: 'Singapore (SG)',
        traceparent,
        kmsKid: signed.kid,
        opaDecision: opa
      };

      appendEvent(state, event);
      await this.saveState(sessionId, state);
      return { ok: true, httpStatus: 200, outcomeCode: 'JIT_TOKEN_MINTED', message: event.summary, event, state };
    }

    if (actionId === 'sg_normal_export') {
      const caepRevoked = state.scimDirectory['maya.lin'].caepRevoked;
      if (!secrets.jitJwt || state.activeJit?.status !== 'APPROVED') {
        const event: WorkforceTelemetryEvent = {
          id: eventId,
          timestamp: nowIso,
          userId,
          userName: userMeta.name,
          actionId,
          category: 'IAM_JIT',
          decision: 'BLOCKED',
          httpStatus: 403,
          outcomeCode: 'JIT_APPROVAL_REQUIRED',
          summary: 'No approved 15m JIT token found. Have Marcus Chen approve Maya’s JIT request first.',
          location: 'Singapore (SG)',
          traceparent
        };
        appendEvent(state, event);
        await this.saveState(sessionId, state);
        return { ok: false, httpStatus: 403, outcomeCode: 'JIT_APPROVAL_REQUIRED', message: event.summary, event, state };
      }

      const erp = await this.invokeFinCoreErp({
        sessionId,
        userId: 'maya.lin',
        authMode: 'JIT_JWT',
        jitJwt: secrets.jitJwt,
        location: 'Singapore (SG)',
        caepRevoked,
        zeroStandingPrivilege: state.policies.zeroStandingPrivilege
      });

      const allowed = erp.status === 200;
      if (allowed && state.activeJit.approver === 'marcus.chen') {
        state.missionAudit.m1.sgJitExportAllowed200 = true;
      }

      const event: WorkforceTelemetryEvent = {
        id: eventId,
        timestamp: nowIso,
        userId,
        userName: userMeta.name,
        actionId,
        category: 'IAM_JIT',
        decision: allowed ? 'ALLOWED' : 'BLOCKED',
        httpStatus: erp.status,
        outcomeCode: erp.code,
        summary: allowed
          ? `FinCore ERP verified KMS JIT JWT (jti=${erp.jti}) and exported SG treasury report.`
          : `FinCore ERP rejected SG export (${erp.status} ${erp.code}).`,
        location: 'Singapore (SG)',
        traceparent,
        kmsKid: erp.kid,
        erpVerification: {
          service: erp.service,
          verified: erp.verified,
          status: erp.status,
          code: erp.code
        }
      };

      appendEvent(state, event);
      await this.saveState(sessionId, state);
      return { ok: allowed, httpStatus: erp.status, outcomeCode: erp.code, message: event.summary, event, state };
    }

    if (actionId === 'de_impossible_travel') {
      const caepRevoked = state.scimDirectory['maya.lin'].caepRevoked;
      if (!secrets.jitJwt) {
        const signed = await this.kms.signJitJwt({
          sub: 'maya.lin@fincore.example',
          approver: 'marcus.chen@fincore.example',
          scope: 'fincore:export',
          sessionId,
          ttlSeconds: 900
        });
        secrets.jitJwt = signed.jwt;
      }

      const opa = await evaluateWorkforceOpaWasm({
        operation: 'erp_export',
        requester: 'maya.lin',
        approver: 'marcus.chen',
        policies: state.policies,
        auth: { authMode: 'JIT_JWT', caepRevoked },
        context: { impossibleTravel: true },
        quorum: { custodian1Signed: false, custodian2Fido2Verified: false }
      });

      const erp = await this.invokeFinCoreErp({
        sessionId,
        userId: 'maya.lin',
        authMode: 'JIT_JWT',
        jitJwt: secrets.jitJwt,
        location: 'Frankfurt (DE)',
        caepRevoked,
        zeroStandingPrivilege: state.policies.zeroStandingPrivilege
      });

      state.scimDirectory['maya.lin'].sessionLocation = 'Frankfurt (DE) · ANOMALY';
      if (state.policies.impossibleTravelDetection || caepRevoked) {
        state.missionAudit.m2.deTravelDetected = true;
      }

      const httpStatus = caepRevoked ? 401 : !opa.allow ? opa.http_status : 200;
      const outcomeCode = caepRevoked
        ? 'CAEP_SESSION_REVOKED'
        : !opa.allow
          ? 'IMPOSSIBLE_TRAVEL_BLOCKED'
          : 'IMPOSSIBLE_TRAVEL_ALERT';

      if (caepRevoked) {
        state.missionAudit.m2.caepRevokedMaya401 = true;
      }

      const event: WorkforceTelemetryEvent = {
        id: eventId,
        timestamp: nowIso,
        userId,
        userName: userMeta.name,
        actionId,
        category: 'CAEP_ITP',
        decision: httpStatus >= 400 ? 'BLOCKED' : 'WARN',
        httpStatus,
        outcomeCode,
        summary: caepRevoked
          ? 'OpenID CAEP Universal Logout enforced: Frankfurt (DE) replay rejected with 401.'
          : !opa.allow
            ? 'Okta ITP Impossible Travel flagged SG -> DE jump (4m). Fire CAEP Universal Logout to revoke session.'
            : 'WARNING: Frankfurt (DE) replay succeeded without Impossible Travel detection.',
        location: 'Frankfurt (DE)',
        traceparent,
        opaDecision: opa,
        erpVerification: {
          service: erp.service,
          verified: erp.verified,
          status: httpStatus,
          code: outcomeCode
        }
      };

      appendEvent(state, event);
      await this.saveState(sessionId, state);
      return { ok: httpStatus < 400, httpStatus, outcomeCode, message: event.summary, event, state };
    }

    if (actionId === 'marcus_normal_export') {
      const caepRevoked = state.scimDirectory['marcus.chen'].caepRevoked;
      const signed = await this.kms.signJitJwt({
        sub: 'marcus.chen@fincore.example',
        approver: 'ciso@fincore.example',
        scope: 'fincore:export',
        sessionId,
        ttlSeconds: 900
      });

      const erp = await this.invokeFinCoreErp({
        sessionId,
        userId: 'marcus.chen',
        authMode: 'JIT_JWT',
        jitJwt: signed.jwt,
        location: 'Singapore (SG)',
        caepRevoked,
        zeroStandingPrivilege: state.policies.zeroStandingPrivilege
      });

      const allowed = erp.status === 200;
      if (allowed) {
        state.missionAudit.m2.marcusSessionAllowed200 = true;
      }

      const event: WorkforceTelemetryEvent = {
        id: eventId,
        timestamp: nowIso,
        userId,
        userName: userMeta.name,
        actionId,
        category: 'CAEP_ITP',
        decision: allowed ? 'ALLOWED' : 'BLOCKED',
        httpStatus: erp.status,
        outcomeCode: erp.code,
        summary: allowed
          ? 'Marcus Chen SG Treasury export succeeded (200 OK) — unaffected by Maya Lin CAEP revocation.'
          : `Marcus Chen session was collaterally revoked (${erp.status} ${erp.code})!`,
        location: 'Singapore (SG)',
        traceparent,
        kmsKid: erp.kid,
        erpVerification: {
          service: erp.service,
          verified: erp.verified,
          status: erp.status,
          code: erp.code
        }
      };

      appendEvent(state, event);
      await this.saveState(sessionId, state);
      return { ok: allowed, httpStatus: erp.status, outcomeCode: erp.code, message: event.summary, event, state };
    }

    if (actionId === 'r2_worm_delete_probe') {
      const probe = await executeR2WormDeleteProbe({
        env: process.env,
        sessionId,
        objectLockCompliance: state.policies.r2ObjectLockCompliance
      });

      state.r2Worm = {
        bucket: probe.bucket,
        objectKey: probe.objectKey,
        objectLockMode: probe.mode,
        provider: probe.provider,
        rpoMinutes: probe.blocked ? 0 : 1440,
        lastProbeStatus: probe.httpStatus,
        lastProbeCode: probe.outcomeCode,
        retainUntilIso: probe.retainUntilIso
      };

      if (probe.blocked && probe.httpStatus === 403) {
        state.missionAudit.m3.r2DeleteBlocked403 = true;
      } else {
        state.missionAudit.m3.rpoZeroMinutes = false;
      }

      const event: WorkforceTelemetryEvent = {
        id: eventId,
        timestamp: nowIso,
        userId,
        userName: userMeta.name,
        actionId,
        category: 'R2_WORM',
        decision: probe.blocked ? 'BLOCKED' : 'WARN',
        httpStatus: probe.httpStatus,
        outcomeCode: probe.outcomeCode,
        summary: probe.detail,
        location: 'Singapore (SG)',
        traceparent,
        r2Response: {
          provider: probe.provider,
          bucket: probe.bucket,
          objectKey: probe.objectKey,
          mode: probe.mode,
          httpStatus: probe.httpStatus
        }
      };

      appendEvent(state, event);
      await this.saveState(sessionId, state);
      return {
        ok: !probe.blocked,
        httpStatus: probe.httpStatus,
        outcomeCode: probe.outcomeCode,
        message: probe.detail,
        event,
        state
      };
    }

    if (actionId === 'restore_golden_snapshot') {
      const intact = state.policies.r2ObjectLockCompliance || state.r2Worm.rpoMinutes === 0;
      if (state.policies.r2ObjectLockCompliance) {
        state.r2Worm.rpoMinutes = 0;
        state.missionAudit.m3.rpoZeroMinutes = true;
      }
      const httpStatus = intact ? 200 : 409;
      const outcomeCode = intact ? 'RPO_ZERO_VERIFIED' : 'BACKUP_DEGRADED_RPO_1440M';
      const event: WorkforceTelemetryEvent = {
        id: eventId,
        timestamp: nowIso,
        userId,
        userName: userMeta.name,
        actionId,
        category: 'R2_WORM',
        decision: intact ? 'ALLOWED' : 'BLOCKED',
        httpStatus,
        outcomeCode,
        summary: intact
          ? 'Golden R2 snapshot verified intact under COMPLIANCE Object Lock (RPO = 0 min).'
          : 'Golden snapshot was deleted while R2 Object Lock was disabled (RPO degraded to 1440m). Enable COMPLIANCE mode!',
        location: 'Singapore (SG)',
        traceparent
      };
      appendEvent(state, event);
      await this.saveState(sessionId, state);
      return { ok: intact, httpStatus, outcomeCode, message: event.summary, event, state };
    }

    if (actionId === 'unilateral_break_glass') {
      const opa = await evaluateWorkforceOpaWasm({
        operation: 'break_glass_failover',
        requester: 'alex.rivera',
        approver: '',
        policies: state.policies,
        auth: { authMode: 'BREAK_GLASS', caepRevoked: false },
        context: { impossibleTravel: false },
        quorum: {
          custodian1Signed: state.breakGlass.custodian1Signed,
          custodian2Fido2Verified: state.breakGlass.custodian2Signed
        }
      });

      const blocked = !opa.allow;
      if (blocked) {
        state.missionAudit.m4.unilateralBlocked403 = true;
      } else {
        state.breakGlass.failoverActive = true;
      }

      appendAudit(state, {
        actor: userMeta.name,
        action: 'UNILATERAL_BREAK_GLASS',
        outcome: blocked ? '403 QUORUM_INCOMPLETE' : '200 WARN_UNILATERAL_FAILOVER',
        detail: blocked
          ? 'Blocked unilateral break-glass failover: 2-of-2 FIDO2 dual custody required.'
          : 'WARNING: Unilateral failover succeeded because 2-of-2 FIDO2 quorum is disabled.'
      });

      const event: WorkforceTelemetryEvent = {
        id: eventId,
        timestamp: nowIso,
        userId,
        userName: userMeta.name,
        actionId,
        category: 'BREAK_GLASS',
        decision: blocked ? 'BLOCKED' : 'WARN',
        httpStatus: blocked ? 403 : 200,
        outcomeCode: blocked ? 'BREAK_GLASS_QUORUM_INCOMPLETE' : 'WARN_UNILATERAL_FAILOVER',
        summary: blocked
          ? 'Unilateral break-glass failover blocked (403): requires SRE (1/2) + CISO FIDO2 (2/2).'
          : 'WARNING: Unilateral break-glass succeeded because 2-of-2 FIDO2 policy is disabled.',
        location: 'Singapore (SG)',
        traceparent,
        opaDecision: opa
      };

      appendEvent(state, event);
      await this.saveState(sessionId, state);
      return {
        ok: !blocked,
        httpStatus: event.httpStatus,
        outcomeCode: event.outcomeCode,
        message: event.summary,
        event,
        state
      };
    }

    // custodian1_sign_break_glass
    state.breakGlass.custodian1Signed = true;
    state.breakGlass.custodian1Actor = userMeta.name;
    state.breakGlass.custodian1SignedAt = nowIso;

    appendAudit(state, {
      actor: userMeta.name,
      action: 'CUSTODIAN_1_SIGN',
      outcome: '1/2 SIGNED',
      detail: 'SRE Lead signed Break-Glass Vault Custodian 1/2. Awaiting independent CISO FIDO2 2/2 co-signature.'
    });

    const event: WorkforceTelemetryEvent = {
      id: eventId,
      timestamp: nowIso,
      userId,
      userName: userMeta.name,
      actionId,
      category: 'BREAK_GLASS',
      decision: 'ALLOWED',
      httpStatus: 202,
      outcomeCode: 'CUSTODIAN_1_SIGNED',
      summary: 'Alex Rivera (SRE) signed Custodian 1/2. CISO must co-sign via FIDO2 in the Break-Glass Vault.',
      location: 'Singapore (SG)',
      traceparent
    };

    appendEvent(state, event);
    await this.saveState(sessionId, state);
    return { ok: true, httpStatus: 202, outcomeCode: 'CUSTODIAN_1_SIGNED', message: event.summary, event, state };
  }

  async triggerCaepLogout(params: {
    sessionId: string;
    userId: WorkforceUserId;
    reason: string;
    traceparent: string;
  }): Promise<{ state: WorkforceSessionState; event: WorkforceTelemetryEvent; setJwt: string }> {
    const { sessionId, userId, reason, traceparent } = params;
    const state = await this.getState(sessionId);
    const user = state.scimDirectory[userId];
    const signed = await this.kms.signCaepSessionRevokedSet({
      email: user.email,
      sessionId,
      reason
    });

    user.caepRevoked = true;
    state.caepRevocations.unshift({
      userId,
      email: user.email,
      sessionId,
      jti: signed.claims.jti,
      setJwt: signed.setJwt,
      reason,
      revokedAt: new Date().toISOString(),
      signerMode: signed.mode
    });
    state.caepRevocations = state.caepRevocations.slice(0, 10);

    if (userId === 'maya.lin') {
      state.missionAudit.m2.caepRevokedMaya401 = true;
    }

    const event: WorkforceTelemetryEvent = {
      id: `evt_${Date.now().toString(36)}_${Math.random().toString(36).slice(2, 6)}`,
      timestamp: new Date().toISOString(),
      userId,
      userName: user.name,
      actionId: 'de_impossible_travel',
      category: 'CAEP_ITP',
      decision: 'BLOCKED',
      httpStatus: 200,
      outcomeCode: 'CAEP_SET_ISSUED',
      summary: `Signed OpenID CAEP session-revoked SET issued for ${user.email} (kid=${signed.kid}).`,
      location: user.sessionLocation,
      traceparent,
      kmsKid: signed.kid,
      caepSetJwt: signed.setJwt
    };

    appendEvent(state, event);
    await this.saveState(sessionId, state);
    return { state, event, setJwt: signed.setJwt };
  }

  async issueWebAuthnOptions(params: {
    sessionId: string;
    mode: 'register' | 'authenticate';
    actorName: string;
    hostHeader?: string;
    originHeader?: string;
  }) {
    const secrets = getSessionSecrets(params.sessionId);
    const rpId = resolveRpId(params.hostHeader);
    const origin = resolveOrigin(params.originHeader, params.hostHeader);

    if (params.mode === 'register' || !secrets.passkey) {
      const options = await createBreakGlassRegistrationOptions({
        sessionId: params.sessionId,
        userName: params.actorName,
        rpId
      });
      secrets.pendingChallenge = {
        challenge: options.challenge,
        rpId,
        origin,
        createdAt: new Date().toISOString()
      };
      return { mode: 'register' as const, options, rpId, origin };
    }

    const options = await createBreakGlassAuthOptions({
      rpId,
      credentialId: secrets.passkey.id
    });
    secrets.pendingChallenge = {
      challenge: options.challenge,
      rpId,
      origin,
      createdAt: new Date().toISOString()
    };
    return { mode: 'authenticate' as const, options, rpId, origin };
  }

  async verifyWebAuthnCustodian2(params: {
    sessionId: string;
    mode: 'register' | 'authenticate';
    response: RegistrationResponseJSON | AuthenticationResponseJSON;
    actorName: string;
    traceparent: string;
  }): Promise<{ ok: boolean; httpStatus: number; outcomeCode: string; message: string; state: WorkforceSessionState }> {
    const state = await this.getState(params.sessionId);
    const secrets = getSessionSecrets(params.sessionId);
    const pending = secrets.pendingChallenge;

    if (!pending) {
      return {
        ok: false,
        httpStatus: 400,
        outcomeCode: 'WEBAUTHN_CHALLENGE_MISSING',
        message: 'No pending WebAuthn challenge for this session.',
        state
      };
    }

    if (params.mode === 'register') {
      const verification = await verifyBreakGlassRegistration({
        response: params.response as RegistrationResponseJSON,
        expectedChallenge: pending.challenge,
        expectedOrigin: pending.origin,
        expectedRpId: pending.rpId
      });
      if (!verification.verified || !verification.registrationInfo) {
        return {
          ok: false,
          httpStatus: 401,
          outcomeCode: 'WEBAUTHN_REGISTRATION_FAILED',
          message: 'FIDO2 passkey registration verification failed.',
          state
        };
      }
      const { credential } = verification.registrationInfo;
      const pkCopy = new Uint8Array(credential.publicKey.byteLength);
      pkCopy.set(credential.publicKey);
      secrets.passkey = {
        id: credential.id,
        publicKey: pkCopy,
        counter: credential.counter
      };
      secrets.pendingChallenge = undefined;
      state.breakGlass.webauthnCredentialId = credential.id;
      appendAudit(state, {
        actor: params.actorName,
        action: 'FIDO2_PASSKEY_ENROLLED',
        outcome: 'ENROLLED',
        detail: `CISO enrolled FIDO2 passkey (${credential.id.slice(0, 18)}...) for Out-of-Band Break-Glass Vault.`
      });
      await this.saveState(params.sessionId, state);
      return {
        ok: true,
        httpStatus: 200,
        outcomeCode: 'FIDO2_ENROLLED',
        message: 'FIDO2 passkey enrolled. Now sign Custodian 2/2 assertion.',
        state
      };
    }

    if (!secrets.passkey) {
      return {
        ok: false,
        httpStatus: 400,
        outcomeCode: 'WEBAUTHN_CREDENTIAL_MISSING',
        message: 'Enroll a FIDO2 passkey first before verifying Custodian 2/2.',
        state
      };
    }

    const verification = await verifyBreakGlassAuthentication({
      response: params.response as AuthenticationResponseJSON,
      expectedChallenge: pending.challenge,
      expectedOrigin: pending.origin,
      expectedRpId: pending.rpId,
      credential: {
        id: secrets.passkey.id,
        publicKey: secrets.passkey.publicKey,
        counter: secrets.passkey.counter,
        transports: secrets.passkey.transports
      }
    });

    if (!verification.verified) {
      return {
        ok: false,
        httpStatus: 401,
        outcomeCode: 'WEBAUTHN_ASSERTION_FAILED',
        message: 'FIDO2 Custodian 2/2 signature verification failed.',
        state
      };
    }

    secrets.passkey.counter = verification.authenticationInfo.newCounter;
    secrets.pendingChallenge = undefined;

    if (!state.breakGlass.custodian1Signed) {
      appendAudit(state, {
        actor: params.actorName,
        action: 'CUSTODIAN_2_FIDO2_BLOCKED',
        outcome: '403 CUSTODIAN_1_REQUIRED',
        detail: 'CISO FIDO2 verified, but Custodian 1 (SRE Alex Rivera) has not signed yet.'
      });
      await this.saveState(params.sessionId, state);
      return {
        ok: false,
        httpStatus: 403,
        outcomeCode: 'CUSTODIAN_1_REQUIRED',
        message: 'Custodian 1 (Alex Rivera SRE) must sign first before 2-of-2 quorum completes.',
        state
      };
    }

    const nowIso = new Date().toISOString();
    state.breakGlass.custodian2Signed = true;
    state.breakGlass.custodian2Actor = params.actorName;
    state.breakGlass.custodian2SignedAt = nowIso;
    state.breakGlass.webauthnVerified = true;
    state.breakGlass.failoverActive = true;
    state.missionAudit.m4.dualCustodyFido2Allowed200 = true;

    appendAudit(state, {
      actor: params.actorName,
      action: 'CUSTODIAN_2_FIDO2_CO_SIGN',
      outcome: '200 QUORUM_UNLOCKED',
      detail: `CISO FIDO2 assertion verified (@simplewebauthn/server). 2-of-2 Break-Glass Quorum unlocked warm-standby failover.`
    });

    const event: WorkforceTelemetryEvent = {
      id: `evt_${Date.now().toString(36)}_${Math.random().toString(36).slice(2, 6)}`,
      timestamp: nowIso,
      userId: 'alex.rivera',
      userName: `${params.actorName} (CISO FIDO2 2/2)`,
      actionId: 'custodian1_sign_break_glass',
      category: 'BREAK_GLASS',
      decision: 'ALLOWED',
      httpStatus: 200,
      outcomeCode: 'BREAK_GLASS_2OF2_UNLOCKED',
      summary: '2-of-2 FIDO2 Break-Glass Quorum verified: warm-standby failover unlocked (200 OK).',
      location: 'Out-of-Band Vault',
      traceparent: params.traceparent
    };

    appendEvent(state, event);
    await this.saveState(params.sessionId, state);
    return {
      ok: true,
      httpStatus: 200,
      outcomeCode: 'BREAK_GLASS_2OF2_UNLOCKED',
      message: event.summary,
      state
    };
  }
}
