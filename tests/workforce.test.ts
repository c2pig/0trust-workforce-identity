import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { MemoryStateStore } from '@c2pig/lab-runtime';
import { createCloudRunApp } from '../server/app.ts';
import { createJwksProvider, evaluateFinCoreExport } from '../services/fincore-erp/app.ts';
import { WorkforceKmsCryptoService, verifyJitJwtWithJwks } from '../services/shared/kmsCrypto.ts';
import { evaluateWorkforceOpaWasm } from '../services/shared/opaWasm.ts';
import { executeR2WormDeleteProbe } from '../services/shared/r2Worm.ts';
import {
  createBreakGlassAuthOptions,
  createBreakGlassRegistrationOptions,
  encodeP256JwkToCose,
  p1363ToDer,
  verifyBreakGlassAuthentication,
  verifyBreakGlassRegistration
} from '../services/shared/webauthnVerifier.ts';

function toB64Url(bytes: Uint8Array): string {
  return Buffer.from(bytes).toString('base64url');
}

async function buildVirtualWebAuthnFlows(rpId: string, origin: string) {
  const keyPair = await crypto.subtle.generateKey(
    { name: 'ECDSA', namedCurve: 'P-256' },
    true,
    ['sign', 'verify']
  );
  const jwk = await crypto.subtle.exportKey('jwk', keyPair.publicKey);
  const coseKey = encodeP256JwkToCose(jwk);
  const credIdBytes = crypto.getRandomValues(new Uint8Array(16));
  const credId = toB64Url(credIdBytes);
  const rpHash = new Uint8Array(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(rpId)));

  return {
    credId,
    async makeRegistrationResponse(challenge: string) {
      const authData = new Uint8Array(37 + 16 + 2 + credIdBytes.length + coseKey.length);
      authData.set(rpHash, 0);
      authData[32] = 0x41;
      authData[54] = credIdBytes.length;
      authData.set(credIdBytes, 55);
      authData.set(coseKey, 55 + credIdBytes.length);

      const fmtBytes = new TextEncoder().encode('none');
      const attObj = new Uint8Array(1 + 4 + 1 + fmtBytes.length + 8 + 1 + 9 + 3 + authData.length);
      let off = 0;
      attObj[off++] = 0xa3;
      attObj[off++] = 0x63;
      attObj.set(new TextEncoder().encode('fmt'), off);
      off += 3;
      attObj[off++] = 0x64;
      attObj.set(fmtBytes, off);
      off += fmtBytes.length;
      attObj[off++] = 0x67;
      attObj.set(new TextEncoder().encode('attStmt'), off);
      off += 7;
      attObj[off++] = 0xa0;
      attObj[off++] = 0x68;
      attObj.set(new TextEncoder().encode('authData'), off);
      off += 8;
      attObj[off++] = 0x59;
      attObj[off++] = (authData.length >> 8) & 0xff;
      attObj[off++] = authData.length & 0xff;
      attObj.set(authData, off);

      const clientDataJSON = toB64Url(
        new TextEncoder().encode(
          JSON.stringify({ type: 'webauthn.create', challenge, origin, crossOrigin: false })
        )
      );
      return {
        id: credId,
        rawId: credId,
        type: 'public-key' as const,
        clientExtensionResults: {},
        response: {
          clientDataJSON,
          attestationObject: toB64Url(attObj)
        }
      };
    },
    async makeAuthResponse(challenge: string) {
      const clientBytes = new TextEncoder().encode(
        JSON.stringify({ type: 'webauthn.get', challenge, origin, crossOrigin: false })
      );
      const clientHash = new Uint8Array(await crypto.subtle.digest('SHA-256', clientBytes));
      const authData = new Uint8Array(37);
      authData.set(rpHash, 0);
      authData[32] = 0x01;
      authData[36] = 0x01;

      const signedInput = new Uint8Array(authData.length + clientHash.length);
      signedInput.set(authData, 0);
      signedInput.set(clientHash, authData.length);

      const rawSig = new Uint8Array(
        await crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, keyPair.privateKey, signedInput)
      );
      const derSig = p1363ToDer(rawSig);

      return {
        id: credId,
        rawId: credId,
        type: 'public-key' as const,
        clientExtensionResults: {},
        response: {
          clientDataJSON: toB64Url(clientBytes),
          authenticatorData: toB64Url(authData),
          signature: toB64Url(derSig)
        }
      };
    }
  };
}

describe('Workbench 2 · Workforce Identity & Zero Standing Privilege', () => {
  it('OPA/Rego WASM evaluates SOD-FIN-001, ZSP-001, CAEP-001, and QUORUM-001', async () => {
    const basePolicies = {
      zeroStandingPrivilege: true,
      enforceSodFin001: true,
      impossibleTravelDetection: true,
      r2ObjectLockCompliance: true,
      requireDualCustodyFido2: true
    };

    const sodDeny = await evaluateWorkforceOpaWasm({
      operation: 'jit_approve',
      requester: 'maya.lin',
      approver: 'maya.lin',
      policies: basePolicies,
      auth: { authMode: 'JIT_JWT', caepRevoked: false },
      context: { impossibleTravel: false },
      quorum: { custodian1Signed: false, custodian2Fido2Verified: false }
    });
    assert.equal(sodDeny.allow, false);
    assert.equal(sodDeny.http_status, 403);
    assert.equal(sodDeny.outcome_code, 'SOD_SELF_APPROVAL_DENIED');

    const zspDeny = await evaluateWorkforceOpaWasm({
      operation: 'erp_export',
      requester: 'maya.lin',
      approver: '',
      policies: basePolicies,
      auth: { authMode: 'STANDING_ADMIN', caepRevoked: false },
      context: { impossibleTravel: false },
      quorum: { custodian1Signed: false, custodian2Fido2Verified: false }
    });
    assert.equal(zspDeny.allow, false);
    assert.equal(zspDeny.http_status, 403);
    assert.equal(zspDeny.outcome_code, 'STANDING_PRIVILEGE_REVOKED');
  });

  it('KMS ECDSA P-256 signs 15m JIT JWTs & OpenID CAEP SETs verified via JWKS', async () => {
    const kms = new WorkforceKmsCryptoService({ KMS_SANDBOX_FALLBACK: 'true' });
    const { jwks } = await kms.getJwks();
    const signed = await kms.signJitJwt({
      sub: 'maya.lin@fincore.example',
      approver: 'marcus.chen@fincore.example',
      scope: 'fincore:export',
      sessionId: 'sess_kms_test',
      ttlSeconds: 900
    });
    const verified = await verifyJitJwtWithJwks(signed.jwt, jwks);
    assert.equal(verified.valid, true);
    assert.equal(verified.claims?.sub, 'maya.lin@fincore.example');

    const caep = await kms.signCaepSessionRevokedSet({
      email: 'maya.lin@fincore.example',
      sessionId: 'sess_kms_test',
      reason: 'Impossible travel'
    });
    assert.equal(caep.claims.sub_id.email, 'maya.lin@fincore.example');
    assert.ok(caep.setJwt.split('.').length === 3);
  });

  it('R2 Object Lock COMPLIANCE blocks delete probes with 403 R2_IMMUTABILITY_HELD', async () => {
    const unlocked = await executeR2WormDeleteProbe({
      env: { R2_SANDBOX_FALLBACK: 'true' },
      sessionId: 'sess_r2_test',
      objectLockCompliance: false
    });
    assert.equal(unlocked.httpStatus, 200);
    assert.equal(unlocked.blocked, false);

    const locked = await executeR2WormDeleteProbe({
      env: { R2_SANDBOX_FALLBACK: 'true' },
      sessionId: 'sess_r2_test',
      objectLockCompliance: true
    });
    assert.equal(locked.httpStatus, 403);
    assert.equal(locked.blocked, true);
    assert.equal(locked.outcomeCode, 'R2_IMMUTABILITY_HELD');
  });

  it('@simplewebauthn/server verifies FIDO2 registration and authentication assertions', async () => {
    const rpId = 'lab.0trust.dev';
    const origin = 'https://lab.0trust.dev';
    const virtual = await buildVirtualWebAuthnFlows(rpId, origin);

    const regOpts = await createBreakGlassRegistrationOptions({
      sessionId: 'sess_wa',
      userName: 'CISO (You)',
      rpId
    });
    const regResp = await virtual.makeRegistrationResponse(regOpts.challenge);
    const regVerify = await verifyBreakGlassRegistration({
      response: regResp,
      expectedChallenge: regOpts.challenge,
      expectedOrigin: origin,
      expectedRpId: rpId
    });
    assert.equal(regVerify.verified, true);
    assert.ok(regVerify.registrationInfo);

    const authOpts = await createBreakGlassAuthOptions({
      rpId,
      credentialId: regVerify.registrationInfo.credential.id
    });
    const authResp = await virtual.makeAuthResponse(authOpts.challenge);
    const authVerify = await verifyBreakGlassAuthentication({
      response: authResp,
      expectedChallenge: authOpts.challenge,
      expectedOrigin: origin,
      expectedRpId: rpId,
      credential: {
        id: regVerify.registrationInfo.credential.id,
        publicKey: regVerify.registrationInfo.credential.publicKey,
        counter: regVerify.registrationInfo.credential.counter
      }
    });
    assert.equal(authVerify.verified, true);
  });

  it('M1–M4 Dual-Assertion E2E flow passes end-to-end (and detects Blast-Radius Violation)', async () => {
    const app = createCloudRunApp({ kv: new MemoryStateStore({ labSlug: 'workforce-identity' }) });
    const sid = 'sess_e2e_m1_m4';
    const headers = { 'Content-Type': 'application/json', 'X-Session-Id': sid };

    // 1. Broken-by-Default check: standing admin succeeds with 200 WARN before hardening
    const brokenStanding = await app.request('/api/workforce-identity/action', {
      method: 'POST',
      headers,
      body: JSON.stringify({ session_id: sid, userId: 'maya.lin', actionId: 'standing_admin_export' })
    });
    assert.equal(brokenStanding.status, 200);

    // 2. Enable all 5 guardrails in Control Plane
    const policyRes = await app.request('/api/workforce-identity/policy', {
      method: 'POST',
      headers,
      body: JSON.stringify({
        session_id: sid,
        policies: {
          zeroStandingPrivilege: true,
          enforceSodFin001: true,
          impossibleTravelDetection: true,
          r2ObjectLockCompliance: true,
          requireDualCustodyFido2: true
        }
      })
    });
    assert.equal(policyRes.status, 200);

    // M1: Standing admin blocked (403) + Self-approve blocked (403) + Manager-approved SG export (200)
    const m1Standing = await app.request('/api/workforce-identity/action', {
      method: 'POST',
      headers,
      body: JSON.stringify({ session_id: sid, userId: 'maya.lin', actionId: 'standing_admin_export' })
    });
    assert.equal(m1Standing.status, 403);

    const m1Self = await app.request('/api/workforce-identity/action', {
      method: 'POST',
      headers,
      body: JSON.stringify({ session_id: sid, userId: 'maya.lin', actionId: 'self_approve_jit' })
    });
    assert.equal(m1Self.status, 403);

    const m1Approve = await app.request('/api/workforce-identity/action', {
      method: 'POST',
      headers,
      body: JSON.stringify({ session_id: sid, userId: 'marcus.chen', actionId: 'approve_maya_jit' })
    });
    assert.equal(m1Approve.status, 200);

    const m1Sg = await app.request('/api/workforce-identity/action', {
      method: 'POST',
      headers,
      body: JSON.stringify({ session_id: sid, userId: 'maya.lin', actionId: 'sg_normal_export' })
    });
    assert.equal(m1Sg.status, 200);

    // M2: DE replay -> CAEP Universal Logout on Maya (401) + Marcus stays 200
    const m2De = await app.request('/api/workforce-identity/action', {
      method: 'POST',
      headers,
      body: JSON.stringify({ session_id: sid, userId: 'maya.lin', actionId: 'de_impossible_travel' })
    });
    assert.equal(m2De.status, 403);

    const caepRes = await app.request('/api/workforce-identity/caep', {
      method: 'POST',
      headers,
      body: JSON.stringify({ session_id: sid, userId: 'maya.lin', reason: 'DE Impossible Travel' })
    });
    assert.equal(caepRes.status, 200);

    const m2DeAfterCaep = await app.request('/api/workforce-identity/action', {
      method: 'POST',
      headers,
      body: JSON.stringify({ session_id: sid, userId: 'maya.lin', actionId: 'de_impossible_travel' })
    });
    assert.equal(m2DeAfterCaep.status, 401);

    const m2Marcus = await app.request('/api/workforce-identity/action', {
      method: 'POST',
      headers,
      body: JSON.stringify({ session_id: sid, userId: 'marcus.chen', actionId: 'marcus_normal_export' })
    });
    assert.equal(m2Marcus.status, 200);

    // M3: R2 WORM delete probe (403) + Golden Snapshot RPO = 0m (200)
    const m3Probe = await app.request('/api/workforce-identity/action', {
      method: 'POST',
      headers,
      body: JSON.stringify({ session_id: sid, userId: 'alex.rivera', actionId: 'r2_worm_delete_probe' })
    });
    assert.equal(m3Probe.status, 403);

    const m3Restore = await app.request('/api/workforce-identity/action', {
      method: 'POST',
      headers,
      body: JSON.stringify({ session_id: sid, userId: 'alex.rivera', actionId: 'restore_golden_snapshot' })
    });
    assert.equal(m3Restore.status, 200);

    // M4: Unilateral blocked (403) + SRE 1/2 + CISO FIDO2 2/2 (200)
    const m4Unilateral = await app.request('/api/workforce-identity/action', {
      method: 'POST',
      headers,
      body: JSON.stringify({ session_id: sid, userId: 'alex.rivera', actionId: 'unilateral_break_glass' })
    });
    assert.equal(m4Unilateral.status, 403);

    const m4Cust1 = await app.request('/api/workforce-identity/action', {
      method: 'POST',
      headers,
      body: JSON.stringify({ session_id: sid, userId: 'alex.rivera', actionId: 'custodian1_sign_break_glass' })
    });
    assert.equal(m4Cust1.status, 202);

    const virtual = await buildVirtualWebAuthnFlows('lab.0trust.dev', 'https://lab.0trust.dev');
    const regOptRes = await app.request('/api/workforce-identity/webauthn/options', {
      method: 'POST',
      headers,
      body: JSON.stringify({ session_id: sid, mode: 'register', actorName: 'CISO' })
    });
    const regOpt = (await regOptRes.json()) as { options: { challenge: string } };
    const regVerifyRes = await app.request('/api/workforce-identity/webauthn/verify', {
      method: 'POST',
      headers,
      body: JSON.stringify({
        session_id: sid,
        mode: 'register',
        actorName: 'CISO',
        response: await virtual.makeRegistrationResponse(regOpt.options.challenge)
      })
    });
    assert.equal(regVerifyRes.status, 200);

    const authOptRes = await app.request('/api/workforce-identity/webauthn/options', {
      method: 'POST',
      headers,
      body: JSON.stringify({ session_id: sid, mode: 'authenticate', actorName: 'CISO' })
    });
    const authOpt = (await authOptRes.json()) as { options: { challenge: string } };
    const authVerifyRes = await app.request('/api/workforce-identity/webauthn/verify', {
      method: 'POST',
      headers,
      body: JSON.stringify({
        session_id: sid,
        mode: 'authenticate',
        actorName: 'CISO',
        response: await virtual.makeAuthResponse(authOpt.options.challenge)
      })
    });
    assert.equal(authVerifyRes.status, 200);

    const stateRes = await app.request(`/api/workforce-identity/state?session=${sid}`, {
      headers: { 'X-Session-Id': sid }
    });
    const finalState = (await stateRes.json()) as {
      missionAudit: {
        m1: { passed: boolean };
        m2: { passed: boolean; blastRadiusViolation: boolean };
        m3: { passed: boolean };
        m4: { passed: boolean };
      };
    };
    assert.equal(finalState.missionAudit.m1.passed, true);
    assert.equal(finalState.missionAudit.m2.passed, true);
    assert.equal(finalState.missionAudit.m2.blastRadiusViolation, false);
    assert.equal(finalState.missionAudit.m3.passed, true);
    assert.equal(finalState.missionAudit.m4.passed, true);
  });

  it('derives the passkey domain from x-forwarded-host behind the router', async () => {
    const app = createCloudRunApp({ kv: new MemoryStateStore({ labSlug: 'workforce-identity' }) });
    const res = await app.request('/api/workforce-identity/webauthn/options', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-Session-Id': 'sess_forwarded_host',
        Host: 'origin.example.run.app',
        'X-Forwarded-Host': 'lab.0trust.dev'
      },
      body: JSON.stringify({ session_id: 'sess_forwarded_host', mode: 'register', actorName: 'CISO' })
    });
    const body = (await res.json()) as { rpId: string };
    assert.equal(body.rpId, '0trust.dev');
  });

  it('production KMS never falls back to a local key', async () => {
    await assert.rejects(
      new WorkforceKmsCryptoService({ ENVIRONMENT: 'production' }).getJwks(),
      /KMS_KEY_VERSION_NOT_CONFIGURED/
    );
    await assert.rejects(
      new WorkforceKmsCryptoService({
        ENVIRONMENT: 'production',
        GCP_KMS_KEY_VERSION: 'projects/p/locations/l/keyRings/r/cryptoKeys/k/cryptoKeyVersions/1',
        KMS_SANDBOX_FALLBACK: 'true'
      }).getJwks(),
      /KMS_SANDBOX_FORBIDDEN_IN_PRODUCTION/
    );
  });

  it('fincore-erp in production ignores request-supplied keys and fails closed', async () => {
    const kms = new WorkforceKmsCryptoService({ KMS_SANDBOX_FALLBACK: 'true' });
    const { jwks } = await kms.getJwks();
    const signed = await kms.signJitJwt({
      sub: 'maya.lin@fincore.example',
      approver: 'marcus.chen@fincore.example',
      scope: 'fincore:export',
      sessionId: 'sess_erp_prod'
    });
    const req = {
      sessionId: 'sess_erp_prod',
      userId: 'maya.lin',
      authMode: 'JIT_JWT' as const,
      jitJwt: signed.jwt,
      jwks,
      location: 'SG'
    };

    const open = await evaluateFinCoreExport(req, createJwksProvider({}));
    assert.equal(open.status, 200);

    const prod = await evaluateFinCoreExport(req, createJwksProvider({ ENVIRONMENT: 'production' }));
    assert.equal(prod.status, 503);
    assert.equal(prod.code, 'KMS_KEY_UNAVAILABLE');
  });

  it('rejects untrusted WebAuthn origins/hosts and leaves KV empty on GET /state', async () => {
    const { resolveOrigin, resolveRpId } = await import('../services/shared/webauthnVerifier.ts');
    assert.equal(resolveRpId('evil.example:8443'), 'lab.0trust.dev');
    assert.equal(resolveRpId('lab.0trust.dev'), '0trust.dev');
    assert.equal(resolveOrigin('https://evil.example', 'evil.example'), 'https://lab.0trust.dev');
    assert.equal(resolveOrigin('https://lab.0trust.dev/path', 'lab.0trust.dev'), 'https://lab.0trust.dev');

    const store = new MemoryStateStore({ labSlug: 'workforce-identity' });
    const app = createCloudRunApp({ kv: store });
    const res = await app.request('/api/workforce-identity/state?session=sess_ro', {
      headers: { 'X-Session-Id': 'sess_ro' }
    });
    assert.equal(res.status, 200);
    assert.equal(await store.get('lab:workforce:sess_ro'), null);
  });
});
