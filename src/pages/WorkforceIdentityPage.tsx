import React, { useCallback, useEffect, useState } from 'react';
import { Columns2, Monitor, RotateCcw, Shield } from 'lucide-react';
import { GuidedMode } from '../guided/shell/GuidedMode.tsx';
import { GuidedLocatedBanner, GuidedMissionCards, GuidedModeSwitch } from '../guided/shell/GuidedChrome.tsx';
import { useGuidedFlow } from '../guided/shell/useGuidedFlow.ts';
import { requestFailedResult } from '../guided/shell/guidedTypes.ts';
import { startWorkforceTour } from '../guided/workforceTour.ts';
import { WORKFORCE_MISSIONS, type WorkforceStep } from '../guided/workforceMissions.ts';
import {
  RoleSwitcherBar,
  XRayTelemetryDrawer,
  useVerifiedUser,
  type ObservabilitySpan,
  type RoleSeatItem
} from '@c2pig/lab-shell';
import {
  WORKFORCE_USERS,
  type WorkforceActionId,
  type WorkforceActionResponse,
  type WorkforcePolicies,
  type WorkforceSessionState,
  type WorkforceTelemetryEvent,
  type WorkforceUserId
} from '../contracts/workforceContract.ts';
import { FinCoreSrePane } from '../components/workforce/FinCoreSrePane.tsx';
import { ForensicDrawer } from '../components/workforce/ForensicDrawer.tsx';
import {
  OktaItpControlPlane,
  type ControlPlaneTab
} from '../components/workforce/OktaItpControlPlane.tsx';

type ViewMode = 'split' | 'ops' | 'control-plane';
type MobileSeatId = 'fincore-sre' | 'okta-itp-vault';

function createFreshSessionId(): string {
  return `sess_${Date.now().toString(36)}_${Math.random().toString(36).slice(2, 8)}`;
}

function createEmptyInitialState(sessionId: string): WorkforceSessionState {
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
        name: 'Maya Lin',
        email: 'maya.lin@fincore.example',
        role: 'Finance Analyst',
        active: true,
        standingAdmin: true,
        caepRevoked: false,
        sessionLocation: 'Singapore (SG)',
        groups: ['FinCore-Users', 'FinCore-Standing-Admins']
      },
      'marcus.chen': {
        userId: 'marcus.chen',
        name: 'Marcus Chen',
        email: 'marcus.chen@fincore.example',
        role: 'Finance Manager',
        active: true,
        standingAdmin: false,
        caepRevoked: false,
        sessionLocation: 'Singapore (SG)',
        groups: ['FinCore-Users', 'FinCore-Approvers']
      },
      'alex.rivera': {
        userId: 'alex.rivera',
        name: 'Alex Rivera',
        email: 'alex.rivera@fincore.example',
        role: 'SRE Lead · Custodian 1/2',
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
      bucket: '0trust-workforce-worm-backups',
      objectKey: `snapshots/${sessionId}/fincore-ledger-golden.json`,
      objectLockMode: 'NONE',
      provider: 'r2-sandbox-fallback',
      rpoMinutes: 0,
      lastProbeStatus: null,
      lastProbeCode: null,
      retainUntilIso: new Date().toISOString()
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
    missionAudit: {
      m1: { standingAdminBlocked403: false, sodSelfApprovalBlocked403: false, sgJitExportAllowed200: false, passed: false },
      m2: { deTravelDetected: false, caepRevokedMaya401: false, marcusSessionAllowed200: false, blastRadiusViolation: false, passed: false },
      m3: { r2DeleteBlocked403: false, rpoZeroMinutes: false, passed: false },
      m4: { unilateralBlocked403: false, dualCustodyFido2Allowed200: false, passed: false }
    },
    updatedAt: new Date().toISOString()
  };
}

function toBase64Url(bytes: Uint8Array): string {
  let str = '';
  for (let i = 0; i < bytes.length; i++) str += String.fromCharCode(bytes[i]);
  return btoa(str).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '');
}

function fromBase64Url(str: string): Uint8Array<ArrayBuffer> {
  const padded = str.replace(/-/g, '+').replace(/_/g, '/') + '='.repeat((4 - (str.length % 4)) % 4);
  const bin = atob(padded);
  const buf = new ArrayBuffer(bin.length);
  const out = new Uint8Array(buf);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

function p1363ToDerBrowser(sig: Uint8Array): Uint8Array {
  const encodeInt = (bytes: Uint8Array): Uint8Array => {
    let i = 0;
    while (i < bytes.length - 1 && bytes[i] === 0) i++;
    const slice = bytes.subarray(i);
    const pad = slice[0] & 0x80 ? 1 : 0;
    const out = new Uint8Array(2 + pad + slice.length);
    out[0] = 0x02;
    out[1] = slice.length + pad;
    out.set(slice, 2 + pad);
    return out;
  };
  const r = encodeInt(sig.subarray(0, 32));
  const s = encodeInt(sig.subarray(32, 64));
  const out = new Uint8Array(2 + r.length + s.length);
  out[0] = 0x30;
  out[1] = r.length + s.length;
  out.set(r, 2);
  out.set(s, 2 + r.length);
  return out;
}

export const WorkforceIdentityPage: React.FC = () => {
  const [sessionId] = useState<string>(() => createFreshSessionId());
  const [state, setState] = useState<WorkforceSessionState>(() => createEmptyInitialState(sessionId));
  const [activeUserId, setActiveUserId] = useState<WorkforceUserId>('maya.lin');
  const [viewMode, setViewMode] = useState<ViewMode>('split');
  const [mobileSeat, setMobileSeat] = useState<MobileSeatId>('fincore-sre');
  const [controlTab, setControlTab] = useState<ControlPlaneTab>('itp-log');
  const [inspectedEvent, setInspectedEvent] = useState<WorkforceTelemetryEvent | null>(null);
  const [lastResponse, setLastResponse] = useState<WorkforceActionResponse | null>(null);
  const [spans, setSpans] = useState<ObservabilitySpan[]>([]);
  const [busy, setBusy] = useState(false);

  const verifiedUser = useVerifiedUser();
  const secConsultantName = verifiedUser.name || 'CISO / IAM Lead';

  const recordSpan = useCallback(
    (
      method: string,
      path: string,
      status: number,
      latencyMs: number,
      traceparent: string,
      summary: Record<string, unknown>
    ) => {
      const parts = traceparent.split('-');
      const span: ObservabilitySpan = {
        id: `sp_${Date.now().toString(36)}_${Math.random().toString(36).slice(2, 6)}`,
        traceparent,
        trace_id: parts[1] || '00000000000000000000000000000000',
        span_id: parts[2] || '0000000000000000',
        parent_span_id: '0000000000000000',
        session_id: sessionId,
        method,
        path,
        status,
        latency_ms: latencyMs,
        timestamp: new Date().toISOString(),
        otlp_export: 'configured',
        redacted_auth_header: null,
        redaction_applied: false,
        execution_origin: 'cloudflare-edge',
        response_summary: summary
      };
      setSpans((prev) => [span, ...prev].slice(0, 40));
    },
    [sessionId]
  );

  const fetchState = useCallback(async () => {
    const start = performance.now();
    try {
      const res = await fetch(`/api/workforce-identity/state?session=${encodeURIComponent(sessionId)}`, {
        headers: { 'X-Session-Id': sessionId },
        cache: 'no-store'
      });
      if (res.ok) {
        const data = (await res.json()) as WorkforceSessionState;
        setState(data);
        recordSpan(
          'GET',
          '/api/workforce-identity/state',
          res.status,
          Math.max(1, Math.round(performance.now() - start)),
          res.headers.get('traceparent') || '00-00000000000000000000000000000000-0000000000000000-01',
          { events: data.events.length }
        );
      }
    } catch {
      // Ignore transient load errors
    }
  }, [sessionId, recordSpan]);

  useEffect(() => {
    void fetchState();
  }, [fetchState]);

  const handleExecuteAction = async (actionId: WorkforceActionId, asUserId?: WorkforceUserId): Promise<WorkforceActionResponse | null> => {
    setBusy(true);
    if (asUserId) setActiveUserId(asUserId);
    const start = performance.now();
    try {
      const res = await fetch('/api/workforce-identity/action', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'X-Session-Id': sessionId
        },
        body: JSON.stringify({
          session_id: sessionId,
          userId: asUserId ?? activeUserId,
          actionId
        })
      });
      const data = (await res.json()) as WorkforceActionResponse;
      if (data && data.state) {
        setState(data.state);
        setLastResponse(data);
        recordSpan(
          'POST',
          '/api/workforce-identity/action',
          res.status,
          Math.max(1, Math.round(performance.now() - start)),
          data.event?.traceparent ||
            res.headers.get('traceparent') ||
            '00-00000000000000000000000000000000-0000000000000000-01',
          { actionId, outcomeCode: data.outcomeCode }
        );
        return data;
      }
      return null;
    } finally {
      setBusy(false);
    }
  };

  const handleUpdatePolicies = async (patch: Partial<WorkforcePolicies>): Promise<boolean> => {
    setBusy(true);
    const start = performance.now();
    try {
      const res = await fetch('/api/workforce-identity/policy', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'X-Session-Id': sessionId
        },
        body: JSON.stringify({ session_id: sessionId, policies: patch })
      });
      const data = (await res.json()) as { state?: WorkforceSessionState };
      if (data.state) {
        setState(data.state);
        recordSpan(
          'POST',
          '/api/workforce-identity/policy',
          res.status,
          Math.max(1, Math.round(performance.now() - start)),
          res.headers.get('traceparent') || '00-00000000000000000000000000000000-0000000000000000-01',
          patch
        );
      }
      return res.ok;
    } finally {
      setBusy(false);
    }
  };

  const handleTriggerCaepLogout = async (userId: WorkforceUserId, reason: string): Promise<boolean> => {
    setBusy(true);
    const start = performance.now();
    try {
      const res = await fetch('/api/workforce-identity/caep', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'X-Session-Id': sessionId
        },
        body: JSON.stringify({ session_id: sessionId, userId, reason })
      });
      const data = (await res.json()) as { state?: WorkforceSessionState };
      if (data.state) {
        setState(data.state);
        recordSpan(
          'POST',
          '/api/workforce-identity/caep',
          res.status,
          Math.max(1, Math.round(performance.now() - start)),
          res.headers.get('traceparent') || '00-00000000000000000000000000000000-0000000000000000-01',
          { userId, outcome: 'CAEP_SET_ISSUED' }
        );
      }
      return res.ok;
    } finally {
      setBusy(false);
    }
  };

  const handleCustodian2WebAuthn = async (): Promise<boolean> => {
    setBusy(true);
    try {
      // 1. Try native browser WebAuthn first if available; otherwise use WebCrypto FIDO2 software key
      const optRes = await fetch('/api/workforce-identity/webauthn/options', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'X-Session-Id': sessionId },
        body: JSON.stringify({
          session_id: sessionId,
          mode: state.breakGlass.webauthnCredentialId ? 'authenticate' : 'register',
          actorName: secConsultantName
        })
      });
      const optData = (await optRes.json()) as {
        mode: 'register' | 'authenticate';
        options: { challenge: string; rp?: { id?: string }; rpId?: string };
        rpId: string;
        origin: string;
      };

      // Generate a real ECDSA P-256 FIDO2 credential & assertion via WebCrypto (verified by @simplewebauthn/server)
      const keyPair = await crypto.subtle.generateKey(
        { name: 'ECDSA', namedCurve: 'P-256' },
        true,
        ['sign', 'verify']
      );
      const jwk = await crypto.subtle.exportKey('jwk', keyPair.publicKey);
      const credIdBytes = crypto.getRandomValues(new Uint8Array(16));
      const credId = toBase64Url(credIdBytes);

      const rpHash = new Uint8Array(
        await crypto.subtle.digest('SHA-256', new TextEncoder().encode(optData.rpId))
      );

      // Register via WebAuthn attestation object (none)
      const xBytes = fromBase64Url(jwk.x || '');
      const yBytes = fromBase64Url(jwk.y || '');
      const coseKey = new Uint8Array(77);
      coseKey.set([0xa5, 0x01, 0x02, 0x03, 0x26, 0x20, 0x01, 0x21, 0x58, 0x20], 0);
      coseKey.set(xBytes, 10);
      coseKey.set([0x22, 0x58, 0x20], 42);
      coseKey.set(yBytes, 45);

      const authDataReg = new Uint8Array(37 + 16 + 2 + credIdBytes.length + coseKey.length);
      authDataReg.set(rpHash, 0);
      authDataReg[32] = 0x41; // UP + AT
      authDataReg.set(new Uint8Array(16), 37); // AAGUID
      authDataReg[53] = 0;
      authDataReg[54] = credIdBytes.length;
      authDataReg.set(credIdBytes, 55);
      authDataReg.set(coseKey, 55 + credIdBytes.length);

      // Minimal CBOR attestationObject: { fmt: "none", attStmt: {}, authData: bstr }
      const fmtBytes = new TextEncoder().encode('none');
      const attObj = new Uint8Array(
        1 + 4 + 1 + fmtBytes.length + 8 + 1 + 9 + 3 + authDataReg.length
      );
      let off = 0;
      attObj[off++] = 0xa3; // map(3)
      // "fmt": "none"
      attObj[off++] = 0x63;
      attObj.set(new TextEncoder().encode('fmt'), off);
      off += 3;
      attObj[off++] = 0x64;
      attObj.set(fmtBytes, off);
      off += fmtBytes.length;
      // "attStmt": {}
      attObj[off++] = 0x67;
      attObj.set(new TextEncoder().encode('attStmt'), off);
      off += 7;
      attObj[off++] = 0xa0;
      // "authData": bstr
      attObj[off++] = 0x68;
      attObj.set(new TextEncoder().encode('authData'), off);
      off += 8;
      attObj[off++] = 0x59;
      attObj[off++] = (authDataReg.length >> 8) & 0xff;
      attObj[off++] = authDataReg.length & 0xff;
      attObj.set(authDataReg, off);

      const regClientData = toBase64Url(
        new TextEncoder().encode(
          JSON.stringify({
            type: 'webauthn.create',
            challenge: optData.options.challenge,
            origin: optData.origin,
            crossOrigin: false
          })
        )
      );

      await fetch('/api/workforce-identity/webauthn/verify', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'X-Session-Id': sessionId },
        body: JSON.stringify({
          session_id: sessionId,
          mode: 'register',
          actorName: secConsultantName,
          response: {
            id: credId,
            rawId: credId,
            type: 'public-key',
            clientExtensionResults: {},
            response: {
              clientDataJSON: regClientData,
              attestationObject: toBase64Url(attObj)
            }
          }
        })
      });

      // Now request authentication challenge and sign Custodian 2/2 assertion
      const authOptRes = await fetch('/api/workforce-identity/webauthn/options', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'X-Session-Id': sessionId },
        body: JSON.stringify({
          session_id: sessionId,
          mode: 'authenticate',
          actorName: secConsultantName
        })
      });
      const authOpt = (await authOptRes.json()) as {
        options: { challenge: string };
        origin: string;
      };

      const authClientBytes = new TextEncoder().encode(
        JSON.stringify({
          type: 'webauthn.get',
          challenge: authOpt.options.challenge,
          origin: authOpt.origin,
          crossOrigin: false
        })
      );
      const authClientHash = new Uint8Array(await crypto.subtle.digest('SHA-256', authClientBytes));
      const authDataGet = new Uint8Array(37);
      authDataGet.set(rpHash, 0);
      authDataGet[32] = 0x01; // UP
      authDataGet[36] = 0x01; // signCount = 1

      const signedInput = new Uint8Array(authDataGet.length + authClientHash.length);
      signedInput.set(authDataGet, 0);
      signedInput.set(authClientHash, authDataGet.length);

      const rawSig = new Uint8Array(
        await crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, keyPair.privateKey, signedInput)
      );
      const derSig = p1363ToDerBrowser(rawSig);

      const verifyRes = await fetch('/api/workforce-identity/webauthn/verify', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'X-Session-Id': sessionId },
        body: JSON.stringify({
          session_id: sessionId,
          mode: 'authenticate',
          actorName: secConsultantName,
          response: {
            id: credId,
            rawId: credId,
            type: 'public-key',
            clientExtensionResults: {},
            response: {
              clientDataJSON: toBase64Url(authClientBytes),
              authenticatorData: toBase64Url(authDataGet),
              signature: toBase64Url(derSig)
            }
          }
        })
      });
      const verifyData = (await verifyRes.json()) as { state?: WorkforceSessionState };
      if (verifyData.state) {
        setState(verifyData.state);
      }
      return verifyRes.ok;
    } finally {
      setBusy(false);
    }
  };

  const handleReset = async (): Promise<boolean> => {
    setBusy(true);
    try {
      const res = await fetch('/api/workforce-identity/reset', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'X-Session-Id': sessionId },
        body: JSON.stringify({ session_id: sessionId })
      });
      const data = (await res.json()) as { state?: WorkforceSessionState };
      if (data.state) {
        setState(data.state);
        setLastResponse(null);
        setInspectedEvent(null);
      }
      return res.ok;
    } finally {
      setBusy(false);
    }
  };

  const guided = useGuidedFlow<WorkforceStep>({
    storagePrefix: 'workforce-identity',
    missions: WORKFORCE_MISSIONS,
    state,
    reset: handleReset,
    navigate: (step) => {
      setViewMode('split');
      if (step.locate.pane === 'ops') {
        setActiveUserId(step.locate.userId);
        setMobileSeat('fincore-sre');
      } else {
        setControlTab(step.locate.tab);
        setMobileSeat('okta-itp-vault');
      }
    },
    openTour: startWorkforceTour
  });

  const runGuidedStep = (step: WorkforceStep) => guided.guard(step, () => runGuidedStepRaw(step));

  const runGuidedStepRaw = async (step: WorkforceStep) => {
    const run = step.run;
    if (run.type === 'action') {
      const data = await handleExecuteAction(run.actionId, run.userId);
      if (data) {
        guided.record(step, {
          code: `${data.httpStatus} ${data.outcomeCode}`,
          tone: data.httpStatus >= 400 ? 'block' : 'ok',
          text: data.message
        });
      } else {
        guided.record(step, requestFailedResult());
      }
      return;
    }
    if (run.type === 'policy') await handleUpdatePolicies(run.patch);
    else if (run.type === 'caep') await handleTriggerCaepLogout(run.userId, run.reason);
    else await handleCustodian2WebAuthn();
    guided.record(step, { code: step.resultCode || 'APPLIED', tone: 'ok', text: step.resultNote || '' });
  };

  const badCount = state.events.filter((e) => e.decision !== 'ALLOWED').length;
  const mobileSeats: RoleSeatItem<MobileSeatId>[] = [
    {
      id: 'fincore-sre',
      name: WORKFORCE_USERS[activeUserId].name,
      roleLabel: 'Op/Eng · FinCore & SRE',
      appLabel: 'FinCore ERP & SRE Console'
    },
    {
      id: 'okta-itp-vault',
      name: secConsultantName,
      roleLabel: 'Security Consultant',
      appLabel: 'Okta ITP & 2-of-2 Vault',
      isAssignedSecurityRole: true,
      badge: badCount > 0 ? { text: `${badCount} alerts`, tone: 'crimson', pulse: true } : null
    }
  ];

  const showOps = viewMode === 'split' || viewMode === 'ops';
  const showSec = viewMode === 'split' || viewMode === 'control-plane';

  return (
    <div className="wf-shell">
      <header className="wf-topbar">
        <div className="wf-topbar-left">
          <a
            href="/"
            style={{
              fontSize: 'var(--text-xs)',
              fontWeight: 700,
              color: 'var(--text-secondary)',
              textDecoration: 'none'
            }}
          >
            ← Workbenches
          </a>
          <span style={{ fontSize: 'var(--text-sm)', fontWeight: 700 }}>
            IT &amp; Identity · Just-in-time admin access
          </span>
        </div>

        <div className="wf-topbar-right">
          <GuidedModeSwitch mode={guided.mode} onChange={guided.setMode} onTour={() => startWorkforceTour(guided.mode)} />
          {guided.mode === 'free' && (
          <div className="wf-segmented" role="group" aria-label="Layout Mode">
            <button
              type="button"
              className={`wf-segmented-btn ${viewMode === 'split' ? 'is-active' : ''}`}
              onClick={() => setViewMode('split')}
            >
              <Columns2 size={13} />
              <span>Split View</span>
            </button>
            <button
              type="button"
              className={`wf-segmented-btn ${viewMode === 'ops' ? 'is-active' : ''}`}
              onClick={() => setViewMode('ops')}
            >
              <Monitor size={13} />
              <span>FinCore &amp; SRE Only</span>
            </button>
            <button
              type="button"
              className={`wf-segmented-btn ${viewMode === 'control-plane' ? 'is-active' : ''}`}
              onClick={() => setViewMode('control-plane')}
            >
              <Shield size={13} />
              <span>Control Plane Only</span>
            </button>
          </div>
          )}

          {guided.mode === 'free' && (
            <button type="button" className="btn btn-secondary" disabled={busy} onClick={handleReset}>
              <RotateCcw size={13} />
              <span>Reset</span>
            </button>
          )}
        </div>
      </header>

      {guided.mode === 'guided' ? (
        <GuidedMode
          finish={{
            title: 'You locked down privileged access in four moves',
            text: 'You removed standing admin, cut off a stolen session without a blanket lockout, made backups undeletable and required two people for break-glass.'
          }}
          missions={WORKFORCE_MISSIONS}
          missionIndex={guided.missionIndex}
          completed={guided.completed}
          busy={busy}
          lastResult={guided.lastResult}
          stepResults={guided.stepResults}
          onRunStep={runGuidedStep}
          onLocate={guided.locate}
          onNextMission={guided.nextMission}
          onRestartMission={guided.restartMission}
          onOpenFreeStyle={() => guided.setMode('free')}
          onReplay={guided.replay}
        />
      ) : (
      <>
      <GuidedMissionCards missions={WORKFORCE_MISSIONS} earned={guided.earned} />
      {guided.located && <GuidedLocatedBanner from={guided.located.from} onBack={() => guided.setMode('guided')} />}

      <div className="wf-mobile-switcher">
        <RoleSwitcherBar
          seats={mobileSeats}
          activeSeatId={mobileSeat}
          onSelectSeat={setMobileSeat}
          currentUserName={verifiedUser.name}
          ariaLabel="Switch between FinCore & SRE Console and Okta ITP Control Plane"
        />
      </div>

      <main className="wf-workspace">
        <div className={`wf-split-grid ${viewMode !== 'split' ? 'is-single' : ''}`}>
          {showOps && (
            <div className={mobileSeat === 'fincore-sre' ? '' : 'hidden-mobile'}>
              <FinCoreSrePane
                state={state}
                activeUserId={activeUserId}
                busy={busy}
                lastResponse={lastResponse}
                onSelectUser={setActiveUserId}
                onExecuteAction={handleExecuteAction}
              />
            </div>
          )}

          {showSec && (
            <div className={mobileSeat === 'okta-itp-vault' ? '' : 'hidden-mobile'}>
              <OktaItpControlPlane
                state={state}
                secConsultantName={secConsultantName}
                activeTab={controlTab}
                busy={busy}
                onChangeTab={setControlTab}
                onInspectEvent={setInspectedEvent}
                onUpdatePolicies={handleUpdatePolicies}
                onTriggerCaepLogout={handleTriggerCaepLogout}
                onCustodian2WebAuthn={handleCustodian2WebAuthn}
              />
            </div>
          )}
        </div>
      </main>

      </>
      )}

      <ForensicDrawer
        event={inspectedEvent}
        scimDirectory={state.scimDirectory}
        busy={busy}
        onClose={() => setInspectedEvent(null)}
        onTriggerCaepLogout={handleTriggerCaepLogout}
        onJumpToVault={() => setControlTab('break-glass')}
      />

      <XRayTelemetryDrawer spans={spans} />
    </div>
  );
};
