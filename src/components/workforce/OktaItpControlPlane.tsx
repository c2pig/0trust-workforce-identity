import { MISSION_TAG_NAME } from '../../guided/workforceMissions.ts';
import React, { useState } from 'react';
import {
  Activity,
  CheckCircle2,
  Fingerprint,
  Lock,
  Shield,
  Sliders,
  UserX,
  Users
} from 'lucide-react';
import { CodeProofBlock, StatusBadge } from '@c2pig/lab-shell';
import type {
  WorkforcePolicies,
  WorkforceSessionState,
  WorkforceTelemetryEvent,
  WorkforceUserId
} from '../../contracts/workforceContract.ts';

export type ControlPlaneTab = 'itp-log' | 'policies' | 'break-glass' | 'scim-caep';

export interface OktaItpControlPlaneProps {
  state: WorkforceSessionState;
  secConsultantName: string;
  activeTab: ControlPlaneTab;
  busy: boolean;
  onChangeTab: (tab: ControlPlaneTab) => void;
  onInspectEvent: (event: WorkforceTelemetryEvent) => void;
  onUpdatePolicies: (patch: Partial<WorkforcePolicies>) => void;
  onTriggerCaepLogout: (userId: WorkforceUserId, reason: string) => void;
  onCustodian2WebAuthn: () => void;
}

export const OktaItpControlPlane: React.FC<OktaItpControlPlaneProps> = ({
  state,
  secConsultantName,
  activeTab,
  busy,
  onChangeTab,
  onInspectEvent,
  onUpdatePolicies,
  onTriggerCaepLogout,
  onCustodian2WebAuthn
}) => {
  const [filter, setFilter] = useState<'ALL' | 'BLOCKED' | 'ALLOWED'>('ALL');

  const filteredEvents = state.events.filter((e) => {
    if (filter === 'ALL') return true;
    if (filter === 'BLOCKED') return e.decision === 'BLOCKED' || e.decision === 'WARN';
    return e.decision === 'ALLOWED';
  });

  const policyRows: {
    key: keyof WorkforcePolicies;
    title: string;
    detail: string;
    tag: 'M1' | 'M2' | 'M3' | 'M4';
  }[] = [
    {
      key: 'zeroStandingPrivilege',
      title: 'Zero Standing Privilege (ZSP-001)',
      detail: 'Revokes persistent FinCore Admin role; enforces 15m KMS-signed JIT tokens.',
      tag: 'M1'
    },
    {
      key: 'enforceSodFin001',
      title: 'OPA/Rego Separation of Duties (SOD-FIN-001)',
      detail: 'Evaluates workforce_sod.wasm to block self-approval (requester == approver).',
      tag: 'M1'
    },
    {
      key: 'impossibleTravelDetection',
      title: 'Okta ITP Impossible Travel Detection',
      detail: 'Flags SG -> DE token replay anomalies and surfaces CAEP Universal Logout.',
      tag: 'M2'
    },
    {
      key: 'r2ObjectLockCompliance',
      title: 'Cloudflare R2 Object Lock (COMPLIANCE)',
      detail: 'Locks golden ledger snapshots in WORM COMPLIANCE mode (403 R2_IMMUTABILITY_HELD).',
      tag: 'M3'
    },
    {
      key: 'requireDualCustodyFido2',
      title: '2-of-2 FIDO2 Break-Glass Quorum (QUORUM-001)',
      detail: 'Blocks unilateral SRE failover; requires independent SRE 1/2 + CISO FIDO2 2/2.',
      tag: 'M4'
    }
  ];

  return (
    <section className="wf-pane" aria-label="Okta ITP and Break-Glass Control Plane">
      <div className="wf-pane-header wf-pane-header--sec">
        <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
          <Shield size={16} />
          <div>
            <div style={{ fontSize: 'var(--text-sm)', fontWeight: 'var(--weight-bold)' }}>
              Okta System Log / ITP &amp; 2-of-2 Break-Glass Vault
            </div>
            <div style={{ fontSize: '11px', opacity: 0.85 }}>
              {secConsultantName} · Security Role Control Plane
            </div>
          </div>
        </div>
        <StatusBadge tone="allowed" size="sm">
          Zero Self-Triggers
        </StatusBadge>
      </div>

      <div className="wf-tabs" role="tablist">
        <button
          type="button"
          role="tab"
          aria-selected={activeTab === 'itp-log'}
          className={`wf-tab-btn ${activeTab === 'itp-log' ? 'is-active' : ''}`}
          onClick={() => onChangeTab('itp-log')}
        >
          <Activity size={13} />
          <span>System Log / ITP ({state.events.length})</span>
        </button>
        <button
          type="button"
          role="tab"
          aria-selected={activeTab === 'policies'}
          className={`wf-tab-btn ${activeTab === 'policies' ? 'is-active' : ''}`}
          onClick={() => onChangeTab('policies')}
        >
          <Sliders size={13} />
          <span>SoD &amp; Guardrail Policies</span>
        </button>
        <button
          type="button"
          role="tab"
          aria-selected={activeTab === 'break-glass'}
          className={`wf-tab-btn ${activeTab === 'break-glass' ? 'is-active' : ''}`}
          onClick={() => onChangeTab('break-glass')}
        >
          <Lock size={13} />
          <span>2-of-2 Break-Glass Vault</span>
        </button>
        <button
          type="button"
          role="tab"
          aria-selected={activeTab === 'scim-caep'}
          className={`wf-tab-btn ${activeTab === 'scim-caep' ? 'is-active' : ''}`}
          onClick={() => onChangeTab('scim-caep')}
        >
          <Users size={13} />
          <span>SCIM &amp; CAEP</span>
        </button>
      </div>

      <div className="wf-pane-body">
        {activeTab === 'itp-log' && (
          <>
            <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 8, flexWrap: 'wrap' }}>
              <span style={{ fontSize: 'var(--text-xs)', color: 'var(--text-secondary)' }}>
                Click any event to open the Forensic Drawer &amp; fire surgical CAEP Universal Logout.
              </span>
              <div style={{ display: 'flex', gap: 4 }}>
                {(['ALL', 'BLOCKED', 'ALLOWED'] as const).map((f) => (
                  <button
                    key={f}
                    type="button"
                    className={`wf-segmented-btn ${filter === f ? 'is-active' : ''}`}
                    style={{ border: '1px solid var(--border-subtle)' }}
                    onClick={() => setFilter(f)}
                  >
                    {f}
                  </button>
                ))}
              </div>
            </div>

            {filteredEvents.length === 0 ? (
              <div
                style={{
                  padding: 20,
                  textAlign: 'center',
                  color: 'var(--text-secondary)',
                  fontSize: 'var(--text-xs)',
                  border: '1px dashed var(--border-subtle)',
                  borderRadius: 'var(--radius-md)'
                }}
              >
                No telemetry events yet. Execute actions in the Left Pane (FinCore ERP &amp; SRE) to populate the Okta System Log.
              </div>
            ) : (
              <div style={{ display: 'flex', flexDirection: 'column', gap: 6, maxHeight: 420, overflowY: 'auto' }}>
                {filteredEvents.map((ev) => (
                  <button
                    key={ev.id}
                    type="button"
                    className="wf-log-row"
                    onClick={() => onInspectEvent(ev)}
                  >
                    <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 8 }}>
                      <div style={{ display: 'flex', alignItems: 'center', gap: 6 }}>
                        <StatusBadge
                          tone={
                            ev.decision === 'ALLOWED'
                              ? 'allowed'
                              : ev.decision === 'WARN'
                                ? 'warn'
                                : 'blocked'
                          }
                          mono
                          size="sm"
                        >
                          {ev.httpStatus} {ev.outcomeCode}
                        </StatusBadge>
                        <span style={{ fontSize: 'var(--text-xs)', fontWeight: 'var(--weight-bold)' }}>
                          {ev.userName}
                        </span>
                      </div>
                      <span style={{ fontSize: '10.5px', color: 'var(--text-muted)', fontFamily: 'var(--font-mono)' }}>
                        {ev.category} · {ev.location}
                      </span>
                    </div>
                    <div style={{ fontSize: '11.5px', color: 'var(--text-secondary)' }}>{ev.summary}</div>
                  </button>
                ))}
              </div>
            )}
          </>
        )}

        {activeTab === 'policies' && (
          <div style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
            {policyRows.map((row) => {
              const enabled = state.policies[row.key];
              return (
                <div key={row.key} className="wf-policy-row" data-focus={`policy:${row.key}`}>
                  <div>
                    <div style={{ display: 'flex', alignItems: 'center', gap: 6 }}>
                      <span style={{ fontSize: 'var(--text-xs)', fontWeight: 'var(--weight-bold)' }}>
                        {row.title}
                      </span>
                      <StatusBadge tone="neutral" size="sm">
                        {MISSION_TAG_NAME[row.tag]}
                      </StatusBadge>
                    </div>
                    <div style={{ fontSize: '11px', color: 'var(--text-secondary)', marginTop: 2 }}>
                      {row.detail}
                    </div>
                  </div>
                  <button
                    type="button"
                    disabled={busy}
                    className={`btn ${enabled ? 'btn-primary' : 'btn-secondary'}`}
                    onClick={() => onUpdatePolicies({ [row.key]: !enabled })}
                  >
                    {enabled ? 'Enforced' : 'Disabled'}
                  </button>
                </div>
              );
            })}
          </div>
        )}

        {activeTab === 'break-glass' && (
          <div style={{ display: 'flex', flexDirection: 'column', gap: 10 }}>
            <div
              style={{
                padding: '10px 12px',
                borderRadius: 'var(--radius-md)',
                border: '1px solid var(--border-subtle)',
                backgroundColor: 'var(--bg-canvas)',
                fontSize: '11.5px'
              }}
            >
              <strong>Out-of-Band 2-of-2 Dual-Custody Vault:</strong> Custodian 1 (SRE Lead) state is
              strictly read-only here. CISO must independently co-sign via{' '}
              <code>@simplewebauthn/server</code> FIDO2 verification.
            </div>

            <div style={{ display: 'grid', gridTemplateColumns: 'repeat(2, minmax(0, 1fr))', gap: 8 }}>
              <div className="wf-policy-row" style={{ flexDirection: 'column', alignItems: 'flex-start', gap: 6 }}>
                <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', width: '100%' }}>
                  <span style={{ fontSize: 'var(--text-xs)', fontWeight: 700 }}>Custodian 1/2 · SRE (Read-Only)</span>
                  <StatusBadge tone={state.breakGlass.custodian1Signed ? 'allowed' : 'neutral'} size="sm">
                    {state.breakGlass.custodian1Signed ? 'Signed' : 'Awaiting SRE'}
                  </StatusBadge>
                </div>
                <div style={{ fontSize: '11px', color: 'var(--text-secondary)' }}>
                  {state.breakGlass.custodian1Signed
                    ? `Signed by ${state.breakGlass.custodian1Actor} at ${state.breakGlass.custodian1SignedAt}`
                    : 'Alex Rivera must sign Custodian 1/2 from the Left Pane SRE Console.'}
                </div>
              </div>

              <div className="wf-policy-row" style={{ flexDirection: 'column', alignItems: 'flex-start', gap: 6 }}>
                <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', width: '100%' }}>
                  <span style={{ fontSize: 'var(--text-xs)', fontWeight: 700 }}>Custodian 2/2 · CISO FIDO2</span>
                  <StatusBadge tone={state.breakGlass.custodian2Signed ? 'allowed' : 'neutral'} size="sm">
                    {state.breakGlass.custodian2Signed ? 'Verified' : 'Pending FIDO2'}
                  </StatusBadge>
                </div>
                <button
                  type="button"
                  disabled={busy || state.breakGlass.custodian2Signed}
                  className="btn btn-primary"
                  data-focus="cosign"
                  onClick={onCustodian2WebAuthn}
                >
                  <Fingerprint size={14} />
                  <span>
                    {state.breakGlass.custodian2Signed
                      ? '2-of-2 FIDO2 Co-Signed'
                      : busy
                        ? 'Waiting for the security key tap…'
                        : 'Sign Custodian 2/2 (FIDO2)'}
                  </span>
                </button>
              </div>
            </div>

            {state.breakGlass.failoverActive && (
              <div
                style={{
                  padding: '8px 10px',
                  borderRadius: 'var(--radius-md)',
                  border: '1px solid var(--accent-emerald-border)',
                  backgroundColor: 'var(--accent-emerald-dim)',
                  display: 'flex',
                  alignItems: 'center',
                  gap: 8,
                  fontSize: 'var(--text-xs)',
                  fontWeight: 700
                }}
              >
                <CheckCircle2 size={15} />
                <span>Warm-Standby Failover Unlocked (2-of-2 Dual Custody Verified)</span>
              </div>
            )}

            <div>
              <div style={{ fontSize: 'var(--text-xs)', fontWeight: 700, marginBottom: 4 }}>
                Immutable Break-Glass Audit Log ({state.breakGlass.auditLog.length})
              </div>
              <CodeProofBlock
                title="audit_log (append-only)"
                code={
                  state.breakGlass.auditLog.length > 0
                    ? JSON.stringify(state.breakGlass.auditLog, null, 2)
                    : '[] // No break-glass events recorded yet'
                }
                language="json"
              />
            </div>
          </div>
        )}

        {activeTab === 'scim-caep' && (
          <div style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
            {(Object.keys(state.scimDirectory) as WorkforceUserId[]).map((uid) => {
              const u = state.scimDirectory[uid];
              return (
                <div key={uid} className="wf-policy-row" data-focus={`caep:${uid}`}>
                  <div>
                    <div style={{ display: 'flex', alignItems: 'center', gap: 6, flexWrap: 'wrap' }}>
                      <span style={{ fontSize: 'var(--text-xs)', fontWeight: 700 }}>{u.name}</span>
                      <StatusBadge tone={u.caepRevoked ? 'blocked' : 'allowed'} size="sm">
                        {u.caepRevoked ? 'CAEP Revoked' : 'Active'}
                      </StatusBadge>
                      {u.standingAdmin && (
                        <StatusBadge tone="warn" size="sm">
                          Standing Admin
                        </StatusBadge>
                      )}
                    </div>
                    <div style={{ fontSize: '11px', color: 'var(--text-secondary)', marginTop: 2 }}>
                      {u.email} · Groups: {u.groups.join(', ')} · Loc: {u.sessionLocation}
                    </div>
                  </div>
                  <button
                    type="button"
                    disabled={busy || u.caepRevoked}
                    className="btn btn-secondary"
                    onClick={() =>
                      onTriggerCaepLogout(uid, `Manual CAEP Universal Logout for ${u.email}`)
                    }
                  >
                    <UserX size={13} />
                    <span>{u.caepRevoked ? 'Revoked' : 'CAEP Logout'}</span>
                  </button>
                </div>
              );
            })}
          </div>
        )}
      </div>
    </section>
  );
};
