import { MISSION_TAG_NAME } from '../../guided/workforceMissions.ts';
import React from 'react';
import { Briefcase, HardDrive, KeyRound, Play, ShieldAlert, ShieldCheck, UserCheck } from 'lucide-react';
import { StatusBadge } from '@c2pig/lab-shell';
import {
  WORKFORCE_ACTIONS,
  WORKFORCE_USERS,
  type WorkforceActionId,
  type WorkforceActionResponse,
  type WorkforceSessionState,
  type WorkforceUserId
} from '../../contracts/workforceContract.ts';

export interface FinCoreSrePaneProps {
  state: WorkforceSessionState;
  activeUserId: WorkforceUserId;
  busy: boolean;
  lastResponse: WorkforceActionResponse | null;
  onSelectUser: (userId: WorkforceUserId) => void;
  onExecuteAction: (actionId: WorkforceActionId) => void;
}

export const FinCoreSrePane: React.FC<FinCoreSrePaneProps> = ({
  state,
  activeUserId,
  busy,
  lastResponse,
  onSelectUser,
  onExecuteAction
}) => {
  const activeUser = WORKFORCE_USERS[activeUserId];
  const scimUser = state.scimDirectory[activeUserId];
  const actions = WORKFORCE_ACTIONS.filter((a) => a.userId === activeUserId);

  return (
    <section className="wb-pane" aria-label="FinCore Treasury ERP and SRE Failover Task Screen">
      <div className="wb-pane-header wb-pane-header--ops">
        <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
          <Briefcase size={18} style={{ color: 'var(--accent-primary)', flexShrink: 0 }} />
          <div>
            <div className="wb-pane-title">
              FinCore Treasury ERP &amp; SRE Failover Console
            </div>
            <div className="wb-pane-subtitle">
              Op/Eng Task Screen · Emits Good &amp; Bad Workforce/SRE Events
            </div>
          </div>
        </div>
        <StatusBadge tone={scimUser.caepRevoked ? 'blocked' : 'allowed'} size="sm" dot>
          {scimUser.caepRevoked ? 'Session Revoked (CAEP)' : `${scimUser.sessionLocation}`}
        </StatusBadge>
      </div>

      <div className="wb-pane-body">
        {/* Persona Switcher */}
        <div>
          <div
            style={{
              fontSize: 'var(--text-xs)',
              fontWeight: 'var(--weight-bold)',
              color: 'var(--text-secondary)',
              marginBottom: 6
            }}
          >
            Active Operator / Engineer Persona
          </div>
          <div className="wf-persona-tabs">
            {(Object.keys(WORKFORCE_USERS) as WorkforceUserId[]).map((uid) => {
              const u = WORKFORCE_USERS[uid];
              const scim = state.scimDirectory[uid];
              const selected = uid === activeUserId;
              return (
                <button
                  key={uid}
                  type="button"
                  data-focus={`persona:${uid}`}
                  className={`wf-persona-btn ${selected ? 'is-active' : ''}`}
                  onClick={() => onSelectUser(uid)}
                >
                  <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 4 }}>
                    <span style={{ fontSize: 'var(--text-xs)', fontWeight: 'var(--weight-bold)' }}>
                      {u.name}
                    </span>
                    {scim.caepRevoked && (
                      <StatusBadge tone="blocked" size="sm">
                        CAEP
                      </StatusBadge>
                    )}
                  </div>
                  <span style={{ fontSize: 'var(--text-xs)', color: 'var(--text-secondary)' }}>{u.role}</span>
                </button>
              );
            })}
          </div>
        </div>

        {/* Persona Context Strip */}
        <div
          style={{
            padding: '8px 10px',
            borderRadius: 'var(--radius-md)',
            border: '1px solid var(--border-subtle)',
            backgroundColor: 'var(--bg-canvas)',
            display: 'flex',
            alignItems: 'center',
            justifyContent: 'space-between',
            gap: 8,
            flexWrap: 'wrap',
            fontSize: '11.5px'
          }}
        >
          <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
            <UserCheck size={14} style={{ color: 'var(--accent-primary)' }} />
            <span style={{ fontWeight: 'var(--weight-semibold)' }}>{activeUser.email}</span>
            <span style={{ color: 'var(--text-secondary)' }}>· {activeUser.department}</span>
          </div>
          <div style={{ display: 'flex', alignItems: 'center', gap: 6, flexWrap: 'wrap' }}>
            {activeUserId === 'maya.lin' && (
              <StatusBadge tone={scimUser.standingAdmin ? 'warn' : 'allowed'} size="sm">
                {scimUser.standingAdmin ? 'Standing Admin: ON' : 'Zero Standing Priv'}
              </StatusBadge>
            )}
            {state.activeJit && (
              <StatusBadge tone={state.activeJit.status === 'APPROVED' ? 'allowed' : 'neutral'} size="sm">
                JIT: {state.activeJit.status}
              </StatusBadge>
            )}
            {activeUserId === 'alex.rivera' && (
              <StatusBadge tone={state.r2Worm.objectLockMode === 'COMPLIANCE' ? 'allowed' : 'warn'} size="sm">
                R2: {state.r2Worm.objectLockMode}
              </StatusBadge>
            )}
          </div>
        </div>

        {/* Action Grid */}
        <div>
          <div
            style={{
              fontSize: 'var(--text-xs)',
              fontWeight: 'var(--weight-bold)',
              color: 'var(--text-secondary)',
              marginBottom: 6
            }}
          >
            FinCore &amp; SRE Actions ({activeUser.name})
          </div>
          <div className="wf-action-grid">
            {actions.map((action) => (
              <button
                key={action.id}
                type="button"
                data-focus={`action:${action.id}`}
                disabled={busy}
                className={`wf-action-card is-${action.kind}`}
                onClick={() => onExecuteAction(action.id)}
              >
                <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 6 }}>
                  <span style={{ fontSize: 'var(--text-xs)', fontWeight: 'var(--weight-bold)' }}>
                    {action.label}
                  </span>
                  <StatusBadge
                    tone={
                      action.kind === 'bad' ? 'blocked' : action.kind === 'good' ? 'allowed' : 'neutral'
                    }
                    size="sm"
                  >
                    {MISSION_TAG_NAME[action.missionHint]}
                  </StatusBadge>
                </div>
                <span style={{ fontSize: 'var(--text-xs)', color: 'var(--text-secondary)', lineHeight: 1.4 }}>
                  {action.description}
                </span>
                <div
                  style={{
                    marginTop: 4,
                    display: 'inline-flex',
                    alignItems: 'center',
                    gap: 4,
                    fontSize: 'var(--text-xs)',
                    fontWeight: 'var(--weight-semibold)',
                    color: 'var(--accent-primary)'
                  }}
                >
                  <Play size={11} />
                  <span>Execute Action</span>
                </div>
              </button>
            ))}
          </div>
        </div>

        {/* Live Outcome Card */}
        <div
          style={{
            padding: '12px 14px',
            borderRadius: 'var(--radius-md)',
            border: '1px solid var(--border-code)',
            backgroundColor: 'var(--bg-code)',
            color: 'var(--text-code)',
            fontFamily: 'var(--font-mono)',
            fontSize: 'var(--text-xs)',
            display: 'flex',
            flexDirection: 'column',
            gap: 6
          }}
        >
          <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 8 }}>
            <span style={{ color: 'var(--text-code-muted)', fontWeight: 700 }}>LAST EXECUTION RESPONSE</span>
            {lastResponse ? (
              <StatusBadge
                tone={
                  lastResponse.event.decision === 'ALLOWED'
                    ? 'allowed'
                    : lastResponse.event.decision === 'WARN'
                      ? 'warn'
                      : 'blocked'
                }
                mono
                size="sm"
              >
                {lastResponse.httpStatus} {lastResponse.outcomeCode}
              </StatusBadge>
            ) : (
              <span style={{ color: 'var(--text-code-muted)' }}>Ready</span>
            )}
          </div>
          {lastResponse ? (
            <>
              <div style={{ color: 'var(--text-code)' }}>{lastResponse.message}</div>
              <div style={{ color: 'var(--text-code-muted)', fontSize: 'var(--text-2xs)', display: 'flex', gap: 12, flexWrap: 'wrap' }}>
                <span>actor={lastResponse.event.userName}</span>
                <span>loc={lastResponse.event.location}</span>
                {lastResponse.event.kmsKid && <span>kms={lastResponse.event.kmsKid}</span>}
                {lastResponse.event.r2Response && (
                  <span>
                    r2={lastResponse.event.r2Response.provider}:{lastResponse.event.r2Response.mode}
                  </span>
                )}
              </div>
            </>
          ) : (
            <div style={{ color: 'var(--text-code-muted)' }}>
              Select an action above to emit live telemetry to Okta System Log / ITP.
            </div>
          )}
        </div>

        {/* Active Break-Glass & R2 Summary */}
        <div style={{ display: 'grid', gridTemplateColumns: 'repeat(2, minmax(0, 1fr))', gap: 8 }}>
          <div
            style={{
              padding: '10px 12px',
              borderRadius: 'var(--radius-md)',
              border: '1px solid var(--border-subtle)',
              backgroundColor: 'var(--bg-canvas)',
              fontSize: 'var(--text-xs)'
            }}
          >
            <div style={{ display: 'flex', alignItems: 'center', gap: 5, fontWeight: 700, marginBottom: 3 }}>
              <HardDrive size={13} />
              <span>R2 Backup Snapshot</span>
            </div>
            <div style={{ color: 'var(--text-secondary)' }}>
              Mode: <strong>{state.r2Worm.objectLockMode}</strong> · RPO: <strong>{state.r2Worm.rpoMinutes}m</strong>
            </div>
          </div>
          <div
            style={{
              padding: '10px 12px',
              borderRadius: 'var(--radius-md)',
              border: '1px solid var(--border-subtle)',
              backgroundColor: 'var(--bg-canvas)',
              fontSize: 'var(--text-xs)'
            }}
          >
            <div style={{ display: 'flex', alignItems: 'center', gap: 5, fontWeight: 700, marginBottom: 3 }}>
              <KeyRound size={13} />
              <span>2-of-2 Break-Glass</span>
            </div>
            <div style={{ color: 'var(--text-secondary)' }}>
              SRE 1/2: <strong>{state.breakGlass.custodian1Signed ? 'Signed' : 'Pending'}</strong> · CISO 2/2:{' '}
              <strong>{state.breakGlass.custodian2Signed ? 'FIDO2 Verified' : 'Pending'}</strong>
            </div>
          </div>
        </div>
      </div>
    </section>
  );
};
