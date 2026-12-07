import React from 'react';
import { ArrowRight, ShieldAlert, UserX } from 'lucide-react';
import { CodeProofBlock, InspectionDrawer, StatusBadge } from '@c2pig/lab-shell';
import type {
  ScimUserRecord,
  WorkforceTelemetryEvent,
  WorkforceUserId
} from '../../contracts/workforceContract.ts';

export interface ForensicDrawerProps {
  event: WorkforceTelemetryEvent | null;
  scimDirectory: Record<WorkforceUserId, ScimUserRecord>;
  busy: boolean;
  onClose: () => void;
  onTriggerCaepLogout: (userId: WorkforceUserId, reason: string) => void;
  onJumpToVault: () => void;
}

export const ForensicDrawer: React.FC<ForensicDrawerProps> = ({
  event,
  scimDirectory,
  busy,
  onClose,
  onTriggerCaepLogout,
  onJumpToVault
}) => {
  const isRevoked = event ? scimDirectory[event.userId]?.caepRevoked : false;

  return (
    <InspectionDrawer
      open={Boolean(event)}
      onClose={onClose}
      title={event ? `Okta ITP Forensic · ${event.outcomeCode}` : 'Forensic Trace'}
      subtitle={event ? `${event.userName} · ${event.location} · ${event.timestamp}` : undefined}
      badge={
        event ? (
          <StatusBadge
            tone={
              event.decision === 'ALLOWED'
                ? 'allowed'
                : event.decision === 'WARN'
                  ? 'warn'
                  : 'blocked'
            }
            mono
            size="sm"
          >
            {event.httpStatus} {event.outcomeCode}
          </StatusBadge>
        ) : undefined
      }
      footer={
        event ? (
          <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 8, width: '100%', flexWrap: 'wrap' }}>
            <button
              type="button"
              className="btn btn-primary"
              disabled={busy || isRevoked}
              onClick={() =>
                onTriggerCaepLogout(
                  event.userId,
                  `Surgical CAEP Universal Logout triggered from ITP Forensic (${event.outcomeCode})`
                )
              }
            >
              <UserX size={14} />
              <span>
                {isRevoked
                  ? `${event.userName} Already CAEP Revoked`
                  : `Fire CAEP Universal Logout (${event.userName})`}
              </span>
            </button>
            <button
              type="button"
              className="btn btn-secondary"
              onClick={() => {
                onClose();
                onJumpToVault();
              }}
            >
              <span>2-of-2 Break-Glass Vault</span>
              <ArrowRight size={13} />
            </button>
          </div>
        ) : undefined
      }
    >
      {event && (
        <div style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
          <div
            style={{
              padding: 10,
              borderRadius: 'var(--radius-md)',
              border: '1px solid var(--border-subtle)',
              backgroundColor: 'var(--bg-canvas)',
              fontSize: 'var(--text-xs)'
            }}
          >
            <div style={{ display: 'flex', alignItems: 'center', gap: 6, fontWeight: 700, marginBottom: 4 }}>
              <ShieldAlert size={14} />
              <span>Event Summary</span>
            </div>
            <div>{event.summary}</div>
            <div style={{ marginTop: 6, color: 'var(--text-secondary)', fontFamily: 'var(--font-mono)', fontSize: '11px' }}>
              traceparent: {event.traceparent}
            </div>
          </div>

          {event.opaDecision && (
            <CodeProofBlock
              title="OPA / Rego WASM Policy Evaluation (workforce_sod.wasm)"
              code={JSON.stringify(event.opaDecision, null, 2)}
              language="json"
            />
          )}

          {event.erpVerification && (
            <CodeProofBlock
              title="Downstream IAM-Locked FinCore ERP Verification"
              code={JSON.stringify(event.erpVerification, null, 2)}
              language="json"
            />
          )}

          {event.r2Response && (
            <CodeProofBlock
              title="Cloudflare R2 Object Lock Probe"
              code={JSON.stringify(event.r2Response, null, 2)}
              language="json"
            />
          )}

          {event.caepSetJwt && (
            <CodeProofBlock
              title="Signed OpenID CAEP session-revoked SET (ES256)"
              code={event.caepSetJwt}
              language="text"
            />
          )}
        </div>
      )}
    </InspectionDrawer>
  );
};
