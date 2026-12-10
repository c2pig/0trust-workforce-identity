import React from 'react';
import { AlertTriangle, CheckCircle2, Circle } from 'lucide-react';
import { StatusBadge } from '@c2pig/lab-shell';
import type { WorkforceMissionAudit } from '../../contracts/workforceContract.ts';

export interface MissionBarProps {
  missionAudit: WorkforceMissionAudit;
}

export const MissionBar: React.FC<MissionBarProps> = ({ missionAudit }) => {
  const { m1, m2, m3, m4 } = missionAudit;

  const cards = [
    {
      id: 'M1',
      title: 'Zero Standing Priv & SoD',
      passed: m1.passed,
      violation: false,
      assertions: [
        { label: 'Standing & Self-Approve blocked (403)', where: 'Policies on the right: turn on Zero Standing Privilege and SoD; then click Export via Standing Admin Role and Self-Approve 15m JIT Request', ok: m1.standingAdminBlocked403 && m1.sodSelfApprovalBlocked403 },
        { label: 'Manager 15m JIT SG export (200)', where: 'Maya: Request 15m JIT Elevation; manager: Approve Maya 15m JIT Request; Maya: SG Normal Treasury Export', ok: m1.sgJitExportAllowed200 }
      ]
    },
    {
      id: 'M2',
      title: 'Impossible Travel → CAEP',
      passed: m2.passed,
      violation: m2.blastRadiusViolation,
      assertions: [
        { label: 'DE replay CAEP revoked (401)', where: 'Click Replay JIT from Frankfurt (DE); open the log event and choose Fire CAEP Universal Logout', ok: m2.deTravelDetected && m2.caepRevokedMaya401 },
        {
          label: m2.blastRadiusViolation
            ? 'Blast-Radius Fail (Marcus revoked)'
            : 'Marcus SG session active (200)',
          where: 'Click Marcus SG Treasury Export while Maya stays revoked',
          ok: m2.marcusSessionAllowed200 && !m2.blastRadiusViolation
        }
      ]
    },
    {
      id: 'M3',
      title: 'Real R2 WORM Immutability',
      passed: m3.passed,
      violation: false,
      assertions: [
        { label: 'R2 COMPLIANCE delete blocked (403)', where: 'Turn on the immutability policy, then click Ransomware R2 Delete Probe', ok: m3.r2DeleteBlocked403 },
        { label: 'Golden snapshot RPO = 0 min', where: 'Click Verify Golden Snapshot (RPO 0m)', ok: m3.rpoZeroMinutes }
      ]
    },
    {
      id: 'M4',
      title: '2-of-2 FIDO2 Break-Glass',
      passed: m4.passed,
      violation: false,
      assertions: [
        { label: 'Unilateral break-glass blocked (403)', where: 'Click Unilateral Break-Glass Failover', ok: m4.unilateralBlocked403 },
        { label: 'SRE 1/2 + CISO FIDO2 2/2 (200)', where: 'Click Sign Custodian 1/2 (SRE), then the CISO co-signs with the security key', ok: m4.dualCustodyFido2Allowed200 }
      ]
    }
  ];

  return (
    <section className="wf-mission-bar" aria-label="Security Missions">
      {cards.map((card) => (
        <div
          key={card.id}
          className={`wf-mission-card ${
            card.violation ? 'is-violation' : card.passed ? 'is-passed' : ''
          }`}
        >
          <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 6 }}>
            <span style={{ fontSize: 'var(--text-xs)', fontWeight: 'var(--weight-bold)' }}>
              {card.id} · {card.title}
            </span>
            {card.violation ? (
              <StatusBadge tone="blocked" size="sm">
                Blast-Radius Fail
              </StatusBadge>
            ) : card.passed ? (
              <StatusBadge tone="allowed" size="sm">
                Verified
              </StatusBadge>
            ) : (
              <StatusBadge tone="neutral" size="sm">
                Unverified
              </StatusBadge>
            )}
          </div>
          <div className="wf-mission-assertions">
            {card.assertions.map((a) => (
              <div key={a.label} className="wf-assertion-row">
                {card.violation && a.label.includes('Fail') ? (
                  <AlertTriangle size={13} style={{ color: 'var(--accent-crimson)', flexShrink: 0 }} />
                ) : a.ok ? (
                  <CheckCircle2 size={13} style={{ color: 'var(--accent-emerald)', flexShrink: 0 }} />
                ) : (
                  <Circle size={13} style={{ color: 'var(--text-muted)', flexShrink: 0 }} />
                )}
                <span>{a.label}{a.where && <span style={{ display: 'block', color: 'var(--text-muted)', fontSize: '0.85em' }}>{a.where}</span>}</span>
              </div>
            ))}
          </div>
        </div>
      ))}
    </section>
  );
};
