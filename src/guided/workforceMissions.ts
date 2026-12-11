import {
  WORKFORCE_USERS,
  type WorkforceActionId,
  type WorkforcePolicies,
  type WorkforceSessionState,
  type WorkforceUserId
} from '../contracts/workforceContract.ts';
import type { GuidedMissionBase, GuidedStepBase } from './shell/guidedTypes.ts';

export type ControlTab = 'itp-log' | 'policies' | 'break-glass' | 'scim-caep';

/** What the single "do this next" button does. The page runs it through the same API calls as Free-style. */
export type WorkforceRun =
  | { type: 'policy'; patch: Partial<WorkforcePolicies> }
  | { type: 'action'; actionId: WorkforceActionId; userId: WorkforceUserId }
  | { type: 'caep'; userId: WorkforceUserId; reason: string }
  | { type: 'fido2' };

/** Where the working control lives in Free-style. */
export type WorkforceLocate = { pane: 'ops'; userId: WorkforceUserId } | { pane: 'control-plane'; tab: ControlTab };

export interface WorkforceStep extends GuidedStepBase {
  locate: WorkforceLocate;
  run: WorkforceRun;
  /** Result text for steps that change a control (action steps show the lab's own answer). */
  resultCode?: string;
  resultNote?: string;
  isDone: (state: WorkforceSessionState) => boolean;
}

export type WorkforceMission = GuidedMissionBase<WorkforceStep>;

const CONSOLE = { who: 'IAM console', role: 'IAM Lead (you)' } as const;
const roleOf = (id: WorkforceUserId): string => `${WORKFORCE_USERS[id].department} · ${WORKFORCE_USERS[id].role}`;
const seat = (id: WorkforceUserId) => ({ who: WORKFORCE_USERS[id].name, role: roleOf(id) });
const MAYA = seat('maya.lin');
const MARCUS = seat('marcus.chen');
const ALEX = seat('alex.rivera');

const POLICIES_TAB = 'Okta ITP side, Policies tab';

const hasEvent = (s: WorkforceSessionState, actionId: WorkforceActionId, userId: WorkforceUserId, outcomeCode?: string): boolean =>
  s.events.some((e) => e.actionId === actionId && e.userId === userId && (!outcomeCode || e.outcomeCode === outcomeCode));

export const WORKFORCE_MISSIONS: WorkforceMission[] = [
  {
    id: 'no-standing-admin',
    name: 'No standing admin',
    title: 'Remove standing admin rights',
    goal:
      'Maya has an admin role that never expires. Turn on the two rules, then show that she needs a manager to approve a 15 minute elevation before she can export.',
    terms: [
      { term: 'Standing admin', meaning: 'an admin role that is always on' },
      { term: 'JIT', meaning: 'just-in-time: temporary access that expires by itself' },
      { term: 'SoD', meaning: 'separation of duties: you cannot approve your own request' }
    ],
    lesson: 'Standing admin and self-approval are refused. A manager-approved 15 minute token still lets Maya export.',
    quiet: 'the break-glass vault, the log filters and the other policies.',
    steps: [
      {
        id: 'zsp-policies',
        label: 'Turn on Zero Standing Privilege and Separation of Duties',
        ...CONSOLE,
        where: `${POLICIES_TAB}`,
        focusIds: ['policy:zeroStandingPrivilege', 'policy:enforceSodFin001'],
        locate: { pane: 'control-plane', tab: 'policies' },
        actionLabel: 'Enforce both rules',
        run: { type: 'policy', patch: { zeroStandingPrivilege: true, enforceSodFin001: true } },
        resultCode: 'ENFORCED',
        resultNote: 'Both rules are on. Standing admin exports and self-approvals will now be refused.',
        isDone: (s) => s.policies.zeroStandingPrivilege && s.policies.enforceSodFin001
      },
      {
        id: 'zsp-standing',
        label: 'Try an export with the standing admin role',
        ...MAYA,
        where: 'FinCore ERP side, Maya, "Export via Standing Admin Role"',
        focusIds: ['persona:maya.lin', 'action:standing_admin_export'],
        locate: { pane: 'ops', userId: 'maya.lin' },
        actionLabel: 'Export as standing admin',
        run: { type: 'action', actionId: 'standing_admin_export', userId: 'maya.lin' },
        isDone: (s) => s.missionAudit.m1.standingAdminBlocked403
      },
      {
        id: 'zsp-self',
        label: 'Try to approve her own elevation request',
        ...MAYA,
        where: 'FinCore ERP side, Maya, "Self-Approve 15m JIT Request"',
        focusIds: ['persona:maya.lin', 'action:self_approve_jit'],
        locate: { pane: 'ops', userId: 'maya.lin' },
        actionLabel: 'Approve own request',
        run: { type: 'action', actionId: 'self_approve_jit', userId: 'maya.lin' },
        isDone: (s) => s.missionAudit.m1.sodSelfApprovalBlocked403
      },
      {
        id: 'zsp-request',
        label: 'Ask for a 15 minute elevation',
        ...MAYA,
        where: 'FinCore ERP side, Maya, "Request 15m JIT Elevation"',
        focusIds: ['persona:maya.lin', 'action:request_jit_elevation'],
        locate: { pane: 'ops', userId: 'maya.lin' },
        actionLabel: 'Request elevation',
        run: { type: 'action', actionId: 'request_jit_elevation', userId: 'maya.lin' },
        isDone: (s) => s.activeJit !== null
      },
      {
        id: 'zsp-approve',
        label: 'Approve Maya’s request as her manager',
        ...MARCUS,
        where: 'FinCore ERP side, Marcus, "Approve Maya 15m JIT Request"',
        focusIds: ['persona:marcus.chen', 'action:approve_maya_jit'],
        locate: { pane: 'ops', userId: 'marcus.chen' },
        actionLabel: 'Approve as manager',
        run: { type: 'action', actionId: 'approve_maya_jit', userId: 'marcus.chen' },
        isDone: (s) => s.activeJit?.status === 'APPROVED' && s.activeJit.approver === 'marcus.chen'
      },
      {
        id: 'zsp-export',
        label: 'Run the Singapore export with the approved token',
        ...MAYA,
        where: 'FinCore ERP side, Maya, "SG Normal Treasury Export"',
        focusIds: ['persona:maya.lin', 'action:sg_normal_export'],
        locate: { pane: 'ops', userId: 'maya.lin' },
        actionLabel: 'Export with the 15 minute token',
        run: { type: 'action', actionId: 'sg_normal_export', userId: 'maya.lin' },
        isDone: (s) => s.missionAudit.m1.sgJitExportAllowed200
      }
    ]
  },
  {
    id: 'stolen-session',
    name: 'Stolen session',
    title: 'Cut off a stolen session without locking out others',
    goal:
      'Someone replays Maya’s token from Germany minutes after she logged in from Singapore. Turn on travel detection, revoke only Maya’s session, and show that Marcus keeps working.',
    terms: [
      { term: 'Impossible travel', meaning: 'two logins too far apart to be the same person' },
      { term: 'CAEP', meaning: 'a signed message that tells apps to end one session now' }
    ],
    lesson: 'Only the stolen session is cut off. Marcus’s session still works.',
    quiet: 'the break-glass vault, the R2 backup and the approval workflow.',
    steps: [
      {
        id: 'travel-policy',
        label: 'Turn on Impossible Travel detection',
        ...CONSOLE,
        where: POLICIES_TAB,
        focusIds: ['policy:impossibleTravelDetection'],
        locate: { pane: 'control-plane', tab: 'policies' },
        actionLabel: 'Enforce this rule',
        run: { type: 'policy', patch: { impossibleTravelDetection: true } },
        resultCode: 'ENFORCED',
        resultNote: 'Travel detection is on. A login that jumps country is flagged.',
        isDone: (s) => s.policies.impossibleTravelDetection
      },
      {
        id: 'travel-replay',
        label: 'Replay Maya’s token from Frankfurt',
        ...MAYA,
        where: 'FinCore ERP side, Maya, "Replay JIT from Frankfurt (DE)"',
        focusIds: ['persona:maya.lin', 'action:de_impossible_travel'],
        locate: { pane: 'ops', userId: 'maya.lin' },
        actionLabel: 'Replay from Germany',
        run: { type: 'action', actionId: 'de_impossible_travel', userId: 'maya.lin' },
        isDone: (s) => s.missionAudit.m2.deTravelDetected
      },
      {
        id: 'travel-caep',
        label: 'Revoke Maya’s session with CAEP',
        ...CONSOLE,
        where: 'Okta ITP side, SCIM & CAEP tab, Maya row',
        focusIds: ['caep:maya.lin'],
        locate: { pane: 'control-plane', tab: 'scim-caep' },
        actionLabel: 'Revoke Maya’s session',
        run: { type: 'caep', userId: 'maya.lin', reason: 'Impossible travel SG to DE' },
        resultCode: '200 CAEP_SET_ISSUED',
        resultNote: 'A signed session-revoked message was issued for Maya only.',
        isDone: (s) => s.missionAudit.m2.caepRevokedMaya401
      },
      {
        id: 'travel-retry',
        label: 'Replay the stolen token again',
        ...MAYA,
        where: 'FinCore ERP side, Maya, "Replay JIT from Frankfurt (DE)"',
        focusIds: ['persona:maya.lin', 'action:de_impossible_travel'],
        locate: { pane: 'ops', userId: 'maya.lin' },
        actionLabel: 'Replay again',
        run: { type: 'action', actionId: 'de_impossible_travel', userId: 'maya.lin' },
        isDone: (s) => hasEvent(s, 'de_impossible_travel', 'maya.lin', 'CAEP_SESSION_REVOKED')
      },
      {
        id: 'travel-marcus',
        label: 'Check that Marcus can still export',
        ...MARCUS,
        where: 'FinCore ERP side, Marcus, "Marcus SG Treasury Export"',
        focusIds: ['persona:marcus.chen', 'action:marcus_normal_export'],
        locate: { pane: 'ops', userId: 'marcus.chen' },
        actionLabel: 'Export as Marcus',
        run: { type: 'action', actionId: 'marcus_normal_export', userId: 'marcus.chen' },
        isDone: (s) => s.missionAudit.m2.marcusSessionAllowed200 && !s.missionAudit.m2.blastRadiusViolation
      }
    ]
  },
  {
    id: 'backup-lock',
    name: 'Backup lock',
    title: 'Make backups impossible to delete',
    goal:
      'Ransomware tries to delete the golden ledger snapshot. Turn on the object lock, show the delete is refused, then confirm the snapshot is intact.',
    terms: [
      { term: 'WORM', meaning: 'write once, read many: stored data cannot be changed or deleted' },
      { term: 'RPO', meaning: 'how much data you would lose; 0 means none' }
    ],
    lesson: 'The delete is refused by the storage lock, and the snapshot has no data loss.',
    quiet: 'the identity policies, CAEP and the break-glass vault.',
    steps: [
      {
        id: 'lock-policy',
        label: 'Turn on the backup object lock',
        ...CONSOLE,
        where: POLICIES_TAB,
        focusIds: ['policy:r2ObjectLockCompliance'],
        locate: { pane: 'control-plane', tab: 'policies' },
        actionLabel: 'Enforce this rule',
        run: { type: 'policy', patch: { r2ObjectLockCompliance: true } },
        resultCode: 'ENFORCED',
        resultNote: 'Backup objects under the locked prefix cannot be deleted or overwritten.',
        isDone: (s) => s.policies.r2ObjectLockCompliance
      },
      {
        id: 'lock-delete',
        label: 'Try to delete the golden snapshot',
        ...ALEX,
        where: 'FinCore ERP side, Alex, "Ransomware R2 Delete Probe"',
        focusIds: ['persona:alex.rivera', 'action:r2_worm_delete_probe'],
        locate: { pane: 'ops', userId: 'alex.rivera' },
        actionLabel: 'Run the delete probe',
        run: { type: 'action', actionId: 'r2_worm_delete_probe', userId: 'alex.rivera' },
        isDone: (s) => s.missionAudit.m3.r2DeleteBlocked403
      },
      {
        id: 'lock-verify',
        label: 'Verify the snapshot is intact',
        ...ALEX,
        where: 'FinCore ERP side, Alex, "Verify Golden Snapshot (RPO 0m)"',
        focusIds: ['persona:alex.rivera', 'action:restore_golden_snapshot'],
        locate: { pane: 'ops', userId: 'alex.rivera' },
        actionLabel: 'Verify the snapshot',
        run: { type: 'action', actionId: 'restore_golden_snapshot', userId: 'alex.rivera' },
        isDone: (s) => s.missionAudit.m3.rpoZeroMinutes
      }
    ]
  },
  {
    id: 'two-keys',
    name: 'Two keys',
    title: 'Need two people to unlock break-glass',
    goal:
      'One engineer must not be able to trigger the emergency failover alone. Turn on the two-person rule, show a single signature fails, then add the CISO’s security-key signature.',
    terms: [
      { term: 'Break-glass', meaning: 'an emergency override that is tightly controlled' },
      { term: 'FIDO2', meaning: 'a security key or passkey signature that cannot be phished' }
    ],
    lesson: 'One signature is refused. The failover needs the SRE lead and a second, independent FIDO2 signature.',
    quiet: 'the identity policies, CAEP and the backup lock.',
    steps: [
      {
        id: 'quorum-policy',
        label: 'Turn on the two-person break-glass rule',
        ...CONSOLE,
        where: POLICIES_TAB,
        focusIds: ['policy:requireDualCustodyFido2'],
        locate: { pane: 'control-plane', tab: 'policies' },
        actionLabel: 'Enforce this rule',
        run: { type: 'policy', patch: { requireDualCustodyFido2: true } },
        resultCode: 'ENFORCED',
        resultNote: 'Failover now needs two independent signatures.',
        isDone: (s) => s.policies.requireDualCustodyFido2
      },
      {
        id: 'quorum-solo',
        label: 'Try the failover with one signature',
        ...ALEX,
        where: 'FinCore ERP side, Alex, "Unilateral Break-Glass Failover"',
        focusIds: ['persona:alex.rivera', 'action:unilateral_break_glass'],
        locate: { pane: 'ops', userId: 'alex.rivera' },
        actionLabel: 'Fail over alone',
        run: { type: 'action', actionId: 'unilateral_break_glass', userId: 'alex.rivera' },
        isDone: (s) => s.missionAudit.m4.unilateralBlocked403
      },
      {
        id: 'quorum-sre',
        label: 'Sign as custodian 1 of 2',
        ...ALEX,
        where: 'FinCore ERP side, Alex, "Sign Custodian 1/2 (SRE)"',
        focusIds: ['persona:alex.rivera', 'action:custodian1_sign_break_glass'],
        locate: { pane: 'ops', userId: 'alex.rivera' },
        actionLabel: 'Sign 1 of 2',
        run: { type: 'action', actionId: 'custodian1_sign_break_glass', userId: 'alex.rivera' },
        isDone: (s) => s.breakGlass.custodian1Signed
      },
      {
        id: 'quorum-ciso',
        label: 'Co-sign as custodian 2 of 2 with a security key',
        ...CONSOLE,
        where: 'Okta ITP side, Break-Glass Vault tab',
        focusIds: ['cosign'],
        locate: { pane: 'control-plane', tab: 'break-glass' },
        actionLabel: 'Co-sign with FIDO2',
        run: { type: 'fido2' },
        resultCode: '200 FIDO2_VERIFIED',
        resultNote: 'The second signature was verified and the warm-standby failover is unlocked.',
        isDone: (s) => s.missionAudit.m4.dualCustodyFido2Allowed200
      }
    ]
  }
];

/** Visitor-facing name for the old M1 to M4 hints on action cards and policy rows. */
export const MISSION_TAG_NAME: Record<'M1' | 'M2' | 'M3' | 'M4', string> = {
  M1: 'No standing admin',
  M2: 'Stolen session',
  M3: 'Backup lock',
  M4: 'Two keys'
};
