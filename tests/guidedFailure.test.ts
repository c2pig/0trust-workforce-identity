import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { requestFailedResult, toneLabel } from '../src/guided/shell/guidedTypes.ts';

describe('guided request failures', () => {
  it('a failed request is an error card, never shown as an intended block or as allowed', () => {
    const r = requestFailedResult(new Error('Failed to fetch'));
    assert.equal(r.tone, 'error');
    assert.equal(r.code, 'REQUEST_FAILED');
    assert.match(r.text, /Failed to fetch/);
    assert.notEqual(toneLabel(r.tone), toneLabel('block'));
    assert.notEqual(toneLabel(r.tone), toneLabel('ok'));
  });

  it('labels refusals as intended and approvals as allowed', () => {
    assert.equal(toneLabel('block'), 'Refused, as expected, because');
    assert.equal(toneLabel('ok'), 'Allowed, because');
    assert.equal(toneLabel('block', false), 'Refused, as expected');
    assert.doesNotMatch(toneLabel('error'), /expected/);
  });

  it('works without an error object', () => {
    assert.equal(requestFailedResult().tone, 'error');
  });
});

import { WORKFORCE_MISSIONS } from '../src/guided/workforceMissions.ts';
import { newlyDone } from '../src/guided/shell/guidedTypes.ts';

describe('expected refusal latches from the lab state', () => {
  it('the 403 on "Fail over alone" completes the step from missionAudit, not from an HTTP success', () => {
    const mission = WORKFORCE_MISSIONS.find((m) => m.id === 'two-keys')!;
    const base = {
      policies: { requireDualCustodyFido2: true },
      breakGlass: { custodian1Signed: false },
      missionAudit: { m4: { unilateralBlocked403: false, dualCustodyFido2Allowed200: false } }
    };
    assert.deepEqual(newlyDone(mission, base, new Set()), ['quorum-policy']);
    const afterRefusal = { ...base, missionAudit: { m4: { unilateralBlocked403: true, dualCustodyFido2Allowed200: false } } };
    assert.deepEqual(newlyDone(mission, afterRefusal, new Set(['quorum-policy'])), ['quorum-solo']);
  });
});
