import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { MemoryStateStore } from '@c2pig/lab-runtime';
import { createCloudRunApp } from '../server/app.ts';
import type { WorkforceSessionState } from '../src/contracts/workforceContract.ts';
import { WORKFORCE_MISSIONS } from '../src/guided/workforceMissions.ts';
import { currentStep, missionVerified, newlyDone } from '../src/guided/shell/guidedTypes.ts';

describe('guided missions', () => {
  it('has four missions, unique step ids and no short M-numbers in visitor copy', () => {
    assert.equal(WORKFORCE_MISSIONS.length, 4);
    const ids = WORKFORCE_MISSIONS.flatMap((m) => m.steps.map((s) => s.id));
    assert.equal(new Set(ids).size, ids.length);
    const copy = WORKFORCE_MISSIONS.flatMap((m) => [m.name, m.title, m.goal, m.lesson, ...m.steps.flatMap((s) => [s.label, s.where, s.actionLabel])]);
    for (const text of copy) assert.doesNotMatch(text, /\bM[1-4]\b/);
  });

  it('every step names who, role, where and a control to highlight', () => {
    for (const s of WORKFORCE_MISSIONS.flatMap((m) => m.steps)) {
      assert.ok(s.who && s.role && s.where && s.focusIds.length > 0, s.id);
    }
  });

  it('running every step against the real API completes each mission in order (missions 1 to 3 fully, mission 4 up to the FIDO2 co-sign)', async () => {
    const app = createCloudRunApp({ kv: new MemoryStateStore({ labSlug: 'workforce-identity' }) });
    const sid = 'sess_guided_walk';
    const headers = { 'Content-Type': 'application/json', 'X-Session-Id': sid };
    const post = async (path: string, body: object) => {
      const res = await app.request(`/api/workforce-identity/${path}`, { method: 'POST', headers, body: JSON.stringify({ session_id: sid, ...body }) });
      return (await res.json()) as { state: WorkforceSessionState; httpStatus?: number };
    };
    const get = async () =>
      (await (await app.request(`/api/workforce-identity/state?session=${sid}`, { headers })).json()) as WorkforceSessionState;

    for (const [index, mission] of WORKFORCE_MISSIONS.entries()) {
      await post('reset', {});
      const completed = new Set<string>();
      for (const step of mission.steps) {
        assert.equal(currentStep(mission, completed)?.id, step.id);
        assert.equal(step.isDone(await get()), false, `${step.id} must not be done before it runs`);
        const run = step.run;
        if (run.type === 'policy') await post('policy', { policies: run.patch });
        else if (run.type === 'action') await post('action', { userId: run.userId, actionId: run.actionId });
        else if (run.type === 'caep') await post('caep', { userId: run.userId, reason: run.reason });
        else {
          assert.equal(index, 3, 'only the last mission uses FIDO2');
          break; // The browser performs the WebAuthn ceremony; the API flow is covered in workforce.test.ts.
        }
        const add = newlyDone(mission, await get(), completed);
        assert.deepEqual(add, [step.id], `${step.id} is done right after it runs`);
        add.forEach((id) => completed.add(id));
      }
      if (index < 3) assert.ok(missionVerified(mission, completed), `${mission.id} verified`);
    }
  });
});
