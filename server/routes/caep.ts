import {
  type BaseCloudRunEnv,
  parseHardenedJsonRequest,
  parseOrCreateTraceparent
} from '@c2pig/lab-runtime';
import { WORKFORCE_USERS, type WorkforceUserId } from '../../src/contracts/workforceContract.ts';
import { WorkforceIdentityEngine } from '../engine/workforceEngine.ts';

export async function onRequestPost({
  request,
  env
}: {
  request: Request;
  env: BaseCloudRunEnv;
}): Promise<Response> {
  const parsed = await parseHardenedJsonRequest(request, { requireSessionId: true });
  if (!parsed.ok) {
    return parsed.response;
  }

  const userId = String(parsed.body.userId || '').trim() as WorkforceUserId;
  if (!(userId in WORKFORCE_USERS)) {
    return Response.json({ error: 'INVALID_USER_ID', userId }, { status: 400 });
  }
  const reason =
    typeof parsed.body.reason === 'string' && parsed.body.reason.trim().length > 0
      ? parsed.body.reason.trim().slice(0, 200)
      : 'Okta ITP Impossible Travel Anomaly (SG -> DE)';

  const trace = parseOrCreateTraceparent(request.headers.get('traceparent'));
  const engine = new WorkforceIdentityEngine(env.STATE_KV);
  const result = await engine.triggerCaepLogout({
    sessionId: parsed.sessionId,
    userId,
    reason,
    traceparent: trace.traceparent
  });

  return Response.json(
    {
      ok: true,
      outcomeCode: 'CAEP_SET_ISSUED',
      setJwt: result.setJwt,
      event: result.event,
      state: result.state
    },
    {
      status: 200,
      headers: {
        'Cache-Control': 'no-store',
        traceparent: trace.traceparent
      }
    }
  );
}
