import {
  type BaseCloudRunEnv,
  parseHardenedJsonRequest,
  parseOrCreateTraceparent,
  withModule
} from '@c2pig/lab-runtime';
import { buildDecisionEvent, emitDecisionEvent } from '../../services/telemetry/decisionEvent.ts';
import {
  WORKFORCE_ACTIONS,
  WORKFORCE_USERS,
  type WorkforceActionId,
  type WorkforceUserId
} from '../../src/contracts/workforceContract.ts';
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
  const actionId = String(parsed.body.actionId || '').trim() as WorkforceActionId;

  if (!(userId in WORKFORCE_USERS)) {
    return Response.json({ error: 'INVALID_USER_ID', userId }, { status: 400 });
  }
  if (!WORKFORCE_ACTIONS.some((a) => a.id === actionId)) {
    return Response.json({ error: 'INVALID_ACTION_ID', actionId }, { status: 400 });
  }

  const trace = parseOrCreateTraceparent(request.headers.get('traceparent'));
  const engine = new WorkforceIdentityEngine(env.STATE_KV);
  const result = await withModule('engine', () => engine.executeAction({
    sessionId: parsed.sessionId,
    userId,
    actionId,
    traceparent: trace.traceparent
  }));

  await emitDecisionEvent(
    buildDecisionEvent({ type: 'workforce.action', system: 'workforce-identity', action: actionId, sessionId: parsed.sessionId, traceparent: trace.traceparent, httpStatus: result.httpStatus, outcomeCode: String((result as { outcomeCode?: string }).outcomeCode ?? 'OK') }),
    typeof process !== 'undefined' ? process.env : {}
  );
  return Response.json(result, {
    status: result.httpStatus,
    headers: {
      'Cache-Control': 'no-store',
      traceparent: trace.traceparent
    }
  });
}
