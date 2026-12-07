import { type BaseCloudRunEnv, parseHardenedJsonRequest } from '@c2pig/lab-runtime';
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

  const engine = new WorkforceIdentityEngine(env.STATE_KV);
  const state = await engine.resetState(parsed.sessionId);
  return Response.json(
    { ok: true, state },
    { status: 200, headers: { 'Cache-Control': 'no-store' } }
  );
}
