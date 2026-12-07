import { type BaseCloudRunEnv, sanitizeSessionId } from '@c2pig/lab-runtime';
import { WorkforceIdentityEngine } from '../engine/workforceEngine.ts';

export async function onRequestGet({
  request,
  env
}: {
  request: Request;
  env: BaseCloudRunEnv;
}): Promise<Response> {
  const url = new URL(request.url);
  const sessionId = sanitizeSessionId(
    request.headers.get('x-session-id') || url.searchParams.get('session')
  );
  const engine = new WorkforceIdentityEngine(env.STATE_KV);
  const state = await engine.getState(sessionId);
  return Response.json(state, {
    status: 200,
    headers: { 'Cache-Control': 'no-store' }
  });
}
