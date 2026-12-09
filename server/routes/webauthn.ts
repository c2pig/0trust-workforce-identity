import {
  type BaseCloudRunEnv,
  parseHardenedJsonRequest,
  parseOrCreateTraceparent
} from '@c2pig/lab-runtime';
import type { AuthenticationResponseJSON, RegistrationResponseJSON } from '@simplewebauthn/server';
import { WorkforceIdentityEngine } from '../engine/workforceEngine.ts';

export async function onRequestOptionsPost({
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

  const mode = parsed.body.mode === 'register' ? 'register' : 'authenticate';
  const actorName =
    typeof parsed.body.actorName === 'string' && parsed.body.actorName.trim().length > 0
      ? parsed.body.actorName.trim().slice(0, 80)
      : 'CISO (You)';

  const engine = new WorkforceIdentityEngine(env.STATE_KV);
  const result = await engine.issueWebAuthnOptions({
    sessionId: parsed.sessionId,
    mode,
    actorName,
    // The lab router rewrites Host to the origin and forwards the public name here.
    hostHeader: request.headers.get('x-forwarded-host') ?? request.headers.get('host') ?? undefined,
    originHeader: request.headers.get('origin') ?? undefined
  });

  return Response.json(
    { ok: true, ...result },
    { status: 200, headers: { 'Cache-Control': 'no-store' } }
  );
}

export async function onRequestVerifyPost({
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

  const mode = parsed.body.mode === 'register' ? 'register' : 'authenticate';
  const actorName =
    typeof parsed.body.actorName === 'string' && parsed.body.actorName.trim().length > 0
      ? parsed.body.actorName.trim().slice(0, 80)
      : 'CISO (You)';
  const response = parsed.body.response as
    | RegistrationResponseJSON
    | AuthenticationResponseJSON
    | undefined;

  if (!response) {
    return Response.json({ error: 'MISSING_WEBAUTHN_RESPONSE' }, { status: 400 });
  }

  const trace = parseOrCreateTraceparent(request.headers.get('traceparent'));
  const engine = new WorkforceIdentityEngine(env.STATE_KV);
  const result = await engine.verifyWebAuthnCustodian2({
    sessionId: parsed.sessionId,
    mode,
    response,
    actorName,
    traceparent: trace.traceparent
  });

  return Response.json(result, {
    status: result.httpStatus,
    headers: {
      'Cache-Control': 'no-store',
      traceparent: trace.traceparent
    }
  });
}
