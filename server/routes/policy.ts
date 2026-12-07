import { type BaseCloudRunEnv, parseHardenedJsonRequest } from '@c2pig/lab-runtime';
import type { WorkforcePolicies } from '../../src/contracts/workforceContract.ts';
import { WorkforceIdentityEngine } from '../engine/workforceEngine.ts';

const POLICY_KEYS: (keyof WorkforcePolicies)[] = [
  'zeroStandingPrivilege',
  'enforceSodFin001',
  'impossibleTravelDetection',
  'r2ObjectLockCompliance',
  'requireDualCustodyFido2'
];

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

  const rawPatch = (parsed.body.policies ?? parsed.body) as Record<string, unknown>;
  const patch: Partial<WorkforcePolicies> = {};
  for (const key of POLICY_KEYS) {
    if (typeof rawPatch[key] === 'boolean') {
      patch[key] = rawPatch[key] as boolean;
    }
  }

  const engine = new WorkforceIdentityEngine(env.STATE_KV);
  const state = await engine.updatePolicies(parsed.sessionId, patch);
  return Response.json(
    { ok: true, state },
    {
      status: 200,
      headers: { 'Cache-Control': 'no-store' }
    }
  );
}
