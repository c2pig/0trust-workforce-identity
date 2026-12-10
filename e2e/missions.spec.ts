import { expect, test, type APIRequestContext } from '@playwright/test';

// Full mission journey over the API, through Cloudflare Access and the router, with the same E2E service token as journey.spec.ts.
// Against the live lab it also fails if Cloudflare R2 or Cloud KMS quietly fell back to a double.
//   E2E_BASE_URL=http://localhost:<port> npx playwright test missions   # local API, doubles allowed
const API = '/api/workforce-identity';
const live = !/localhost|127\.0\.0\.1/.test(process.env.E2E_BASE_URL ?? 'https://lab.0trust.dev');

function lab(request: APIRequestContext) {
  const sid = `e2e_${Date.now().toString(36)}`;
  const headers = { 'X-Session-Id': sid };
  const state = async () => (await request.get(`${API}/state?session=${sid}`, { headers })).json();
  const post = async (path: string, body: Record<string, unknown>, status: number) => {
    const res = await request.post(`${API}${path}`, { headers, data: { session_id: sid, ...body }, timeout: 30_000 });
    expect(res.status(), `POST ${path} ${JSON.stringify(body)}`).toBe(status);
    return res.json();
  };
  return { post, state };
}

test('missions pass and reach the real R2 bucket and Cloud KMS', async ({ request }) => {
  test.setTimeout(240_000);
  // A cold Cloud Run instance can exceed the router's limit on the first call, so wait until it is warm.
  await expect
    .poll(async () => (await request.get(`${API}/state?session=warmup`)).headers()['content-type'] ?? '', { timeout: 90_000, intervals: [1_000, 5_000, 10_000] })
    .toContain('json');
  const { post, state } = lab(request);

  const act = (userId: string, actionId: string, status: number) => post('/action', { userId, actionId }, status);

  await act('maya.lin', 'standing_admin_export', 200); // broken by default
  await post('/policy', { policies: { zeroStandingPrivilege: true, enforceSodFin001: true, impossibleTravelDetection: true, r2ObjectLockCompliance: true, requireDualCustodyFido2: true } }, 200);

  // M1 · no standing privilege, no self-approval
  await act('maya.lin', 'standing_admin_export', 403);
  await act('maya.lin', 'self_approve_jit', 403);
  await act('marcus.chen', 'approve_maya_jit', 200);
  await act('maya.lin', 'sg_normal_export', 200);

  // M2 · impossible travel revokes one user only
  await act('maya.lin', 'de_impossible_travel', 403);
  await post('/caep', { userId: 'maya.lin', reason: 'DE Impossible Travel' }, 200);
  await act('maya.lin', 'de_impossible_travel', 401);
  await act('marcus.chen', 'marcus_normal_export', 200);

  // M3 · the locked backup cannot be deleted
  await act('alex.rivera', 'r2_worm_delete_probe', 403);
  await act('alex.rivera', 'restore_golden_snapshot', 200);

  // M4 · break-glass needs two people. The passkey half needs a real browser, so it is covered by the unit tests only.
  await act('alex.rivera', 'unilateral_break_glass', 403);
  await act('alex.rivera', 'custodian1_sign_break_glass', 202);

  const end = await state();
  for (const m of ['m1', 'm2', 'm3']) expect(end.missionAudit[m].passed, `mission ${m}`).toBe(true);
  if (live) {
    expect(end.r2Worm.provider, 'backup store').toBe('cloudflare-r2');
    expect(end.caepRevocations.map((c: { signerMode: string }) => c.signerMode)).toContain('gcp-cloud-kms');
  }
});
