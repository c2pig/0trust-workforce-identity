import {
  type BaseCloudRunEnv,
  createBaseLabApp,
  verifyRouterSecret,
  type StateStore
} from '@c2pig/lab-runtime';
import { onRequestPost as actionPost } from './routes/action.ts';
import { onRequestPost as caepPost } from './routes/caep.ts';
import { onRequestPost as policyPost } from './routes/policy.ts';
import { onRequestPost as resetPost } from './routes/reset.ts';
import { onRequestGet as stateGet } from './routes/state.ts';
import { onRequestOptionsPost, onRequestVerifyPost } from './routes/webauthn.ts';

export { verifyRouterSecret };

export function createCloudRunApp(options?: {
  env?: BaseCloudRunEnv;
  kv?: StateStore;
}) {
  return createBaseLabApp<BaseCloudRunEnv>({
    labSlug: 'workforce-identity',
    env: options?.env,
    kv: options?.kv,
    registerRoutes(app, wrap) {
      app.get('/api/workforce-identity/state', wrap(stateGet));
      app.post('/api/workforce-identity/action', wrap(actionPost));
      app.post('/api/workforce-identity/policy', wrap(policyPost));
      app.post('/api/workforce-identity/caep', wrap(caepPost));
      app.post('/api/workforce-identity/webauthn/options', wrap(onRequestOptionsPost));
      app.post('/api/workforce-identity/webauthn/verify', wrap(onRequestVerifyPost));
      app.post('/api/workforce-identity/reset', wrap(resetPost));
    }
  });
}
