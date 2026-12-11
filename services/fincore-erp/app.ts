import { Hono } from 'hono';
import {
  isProductionEnv,
  loadKmsPublicJwk,
  verifyJitJwtWithJwks,
  type JwksDocument,
  type KmsSignerEnv
} from '../shared/kmsCrypto.ts';

export interface FinCoreExportRequest {
  sessionId: string;
  userId: string;
  authMode: 'STANDING_ADMIN' | 'JIT_JWT';
  jitJwt?: string;
  jwks?: JwksDocument;
  location: string;
  caepRevoked?: boolean;
  zeroStandingPrivilege?: boolean;
}

export interface FinCoreExportResponse {
  verified: boolean;
  service: 'zerotrust-fincore-erp';
  status: number;
  code: string;
  location: string;
  impossibleTravelFlagged: boolean;
  sub?: string;
  jti?: string;
  kid?: string;
  exportedRows?: number;
}

/**
 * Supplies the keys used to verify JIT tokens. In production this reads the public
 * key from Cloud KMS and ignores anything in the request body.
 */
export type JwksProvider = (req: FinCoreExportRequest) => Promise<JwksDocument | undefined>;

export function createJwksProvider(env: KmsSignerEnv): JwksProvider {
  if (!isProductionEnv(env)) {
    return async (req) => req.jwks;
  }
  let cached: { jwks: JwksDocument; at: number } | null = null;
  return async () => {
    if (cached && Date.now() - cached.at < 5 * 60 * 1000) return cached.jwks;
    const { jwk } = await loadKmsPublicJwk(env);
    cached = { jwks: { keys: [jwk] }, at: Date.now() };
    return cached.jwks;
  };
}

export async function evaluateFinCoreExport(
  req: FinCoreExportRequest,
  jwksProvider: JwksProvider = async (r) => r.jwks
): Promise<FinCoreExportResponse> {
  // Revocation and zero-standing-privilege flags arrive from the BFF lab API by design
  // (decision 2026-12-09: keep the ERP microservice free of direct Firestore access).
  if (req.caepRevoked) {
    return {
      verified: false,
      service: 'zerotrust-fincore-erp',
      status: 401,
      code: 'CAEP_SESSION_REVOKED',
      location: req.location,
      impossibleTravelFlagged: req.location.includes('DE')
    };
  }

  if (req.authMode === 'STANDING_ADMIN') {
    if (req.zeroStandingPrivilege) {
      return {
        verified: false,
        service: 'zerotrust-fincore-erp',
        status: 403,
        code: 'STANDING_PRIVILEGE_REVOKED',
        location: req.location,
        impossibleTravelFlagged: false
      };
    }
    return {
      verified: true,
      service: 'zerotrust-fincore-erp',
      status: 200,
      code: 'WARN_STANDING_ADMIN_EXPORT',
      location: req.location,
      impossibleTravelFlagged: false,
      exportedRows: 1420
    };
  }

  let jwks: JwksDocument | undefined;
  try {
    jwks = req.jitJwt ? await jwksProvider(req) : undefined;
  } catch {
    return {
      verified: false,
      service: 'zerotrust-fincore-erp',
      status: 503,
      code: 'KMS_KEY_UNAVAILABLE',
      location: req.location,
      impossibleTravelFlagged: false
    };
  }

  if (!req.jitJwt || !jwks) {
    return {
      verified: false,
      service: 'zerotrust-fincore-erp',
      status: 401,
      code: 'MISSING_JIT_JWT',
      location: req.location,
      impossibleTravelFlagged: false
    };
  }

  const verified = await verifyJitJwtWithJwks(req.jitJwt, jwks);
  if (!verified.valid || !verified.claims) {
    return {
      verified: false,
      service: 'zerotrust-fincore-erp',
      status: 401,
      code: verified.error || 'INVALID_JIT_JWT',
      location: req.location,
      impossibleTravelFlagged: false
    };
  }

  const impossibleTravel = req.location.includes('DE');
  return {
    verified: true,
    service: 'zerotrust-fincore-erp',
    status: 200,
    code: impossibleTravel ? 'IMPOSSIBLE_TRAVEL_FLAGGED' : 'JIT_EXPORT_OK',
    location: req.location,
    impossibleTravelFlagged: impossibleTravel,
    sub: verified.claims.sub,
    jti: verified.claims.jti,
    kid: verified.kid,
    exportedRows: 1420
  };
}

export function createFinCoreErpApp(options?: { jwksProvider?: JwksProvider }): Hono {
  const app = new Hono();
  const jwksProvider = options?.jwksProvider ?? createJwksProvider(process.env);

  app.get('/healthz', (c) =>
    c.json({ ok: true, service: 'zerotrust-fincore-erp', timestamp: new Date().toISOString() })
  );

  app.post('/erp/export', async (c) => {
    const body = (await c.req.json().catch(() => null)) as FinCoreExportRequest | null;
    if (!body || !body.userId || !body.sessionId) {
      return c.json({ ok: false, code: 'INVALID_REQUEST' }, 400);
    }
    const result = await evaluateFinCoreExport(body, jwksProvider);
    return c.json(result, result.status as 200 | 401 | 403 | 503);
  });

  return app;
}
