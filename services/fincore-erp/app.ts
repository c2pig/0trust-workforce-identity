import { Hono } from 'hono';
import { verifyJitJwtWithJwks, type JwksDocument } from '../shared/kmsCrypto.ts';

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

export async function evaluateFinCoreExport(
  req: FinCoreExportRequest
): Promise<FinCoreExportResponse> {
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

  if (!req.jitJwt || !req.jwks) {
    return {
      verified: false,
      service: 'zerotrust-fincore-erp',
      status: 401,
      code: 'MISSING_JIT_JWT',
      location: req.location,
      impossibleTravelFlagged: false
    };
  }

  const verified = await verifyJitJwtWithJwks(req.jitJwt, req.jwks);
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

export function createFinCoreErpApp(): Hono {
  const app = new Hono();

  app.get('/healthz', (c) =>
    c.json({ ok: true, service: 'zerotrust-fincore-erp', timestamp: new Date().toISOString() })
  );

  app.post('/erp/export', async (c) => {
    const body = (await c.req.json().catch(() => null)) as FinCoreExportRequest | null;
    if (!body || !body.userId || !body.sessionId) {
      return c.json({ ok: false, code: 'INVALID_REQUEST' }, 400);
    }
    const result = await evaluateFinCoreExport(body);
    return c.json(result, result.status as 200 | 401 | 403);
  });

  return app;
}
