import { getGcpAccessToken, type GcpAuthEnv, tracedFetch } from '@c2pig/lab-runtime';

export interface EcPublicJwk {
  kty: 'EC';
  crv: 'P-256';
  alg: 'ES256';
  use: 'sig';
  kid: string;
  x: string;
  y: string;
}

export interface JwksDocument {
  keys: EcPublicJwk[];
}

export interface JitJwtClaims {
  iss: string;
  sub: string;
  approver: string;
  aud: string;
  scope: string;
  session_id: string;
  jti: string;
  iat: number;
  exp: number;
}

export interface JitVerifyResult {
  valid: boolean;
  claims?: JitJwtClaims;
  kid?: string;
  error?: string;
}

export interface CaepSessionRevokedClaims {
  iss: string;
  jti: string;
  iat: number;
  aud: string;
  sub_id: {
    format: 'email';
    email: string;
  };
  events: {
    'https://schemas.openid.net/secevent/caep/event-type/session-revoked': {
      event_timestamp: number;
      initiating_entity: 'admin' | 'policy';
      reason_admin?: { en: string };
      session_id: string;
    };
  };
}

export interface KmsSignerEnv extends GcpAuthEnv {
  GCP_KMS_KEY_VERSION?: string;
  KMS_SANDBOX_FALLBACK?: string;
  ENVIRONMENT?: string;
}

/** In production the service must use the real key; it never falls back to a local one. */
export function isProductionEnv(env: { ENVIRONMENT?: string }): boolean {
  return env.ENVIRONMENT?.trim().toLowerCase() === 'production';
}

const ISSUER = 'https://kms.workforce-identity.0trust.dev';
const FINCORE_ERP_AUDIENCE = 'https://zerotrust-fincore-erp.internal';

function base64UrlEncode(bytes: Uint8Array): string {
  return Buffer.from(bytes)
    .toString('base64')
    .replace(/\+/g, '-')
    .replace(/\//g, '_')
    .replace(/=+$/g, '');
}

function toBufferSource(bytes: Uint8Array): Uint8Array<ArrayBuffer> {
  const copy = new Uint8Array(bytes.byteLength);
  copy.set(bytes);
  return copy;
}

function base64UrlDecode(str: string): Uint8Array<ArrayBuffer> {
  const padded = str.replace(/-/g, '+').replace(/_/g, '/') + '='.repeat((4 - (str.length % 4)) % 4);
  return toBufferSource(new Uint8Array(Buffer.from(padded, 'base64')));
}

function encodeJsonPart(obj: unknown): string {
  return base64UrlEncode(new TextEncoder().encode(JSON.stringify(obj)));
}

export function derToP1363(der: Uint8Array): Uint8Array {
  if (der.length < 8 || der[0] !== 0x30) {
    throw new Error('INVALID_DER_SIGNATURE');
  }
  let offset = 2;
  if (der[1] & 0x80) {
    const lenBytes = der[1] & 0x7f;
    offset = 2 + lenBytes;
  }
  if (der[offset] !== 0x02) throw new Error('INVALID_DER_R_TAG');
  const rLen = der[offset + 1];
  const rStart = offset + 2;
  const rBytes = der.slice(rStart, rStart + rLen);
  offset = rStart + rLen;

  if (der[offset] !== 0x02) throw new Error('INVALID_DER_S_TAG');
  const sLen = der[offset + 1];
  const sStart = offset + 2;
  const sBytes = der.slice(sStart, sStart + sLen);

  const out = new Uint8Array(64);
  const rTrimmed = rBytes.length > 32 ? rBytes.slice(rBytes.length - 32) : rBytes;
  const sTrimmed = sBytes.length > 32 ? sBytes.slice(sBytes.length - 32) : sBytes;
  out.set(rTrimmed, 32 - rTrimmed.length);
  out.set(sTrimmed, 64 - sTrimmed.length);
  return out;
}

function pemToSpkiBytes(pem: string): Uint8Array<ArrayBuffer> {
  const body = pem
    .replace(/-----BEGIN PUBLIC KEY-----/g, '')
    .replace(/-----END PUBLIC KEY-----/g, '')
    .replace(/\s+/g, '');
  return toBufferSource(new Uint8Array(Buffer.from(body, 'base64')));
}

function kmsKidFromVersion(keyVersion: string): string {
  return keyVersion.split('/').slice(-4).join(':');
}

/**
 * Reads the public key straight from Cloud KMS. Throws on any failure and never
 * returns a locally generated key.
 */
export async function loadKmsPublicJwk(
  env: KmsSignerEnv
): Promise<{ jwk: EcPublicJwk; key: CryptoKey }> {
  const keyVersion = env.GCP_KMS_KEY_VERSION?.trim();
  if (!keyVersion) throw new Error('KMS_KEY_VERSION_NOT_CONFIGURED');
  const token = await getGcpAccessToken(env);
  if (!token) throw new Error('KMS_ACCESS_TOKEN_UNAVAILABLE');
  const res = await tracedFetch('kms', `https://cloudkms.googleapis.com/v1/${keyVersion}/publicKey`, {
    headers: { Authorization: `Bearer ${token}` },
    signal: AbortSignal.timeout(4000)
  });
  if (!res.ok) throw new Error(`KMS_PUBLIC_KEY_HTTP_${res.status}`);
  const body = (await res.json()) as { pem?: string };
  if (!body.pem) throw new Error('KMS_PUBLIC_KEY_MISSING');
  const key = await crypto.subtle.importKey(
    'spki',
    pemToSpkiBytes(body.pem),
    { name: 'ECDSA', namedCurve: 'P-256' },
    true,
    ['verify']
  );
  const exported = await crypto.subtle.exportKey('jwk', key);
  return {
    key,
    jwk: {
      kty: 'EC',
      crv: 'P-256',
      alg: 'ES256',
      use: 'sig',
      kid: kmsKidFromVersion(keyVersion),
      x: exported.x || '',
      y: exported.y || ''
    }
  };
}

export class WorkforceKmsCryptoService {
  private readonly env: KmsSignerEnv;
  private mode: 'gcp-cloud-kms' | 'ephemeral-p256-sandbox' = 'ephemeral-p256-sandbox';
  private kid = 'kms-workforce-p256-sandbox-v1';
  private publicJwk: EcPublicJwk | null = null;
  private verifyKey: CryptoKey | null = null;
  private sandboxPrivateKey: CryptoKey | null = null;
  private initPromise: Promise<void> | null = null;

  constructor(env: KmsSignerEnv = {}) {
    this.env = env;
  }

  private async ensureInitialized(): Promise<void> {
    if (this.publicJwk && this.verifyKey) return;
    if (!this.initPromise) {
      this.initPromise = this.initialize().catch((err) => {
        this.initPromise = null;
        throw err;
      });
    }
    await this.initPromise;
  }

  private async initialize(): Promise<void> {
    const keyVersion = this.env.GCP_KMS_KEY_VERSION?.trim();
    const forceSandbox = this.env.KMS_SANDBOX_FALLBACK === 'true';

    if (isProductionEnv(this.env)) {
      if (forceSandbox) throw new Error('KMS_SANDBOX_FORBIDDEN_IN_PRODUCTION');
      const loaded = await loadKmsPublicJwk(this.env);
      this.mode = 'gcp-cloud-kms';
      this.kid = loaded.jwk.kid;
      this.verifyKey = loaded.key;
      this.publicJwk = loaded.jwk;
      return;
    }

    if (keyVersion && !forceSandbox) {
      const token = await getGcpAccessToken(this.env);
      if (token) {
        try {
          const res = await tracedFetch('kms', `https://cloudkms.googleapis.com/v1/${keyVersion}/publicKey`, {
            headers: { Authorization: `Bearer ${token}` },
            signal: AbortSignal.timeout(4000)
          });
          if (res.ok) {
            const body = (await res.json()) as { pem?: string };
            if (body.pem) {
              const spki = pemToSpkiBytes(body.pem);
              const imported = await crypto.subtle.importKey(
                'spki',
                spki,
                { name: 'ECDSA', namedCurve: 'P-256' },
                true,
                ['verify']
              );
              const exported = await crypto.subtle.exportKey('jwk', imported);
              const shortKid = keyVersion.split('/').slice(-4).join(':');
              this.mode = 'gcp-cloud-kms';
              this.kid = shortKid;
              this.verifyKey = imported;
              this.publicJwk = {
                kty: 'EC',
                crv: 'P-256',
                alg: 'ES256',
                use: 'sig',
                kid: this.kid,
                x: exported.x || '',
                y: exported.y || ''
              };
              return;
            }
          }
        } catch {
          // Fall back to ephemeral P-256 sandbox keypair in offline/CI environments
        }
      }
    }

    const pair = await crypto.subtle.generateKey(
      { name: 'ECDSA', namedCurve: 'P-256' },
      true,
      ['sign', 'verify']
    );
    const exported = await crypto.subtle.exportKey('jwk', pair.publicKey);
    this.mode = 'ephemeral-p256-sandbox';
    this.kid = 'kms-workforce-p256-sandbox-v1';
    this.verifyKey = pair.publicKey;
    this.sandboxPrivateKey = pair.privateKey;
    this.publicJwk = {
      kty: 'EC',
      crv: 'P-256',
      alg: 'ES256',
      use: 'sig',
      kid: this.kid,
      x: exported.x || '',
      y: exported.y || ''
    };
  }

  private async signBytes(signingInput: string): Promise<Uint8Array> {
    await this.ensureInitialized();
    const data = new TextEncoder().encode(signingInput);

    if (this.mode === 'gcp-cloud-kms' && this.env.GCP_KMS_KEY_VERSION) {
      const token = await getGcpAccessToken(this.env);
      if (token) {
        const digest = await crypto.subtle.digest('SHA-256', data);
        const res = await tracedFetch('kms',
          `https://cloudkms.googleapis.com/v1/${this.env.GCP_KMS_KEY_VERSION}:asymmetricSign`,
          {
            method: 'POST',
            headers: {
              Authorization: `Bearer ${token}`,
              'Content-Type': 'application/json'
            },
            body: JSON.stringify({
              digest: { sha256: Buffer.from(digest).toString('base64') }
            }),
            signal: AbortSignal.timeout(4000)
          }
        );
        if (res.ok) {
          const body = (await res.json()) as { signature?: string };
          if (body.signature) {
            return derToP1363(new Uint8Array(Buffer.from(body.signature, 'base64')));
          }
        }
      }
    }

    if (isProductionEnv(this.env)) {
      throw new Error('KMS_SIGN_FAILED_IN_PRODUCTION');
    }

    if (!this.sandboxPrivateKey) {
      const pair = await crypto.subtle.generateKey(
        { name: 'ECDSA', namedCurve: 'P-256' },
        true,
        ['sign', 'verify']
      );
      const exported = await crypto.subtle.exportKey('jwk', pair.publicKey);
      this.mode = 'ephemeral-p256-sandbox';
      this.kid = 'kms-workforce-p256-sandbox-v1';
      this.verifyKey = pair.publicKey;
      this.sandboxPrivateKey = pair.privateKey;
      this.publicJwk = {
        kty: 'EC',
        crv: 'P-256',
        alg: 'ES256',
        use: 'sig',
        kid: this.kid,
        x: exported.x || '',
        y: exported.y || ''
      };
    }

    const sig = await crypto.subtle.sign(
      { name: 'ECDSA', hash: 'SHA-256' },
      this.sandboxPrivateKey,
      data
    );
    return new Uint8Array(sig);
  }

  /** True when this instance is signing with the real Cloud KMS key. */
  get usesRealKms(): boolean {
    return this.mode === 'gcp-cloud-kms';
  }

  async getJwks(): Promise<{
    jwks: JwksDocument;
    mode: 'gcp-cloud-kms' | 'ephemeral-p256-sandbox';
    kid: string;
  }> {
    await this.ensureInitialized();
    return {
      jwks: { keys: this.publicJwk ? [this.publicJwk] : [] },
      mode: this.mode,
      kid: this.kid
    };
  }

  async signJitJwt(params: {
    sub: string;
    approver: string;
    scope: string;
    sessionId: string;
    ttlSeconds?: number;
  }): Promise<{
    jwt: string;
    claims: JitJwtClaims;
    kid: string;
    mode: 'gcp-cloud-kms' | 'ephemeral-p256-sandbox';
  }> {
    await this.ensureInitialized();
    const now = Math.floor(Date.now() / 1000);
    const ttl = params.ttlSeconds ?? 900; // 15m default
    const claims: JitJwtClaims = {
      iss: ISSUER,
      sub: params.sub,
      approver: params.approver,
      aud: FINCORE_ERP_AUDIENCE,
      scope: params.scope,
      session_id: params.sessionId,
      jti: `jit_${crypto.randomUUID()}`,
      iat: now,
      exp: now + ttl
    };
    const header = { alg: 'ES256', typ: 'JWT', kid: this.kid };
    const signingInput = `${encodeJsonPart(header)}.${encodeJsonPart(claims)}`;
    const sig = await this.signBytes(signingInput);
    return {
      jwt: `${signingInput}.${base64UrlEncode(sig)}`,
      claims,
      kid: this.kid,
      mode: this.mode
    };
  }

  async verifyJitJwt(jwt: string): Promise<JitVerifyResult> {
    await this.ensureInitialized();
    const parts = jwt.split('.');
    if (parts.length !== 3) {
      return { valid: false, error: 'MALFORMED_JWT' };
    }
    const [hB64, pB64, sB64] = parts;
    try {
      const header = JSON.parse(new TextDecoder().decode(base64UrlDecode(hB64))) as {
        alg?: string;
        kid?: string;
      };
      if (header.alg !== 'ES256') {
        return { valid: false, error: 'UNSUPPORTED_ALG' };
      }
      if (!this.verifyKey) {
        return { valid: false, error: 'MISSING_VERIFY_KEY' };
      }
      const sigBytes = base64UrlDecode(sB64);
      const data = new TextEncoder().encode(`${hB64}.${pB64}`);
      const ok = await crypto.subtle.verify(
        { name: 'ECDSA', hash: 'SHA-256' },
        this.verifyKey,
        sigBytes,
        data
      );
      if (!ok) {
        return { valid: false, error: 'INVALID_KMS_SIGNATURE' };
      }
      const claims = JSON.parse(new TextDecoder().decode(base64UrlDecode(pB64))) as JitJwtClaims;
      const now = Math.floor(Date.now() / 1000);
      if (claims.exp < now) {
        return { valid: false, error: 'JIT_TOKEN_EXPIRED' };
      }
      if (claims.aud !== FINCORE_ERP_AUDIENCE) {
        return { valid: false, error: 'INVALID_AUDIENCE' };
      }
      return { valid: true, claims, kid: header.kid || this.kid };
    } catch {
      return { valid: false, error: 'JWT_VERIFY_EXCEPTION' };
    }
  }

  async signCaepSessionRevokedSet(params: {
    email: string;
    sessionId: string;
    reason: string;
  }): Promise<{
    setJwt: string;
    claims: CaepSessionRevokedClaims;
    kid: string;
    mode: 'gcp-cloud-kms' | 'ephemeral-p256-sandbox';
  }> {
    await this.ensureInitialized();
    const now = Math.floor(Date.now() / 1000);
    const claims: CaepSessionRevokedClaims = {
      iss: ISSUER,
      jti: `caep_${crypto.randomUUID()}`,
      iat: now,
      aud: FINCORE_ERP_AUDIENCE,
      sub_id: {
        format: 'email',
        email: params.email
      },
      events: {
        'https://schemas.openid.net/secevent/caep/event-type/session-revoked': {
          event_timestamp: now,
          initiating_entity: 'admin',
          reason_admin: { en: params.reason },
          session_id: params.sessionId
        }
      }
    };
    const header = { alg: 'ES256', typ: 'secevent+jwt', kid: this.kid };
    const signingInput = `${encodeJsonPart(header)}.${encodeJsonPart(claims)}`;
    const sig = await this.signBytes(signingInput);
    return {
      setJwt: `${signingInput}.${base64UrlEncode(sig)}`,
      claims,
      kid: this.kid,
      mode: this.mode
    };
  }
}

export async function verifyJitJwtWithJwks(
  jwt: string,
  jwks: JwksDocument
): Promise<JitVerifyResult> {
  const parts = jwt.split('.');
  if (parts.length !== 3) {
    return { valid: false, error: 'MALFORMED_JWT' };
  }
  const [hB64, pB64, sB64] = parts;
  try {
    const header = JSON.parse(new TextDecoder().decode(base64UrlDecode(hB64))) as {
      alg?: string;
      kid?: string;
    };
    if (header.alg !== 'ES256') {
      return { valid: false, error: 'UNSUPPORTED_ALG' };
    }
    const jwk = jwks.keys.find((k) => !header.kid || k.kid === header.kid) ?? jwks.keys[0];
    if (!jwk) {
      return { valid: false, error: 'JWKS_KEY_NOT_FOUND' };
    }
    const verifyKey = await crypto.subtle.importKey(
      'jwk',
      jwk,
      { name: 'ECDSA', namedCurve: 'P-256' },
      false,
      ['verify']
    );
    const ok = await crypto.subtle.verify(
      { name: 'ECDSA', hash: 'SHA-256' },
      verifyKey,
      base64UrlDecode(sB64),
      new TextEncoder().encode(`${hB64}.${pB64}`)
    );
    if (!ok) {
      return { valid: false, error: 'INVALID_KMS_SIGNATURE' };
    }
    const claims = JSON.parse(new TextDecoder().decode(base64UrlDecode(pB64))) as JitJwtClaims;
    if (claims.exp < Math.floor(Date.now() / 1000)) {
      return { valid: false, error: 'JIT_TOKEN_EXPIRED' };
    }
    return { valid: true, claims, kid: jwk.kid };
  } catch {
    return { valid: false, error: 'JWKS_VERIFY_EXCEPTION' };
  }
}
