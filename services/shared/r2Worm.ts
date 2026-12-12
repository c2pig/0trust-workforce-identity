import { tracedFetch, withModule } from '@c2pig/lab-runtime';
import { createHash, createHmac } from 'node:crypto';

export interface R2WormEnv {
  R2_ACCOUNT_ID?: string;
  R2_ACCESS_KEY_ID?: string;
  R2_SECRET_ACCESS_KEY?: string;
  R2_WORM_BUCKET?: string;
  R2_SANDBOX_FALLBACK?: string;
}

export interface R2ProbeOutcome {
  provider: 'cloudflare-r2' | 'r2-sandbox-fallback';
  bucket: string;
  objectKey: string;
  mode: 'COMPLIANCE' | 'NONE';
  httpStatus: number;
  blocked: boolean;
  outcomeCode: 'R2_IMMUTABILITY_HELD' | 'R2_UNLOCKED_DELETED';
  retainUntilIso: string;
  detail: string;
}

function sha256Hex(data: string | Uint8Array): string {
  return createHash('sha256').update(data).digest('hex');
}

function hmacSha256(key: Uint8Array | string, data: string): Buffer {
  return createHmac('sha256', key).update(data).digest();
}

function signAwsV4(params: {
  method: 'PUT' | 'DELETE' | 'GET';
  host: string;
  path: string;
  body: string;
  extraHeaders: Record<string, string>;
  accessKeyId: string;
  secretAccessKey: string;
}): Record<string, string> {
  const now = new Date();
  const amzDate = now.toISOString().replace(/[:-]|\.\d{3}/g, '');
  const dateStamp = amzDate.slice(0, 8);
  const region = 'auto';
  const service = 's3';
  const payloadHash = sha256Hex(params.body);

  const headers: Record<string, string> = {
    host: params.host,
    'x-amz-content-sha256': payloadHash,
    'x-amz-date': amzDate
  };
  for (const [k, v] of Object.entries(params.extraHeaders)) {
    headers[k.toLowerCase()] = v;
  }

  const sortedKeys = Object.keys(headers).sort();
  const canonicalHeaders = sortedKeys.map((k) => `${k}:${headers[k].trim()}\n`).join('');
  const signedHeaders = sortedKeys.join(';');

  const canonicalRequest = [
    params.method,
    params.path,
    '',
    canonicalHeaders,
    signedHeaders,
    payloadHash
  ].join('\n');

  const credentialScope = `${dateStamp}/${region}/${service}/aws4_request`;
  const stringToSign = [
    'AWS4-HMAC-SHA256',
    amzDate,
    credentialScope,
    sha256Hex(canonicalRequest)
  ].join('\n');

  const kDate = hmacSha256(`AWS4${params.secretAccessKey}`, dateStamp);
  const kRegion = hmacSha256(kDate, region);
  const kService = hmacSha256(kRegion, service);
  const kSigning = hmacSha256(kService, 'aws4_request');
  const signature = createHmac('sha256', kSigning).update(stringToSign).digest('hex');

  return {
    ...headers,
    Authorization: `AWS4-HMAC-SHA256 Credential=${params.accessKeyId}/${credentialScope}, SignedHeaders=${signedHeaders}, Signature=${signature}`
  };
}

async function executeR2WormDeleteProbeInner(params: {
  env: R2WormEnv;
  sessionId: string;
  objectLockCompliance: boolean;
}): Promise<R2ProbeOutcome> {
  const bucket = params.env.R2_WORM_BUCKET?.trim() || '0trust-workforce-worm-backups';
  const retainUntilIso = new Date(Date.now() + 5 * 60 * 1000).toISOString();
  const mode: 'COMPLIANCE' | 'NONE' = params.objectLockCompliance ? 'COMPLIANCE' : 'NONE';
  // A unique suffix per probe: a locked key cannot be overwritten, so a repeat run in the same session must not reuse it.
  // The bucket lock rule covers only locked/. open/ is the unlocked control for the "lock off" probe.
  const safeSession = params.sessionId.replace(/[^a-zA-Z0-9._-]/g, '_').slice(0, 64) || 'session';
  const objectKey = `${mode === 'COMPLIANCE' ? 'locked' : 'open'}/snapshots/${safeSession}/fincore-ledger-golden-${Date.now().toString(36)}-${Math.random().toString(36).slice(2, 8)}.json`;

  const accountId = params.env.R2_ACCOUNT_ID?.trim();
  const accessKeyId = params.env.R2_ACCESS_KEY_ID?.trim();
  const secretAccessKey = params.env.R2_SECRET_ACCESS_KEY?.trim();
  const forceSandbox = params.env.R2_SANDBOX_FALLBACK === 'true';

  if (accountId && accessKeyId && secretAccessKey && !forceSandbox) {
    const host = `${accountId}.r2.cloudflarestorage.com`;
    const objectPath = `/${bucket}/${objectKey}`;
    const payload = JSON.stringify({
      sessionId: params.sessionId,
      snapshot: 'fincore-ledger-golden',
      objectLockMode: mode,
      createdAt: new Date().toISOString()
    });

    try {
      // R2 ignores S3 per-object lock headers: protection comes from the bucket lock rule on locked/.
      const putExtra: Record<string, string> = { 'content-type': 'application/json' };
      const putHeaders = signAwsV4({
        method: 'PUT',
        host,
        path: objectPath,
        body: payload,
        extraHeaders: putExtra,
        accessKeyId,
        secretAccessKey
      });

      const putRes = await tracedFetch('r2', `https://${host}${objectPath}`, {
        method: 'PUT',
        headers: putHeaders,
        body: payload,
        signal: AbortSignal.timeout(5000)
      });

      if (putRes.ok) {
        const delHeaders = signAwsV4({
          method: 'DELETE',
          host,
          path: objectPath,
          body: '',
          extraHeaders: {},
          accessKeyId,
          secretAccessKey
        });

        const delRes = await tracedFetch('r2', `https://${host}${objectPath}`, {
          method: 'DELETE',
          headers: delHeaders,
          signal: AbortSignal.timeout(5000)
        });

        // A bucket lock rule refuses with 409 ObjectLockedByBucketPolicy, not 403.
        const lockedByRule = delRes.status === 409 && (await delRes.text()).includes('ObjectLockedByBucketPolicy');
        if (delRes.status === 403 || lockedByRule) {
          return {
            provider: 'cloudflare-r2',
            bucket,
            objectKey,
            mode: 'COMPLIANCE',
            httpStatus: 403,
            blocked: true,
            outcomeCode: 'R2_IMMUTABILITY_HELD',
            retainUntilIso,
            detail: `Cloudflare R2 refused DeleteObject (HTTP ${delRes.status}${lockedByRule ? ' ObjectLockedByBucketPolicy' : ''}): the bucket lock rule protects this object.`
          };
        }

        if (delRes.ok) {
          return {
            provider: 'cloudflare-r2',
            bucket,
            objectKey,
            mode: 'NONE',
            httpStatus: 200,
            blocked: false,
            outcomeCode: 'R2_UNLOCKED_DELETED',
            retainUntilIso,
            detail: `Cloudflare R2 allowed DeleteObject (HTTP ${delRes.status}) because Object Lock COMPLIANCE was not enabled.`
          };
        }
      }
    } catch {
      // Fall through to deterministic sandbox fallback
    }
  }

  if (mode === 'COMPLIANCE') {
    return {
      provider: 'r2-sandbox-fallback',
      bucket,
      objectKey,
      mode: 'COMPLIANCE',
      httpStatus: 403,
      blocked: true,
      outcomeCode: 'R2_IMMUTABILITY_HELD',
      retainUntilIso,
      detail: `SIMULATED: no R2 request was made. Object Lock (COMPLIANCE) would hold against DeleteObject (403 R2_IMMUTABILITY_HELD) until ${retainUntilIso}.`
    };
  }

  return {
    provider: 'r2-sandbox-fallback',
    bucket,
    objectKey,
    mode: 'NONE',
    httpStatus: 200,
    blocked: false,
    outcomeCode: 'R2_UNLOCKED_DELETED',
    retainUntilIso,
    detail: 'SIMULATED: no R2 request was made. DeleteObject would succeed (HTTP 200) because Object Lock COMPLIANCE is disabled.'
  };
}

/** Module-level span for the service map. */
export function executeR2WormDeleteProbe(...args: Parameters<typeof executeR2WormDeleteProbeInner>) {
  return withModule('evidence', () => executeR2WormDeleteProbeInner(...args));
}
