import { withModule } from '@c2pig/lab-runtime';
import {
  generateAuthenticationOptions,
  generateRegistrationOptions,
  verifyAuthenticationResponse,
  verifyRegistrationResponse,
  type AuthenticationResponseJSON,
  type RegistrationResponseJSON,
  type WebAuthnCredential
} from '@simplewebauthn/server';

export interface StoredPasskeyCredential {
  id: string;
  publicKey: Uint8Array<ArrayBuffer>;
  counter: number;
  transports?: ('usb' | 'nfc' | 'ble' | 'internal' | 'hybrid')[];
}

export interface WebAuthnSessionChallenge {
  challenge: string;
  rpId: string;
  origin: string;
  createdAt: string;
}

const ALLOWED_RP_HOSTS = new Set([
  '0trust.dev',
  'lab.0trust.dev',
  '0trust-workforce-identity.pages.dev',
  'localhost',
  '127.0.0.1'
]);

export function resolveRpId(hostHeader?: string): string {
  if (!hostHeader) return 'lab.0trust.dev';
  const hostname = hostHeader.split(':')[0].trim().toLowerCase();
  if (hostname === 'localhost' || hostname === '127.0.0.1') {
    return hostname;
  }
  if (ALLOWED_RP_HOSTS.has(hostname)) {
    return hostname.endsWith('.0trust.dev') || hostname === '0trust.dev' ? '0trust.dev' : hostname;
  }
  return 'lab.0trust.dev';
}

export function resolveOrigin(originHeader?: string, hostHeader?: string): string {
  if (originHeader) {
    try {
      const parsed = new URL(originHeader);
      const isLocalhost =
        parsed.protocol === 'http:' &&
        (parsed.hostname === 'localhost' || parsed.hostname === '127.0.0.1');
      const isAllowedHttps =
        parsed.protocol === 'https:' &&
        (parsed.hostname === 'lab.0trust.dev' ||
          parsed.hostname === '0trust.dev' ||
          parsed.hostname === '0trust-workforce-identity.pages.dev');
      if (isLocalhost || isAllowedHttps) {
        return parsed.origin;
      }
    } catch {
      // Ignore malformed Origin header and fall back to canonical origin
    }
  }
  const rpId = resolveRpId(hostHeader);
  if (rpId === 'localhost' || rpId === '127.0.0.1') {
    return `http://${rpId}:5186`;
  }
  return 'https://lab.0trust.dev';
}

export async function createBreakGlassRegistrationOptions(params: {
  sessionId: string;
  userName: string;
  rpId: string;
}) {
  return generateRegistrationOptions({
    rpName: '0trust.dev Break-Glass Vault',
    rpID: params.rpId,
    userName: params.userName,
    userDisplayName: `${params.userName} (Custodian 2/2)`,
    attestationType: 'none',
    authenticatorSelection: {
      residentKey: 'preferred',
      userVerification: 'preferred'
    }
  });
}

async function verifyBreakGlassRegistrationInner(params: {
  response: RegistrationResponseJSON;
  expectedChallenge: string;
  expectedOrigin: string;
  expectedRpId: string;
}) {
  return verifyRegistrationResponse({
    response: params.response,
    expectedChallenge: params.expectedChallenge,
    expectedOrigin: params.expectedOrigin,
    expectedRPID: params.expectedRpId,
    // Software/virtual authenticator break-glass demo does not require hardware UV flag.
    requireUserVerification: false
  });
}

export async function createBreakGlassAuthOptions(params: {
  rpId: string;
  credentialId?: string;
}) {
  return generateAuthenticationOptions({
    rpID: params.rpId,
    userVerification: 'preferred',
    ...(params.credentialId
      ? {
          allowCredentials: [
            {
              id: params.credentialId,
              transports: ['internal', 'usb', 'hybrid']
            }
          ]
        }
      : {})
  });
}

async function verifyBreakGlassAuthenticationInner(params: {
  response: AuthenticationResponseJSON;
  expectedChallenge: string;
  expectedOrigin: string;
  expectedRpId: string;
  credential: WebAuthnCredential;
}) {
  return verifyAuthenticationResponse({
    response: params.response,
    expectedChallenge: params.expectedChallenge,
    expectedOrigin: params.expectedOrigin,
    expectedRPID: params.expectedRpId,
    credential: params.credential,
    // Software/virtual authenticator break-glass demo does not require hardware UV flag.
    requireUserVerification: false
  });
}

/**
 * Encodes a WebCrypto ECDSA P-256 public key JWK into COSE_Key (CBOR) format
 * for deterministic Virtual FIDO2 Authenticator registration in CI/sandbox.
 */
export function encodeP256JwkToCose(jwk: JsonWebKey): Uint8Array<ArrayBuffer> {
  const x = Buffer.from(jwk.x || '', 'base64url');
  const y = Buffer.from(jwk.y || '', 'base64url');
  // CBOR map(5): {1: 2 (EC2), 3: -7 (ES256), -1: 1 (P-256), -2: x(32), -3: y(32)}
  const header = Buffer.from([
    0xa5, // map(5)
    0x01, 0x02, // 1: 2
    0x03, 0x26, // 3: -7
    0x20, 0x01, // -1: 1
    0x21, 0x58, 0x20 // -2: bytes(32)
  ]);
  const yPrefix = Buffer.from([0x22, 0x58, 0x20]); // -3: bytes(32)
  const combined = Buffer.concat([header, x, yPrefix, y]);
  const copy = new Uint8Array(combined.byteLength);
  copy.set(combined);
  return copy;
}

/**
 * Converts a 64-byte IEEE P1363 ECDSA signature (r || s) to ASN.1 DER
 * as required by WebAuthn FIDO2 assertions.
 */
export function p1363ToDer(sig: Uint8Array): Uint8Array {
  const encodeInt = (bytes: Uint8Array): Buffer => {
    let i = 0;
    while (i < bytes.length - 1 && bytes[i] === 0) i++;
    let slice = Buffer.from(bytes.subarray(i));
    if (slice[0] & 0x80) {
      slice = Buffer.concat([Buffer.from([0x00]), slice]);
    }
    return Buffer.concat([Buffer.from([0x02, slice.length]), slice]);
  };
  const rDer = encodeInt(sig.subarray(0, 32));
  const sDer = encodeInt(sig.subarray(32, 64));
  const seq = Buffer.concat([rDer, sDer]);
  return Buffer.concat([Buffer.from([0x30, seq.length]), seq]);
}

/** Module-level span for the service map. */
export function verifyBreakGlassAuthentication(...args: Parameters<typeof verifyBreakGlassAuthenticationInner>) {
  return withModule('webauthn', () => verifyBreakGlassAuthenticationInner(...args));
}

/** Module-level span for the service map. */
export function verifyBreakGlassRegistration(...args: Parameters<typeof verifyBreakGlassRegistrationInner>) {
  return withModule('webauthn', () => verifyBreakGlassRegistrationInner(...args));
}
