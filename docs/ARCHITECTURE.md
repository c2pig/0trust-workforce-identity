# Workbench 2 · Workforce Identity & Zero Standing Privilege (`c2pig/0trust-workforce-identity`)

> **Route:** `https://lab.0trust.dev/workforce-identity`  
> **Consolidates:** Legacy Lab 1 (`workforce-journey`) + Legacy Lab 9 (`resilience-tabletop`)  
> **Diagram:** [`docs/diagrams/workforce_identity_architecture.svg`](diagrams/workforce_identity_architecture.svg)

## Architecture Overview

1. **Plane 1 · Edge Zero Trust Front Door:** `0trust-lab-router` enforces Cloudflare Access (`Okta temp-security-pass`, `X-Verified-User-*`), injects W3C `traceparent`, and routes `/workforce-identity` to Cloudflare Pages (`0trust-workforce-identity.pages.dev`) and `/api/workforce-identity/*` to Cloud Run (`zerotrust-lab-workforce-identity`).
2. **Plane 2 · Identity, PAM & Cryptographic Signing:** `zerotrust-lab-workforce-identity` (`min_instance_count = 0`) runs SCIM 2.0 Directory state, OPA/Rego WASM (`policies/workforce_sod.wasm` — `SOD-FIN-001`, `ZSP-001`, `CAEP-001`, `QUORUM-001`), 15-minute JIT PAM broker, GCP Cloud KMS ECDSA P-256 signing for JIT JWTs & OpenID CAEP `session-revoked` SETs, and `@simplewebauthn/server` FIDO2 2-of-2 verification. The passkey relying party ID comes from the router's `x-forwarded-host`, falling back to `Host`.
3. **Plane 3 · Downstream Protected Resources (Real Enforcement):**
   - `zerotrust-fincore-erp` (IAM-locked exclusively to `sa-lab-workforce-identity`, `min_instance_count = 0`): a demo resource. In production it reads the JIT signing key's public key from Cloud KMS itself and ignores any key in the request; the revocation flag still comes from the calling API. It does not read Firestore.
   - Cloudflare R2 Bucket (`0trust-workforce-worm-backups`, 1-day bucket lock rule, removable by an account admin): blocks object delete and overwrite for keys under `locked/`; `open/` is the unlocked control. With the two R2 secrets bound (`r2_credentials_enabled = true`, stored by `scripts/set-r2-secrets.sh`) the delete probe writes then deletes a real object and the `403 R2_IMMUTABILITY_HELD` comes from R2. Without them the probe stays a labelled SIMULATED fallback.
4. **Plane 4 · State & Observability:** Firestore Native (`lab:workforce:<sid>`, 1h TTL) + Grafana Cloud OTLP (`/v1/traces` & `/v1/logs`).

## Dual-Assertion Missions (Broken-by-Default)

- **M1 · Zero Standing Privilege & SoD:** Standing admin export (`403`) & self-approval (`403 SOD_SELF_APPROVAL_DENIED`) blocked **AND** Marcus Chen's Manager-approved 15m JIT token lets Maya Lin complete a Singapore export (`200 OK`).
- **M2 · Impossible Travel → CAEP Universal Logout:** Frankfurt (`DE`) replay triggers anomaly → SecOps fires signed OpenID CAEP `session-revoked` SET (`401`) **AND** Marcus Chen's unaffected SG session stays active (`200 OK`).
- **M3 · Ransomware Backup Immutability (R2 WORM, sandbox fallback):** Adversary delete probe hits simulated R2 Object Lock `COMPLIANCE` (`403 R2_IMMUTABILITY_HELD`) **AND** golden snapshot RPO stays `0 min`.
- **M4 · Out-of-Band 2-of-2 Break-Glass Quorum:** Unilateral break-glass fails (`403`) **AND** independent SRE (1/2) + CISO FIDO2 (2/2) co-signatures unlock warm-standby failover (`200 OK`).

## Fallbacks

A successful response does not prove the real dependency was used: token signing, the downstream ERP check and the R2 delete probe have an in-process sandbox fallback outside production. In production, signing and the ERP call fail with an error instead of falling back, and the R2 probe is clearly marked as simulated.

## Decision events (telemetry)

On Cloud Run the main decision route writes one `afi.event/v1` JSON line to stdout per decision (`services/telemetry/decisionEvent.ts`) with ids, reason code, decision and HTTP status only. The platform log sink routes these to the BigQuery `telemetry` dataset and Grafana reads the same body. It is operational telemetry, not audit evidence.

## Lab modes (UI only)

The page has a **Guided | Self-drive** switch (remembered in the browser, Guided by default). Guided shows one mission at a time with a "do this next" button that calls the same `/api/workforce-identity/{policy,action,caep,webauthn/*}` routes as Self-drive, and resets the session before each mission. Self-drive keeps the split console with compact mission cards whose earned steps stay ticked. A `driver.js` orientation opens once per browser and replays from the Lab Tour button. No API, policy or trust boundary changed.
Decision events carry the requested action id in `action`, so dashboards can break decisions down by action.

Service map: module-level spans (`withModule` from lab-runtime) mark the internal modules engine, policy, webauthn and evidence; the R2 WORM probe goes through `tracedFetch('r2')`. Spans record only module name, status and duration.

## Router authentication and cold start

Router authentication: `/api/*` accepts only calls with a valid signed `X-Lab-Router-Token` JWT (`ES256`, `https://lab.0trust.dev/.well-known/router-jwks.json`, `exp <= 60s`), checked by `@c2pig/lab-runtime` 0.4.4 or later. This replaces the shared `X-Lab-Router-Secret` mentioned above: `LAB_ROUTER_SECRET` is retired and no longer mounted.

Cloud Run holds the first request after idle until `/healthz` passes; the shared Terraform module probes it every second to keep that wait short.
