/**
 * Fetches a GCP OIDC identity token from the Cloud Run / GCE Metadata Server
 * for IAM-authenticated Cloud Run-to-Cloud Run invocations (roles/run.invoker).
 * Returns null in local/CI environments where the metadata server is unavailable.
 */
export async function getGcpIdentityToken(audience: string): Promise<string | null> {
  if (!audience || !audience.startsWith('https://')) {
    return null;
  }
  try {
    const url = `http://metadata.google.internal/computeMetadata/v1/instance/service-accounts/default/identity?audience=${encodeURIComponent(audience)}`;
    const res = await fetch(url, {
      method: 'GET',
      headers: { 'Metadata-Flavor': 'Google' },
      signal: AbortSignal.timeout(2500)
    });
    if (!res.ok) {
      return null;
    }
    const token = (await res.text()).trim();
    return token.length > 0 ? token : null;
  } catch {
    return null;
  }
}
