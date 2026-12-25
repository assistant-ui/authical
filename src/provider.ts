import { ProviderError } from "./errors.ts";

export const DEFAULT_REQUEST_TIMEOUT_MS = 10 * 1000;

export type ProviderFetchOptions = {
  /** The provider's origin; Better Auth serves its API under `/api/auth` there. */
  issuer: string;
  fetch?: typeof fetch;
  /** The bound on every request; ten seconds by default. */
  timeoutMs?: number;
};

export function providerEndpoint(issuer: string, path: string): string {
  return new URL(path, issuer).toString();
}

/**
 * The provider's API base, `<issuer>/api/auth`: the issuer identifier it
 * stamps on tokens and authorization responses as `iss`, and the resource it
 * accepts by default.
 */
export function apiBase(issuer: string): string {
  return providerEndpoint(issuer, "/api/auth");
}

/**
 * One bounded request to the provider. A redirect rejects, because following
 * it would carry the credentials to wherever it points.
 */
export async function providerFetch(
  options: ProviderFetchOptions,
  path: string,
  init: RequestInit = {},
  deadline?: number,
): Promise<Response> {
  const doFetch = options.fetch ?? globalThis.fetch.bind(globalThis);
  const timeoutMs = options.timeoutMs ?? DEFAULT_REQUEST_TIMEOUT_MS;
  const remaining =
    deadline === undefined
      ? timeoutMs
      : Math.min(timeoutMs, deadline - Date.now());
  if (remaining <= 0) {
    throw new ProviderError("Provider request deadline passed", 0);
  }
  const response = await doFetch(providerEndpoint(options.issuer, path), {
    ...init,
    cache: "no-store",
    redirect: "manual",
    signal: AbortSignal.timeout(remaining),
  });
  if (
    response.type === "opaqueredirect" ||
    (response.status >= 300 && response.status < 400)
  ) {
    throw new ProviderError(
      `${path} was redirected; \`issuer\` must be the origin that serves it`,
      response.status,
    );
  }
  return response;
}
