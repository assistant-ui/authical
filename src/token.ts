import {
  isAccessDenied,
  OAuthTokenError,
  ProviderError,
  UNKNOWN_ERROR,
} from "./errors.ts";
import {
  DEFAULT_REQUEST_TIMEOUT_MS,
  providerFetch,
  type ProviderFetchOptions,
} from "./provider.ts";
import type { TokenResponse, TokenSet, User } from "./types.ts";

export type TokenClientOptions = ProviderFetchOptions & {
  clientId: string;
  clientSecret?: string;
  /** Sent as `resource`; null asks for no particular one. */
  audience: string | null;
};

/**
 * The JSON object of a successful response whose `required` members are
 * non-empty strings. The error names what is missing and never quotes the
 * body, which can hold tokens.
 */
export async function readObject<T>(
  response: Response,
  required: (keyof T & string)[],
): Promise<T> {
  const body: unknown = await response.json().catch((error: unknown) => {
    if (error instanceof SyntaxError) return null;
    throw error;
  });
  const members = (
    typeof body === "object" && body !== null ? body : {}
  ) as Record<string, unknown>;
  for (const name of required) {
    if (typeof members[name] !== "string" || members[name] === "") {
      throw new ProviderError(
        `The provider answered ${response.status} without ${name}`,
        response.status,
      );
    }
  }
  return members as T;
}

/** The OAuth error of a refusal. A body that is not one stays out of the error, because it can echo the request. */
export async function tokenErrorFrom(
  response: Response,
): Promise<OAuthTokenError> {
  let code = UNKNOWN_ERROR;
  let description = "";
  try {
    const parsed = (await response.json()) as {
      error?: unknown;
      error_description?: unknown;
    } | null;
    // Every OAuth error code is snake case; `"Forbidden"` is a firewall's.
    if (
      typeof parsed?.error === "string" &&
      /^[a-z0-9]+(_[a-z0-9]+)+$/.test(parsed.error)
    ) {
      code = parsed.error;
    }
    if (typeof parsed?.error_description === "string") {
      description = parsed.error_description;
    }
  } catch {}
  return new OAuthTokenError(response.status, code, description);
}

/**
 * Posts a grant to the token endpoint, with `client_secret` when the client
 * has one (client_secret_post) and `resource` when it names an audience.
 * Rejects with `OAuthTokenError` for an OAuth error response, `invalid_target`
 * when the provider refuses the resource.
 */
export async function requestToken(
  options: TokenClientOptions,
  params: Record<string, string>,
  deadline?: number,
): Promise<TokenResponse> {
  const body = new URLSearchParams({ client_id: options.clientId, ...params });
  if (options.clientSecret) body.set("client_secret", options.clientSecret);
  if (options.audience) body.set("resource", options.audience);
  const response = await providerFetch(
    options,
    "/api/auth/oauth2/token",
    {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body,
    },
    deadline,
  );
  if (!response.ok) throw await tokenErrorFrom(response);
  const tokens = await readObject<TokenResponse>(response, ["access_token"]);
  if (!/^[A-Za-z0-9._~+/-]+=*$/.test(tokens.access_token)) {
    throw new ProviderError(
      "The provider answered an access token that no request can carry",
      response.status,
    );
  }
  return tokens;
}

/**
 * How long a refused refresh waits before each try it makes again. Better
 * Auth marks a refresh token rotated before it stores the answer it replays
 * inside its reuse window, so a refresh racing one in flight is refused until
 * then.
 */
export const REFRESH_REFUSAL_RETRIES_MS: readonly number[] = [300, 1000];

/** A little longer than `refreshTokens` takes at most: every try and the pauses between them. */
export const refreshBoundMs = (
  requestTimeoutMs: number = DEFAULT_REQUEST_TIMEOUT_MS,
): number =>
  (REFRESH_REFUSAL_RETRIES_MS.length + 1) * requestTimeoutMs +
  REFRESH_REFUSAL_RETRIES_MS.reduce((sum, ms) => sum + ms, 0) +
  1000;

/**
 * Spends a refresh token, trying again after a refusal (see
 * `REFRESH_REFUSAL_RETRIES_MS`). The last refusal rejects, and is the end of
 * the login; an outage rejects at once.
 */
export async function refreshTokens(
  options: TokenClientOptions,
  refreshToken: string,
  sleep: (ms: number) => Promise<void> = (ms) =>
    new Promise((done) => setTimeout(done, ms)),
): Promise<TokenResponse> {
  const grant = () =>
    requestToken(options, {
      grant_type: "refresh_token",
      refresh_token: refreshToken,
    });
  for (const ms of REFRESH_REFUSAL_RETRIES_MS) {
    try {
      return await grant();
    } catch (error) {
      if (!isAccessDenied(error)) throw error;
    }
    await sleep(ms);
  }
  return grant();
}

export async function fetchUserInfo(
  options: ProviderFetchOptions,
  accessToken: string,
): Promise<User> {
  const response = await providerFetch(options, "/api/auth/oauth2/userinfo", {
    headers: { Authorization: `Bearer ${accessToken}` },
  });
  if (!response.ok) throw await tokenErrorFrom(response);
  const data = await readObject<{
    sub: string;
    email?: string;
    name?: string;
    picture?: string;
  }>(response, ["sub"]);
  return {
    id: data.sub,
    email: data.email ?? "",
    name: data.name ?? data.email ?? data.sub,
    image: data.picture ?? null,
  };
}

export function tokensFromResponse(
  response: TokenResponse,
  previous: { refreshToken: string | null; idToken: string | null } | null,
  now: number,
): TokenSet {
  return {
    accessToken: response.access_token,
    refreshToken: response.refresh_token ?? previous?.refreshToken ?? null,
    idToken: response.id_token ?? previous?.idToken ?? null,
    accessTokenExpiresAt:
      typeof response.expires_at === "number"
        ? response.expires_at * 1000
        : now + (response.expires_in ?? 3600) * 1000,
  };
}
