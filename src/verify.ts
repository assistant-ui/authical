import { decodeSegment, fromBase64Url } from "./encoding.ts";
import { ProviderError } from "./errors.ts";
import {
  createMemoryReplayStore,
  dpopProofKey,
  type DpopReplayStore,
} from "./proof.ts";
import {
  apiBase,
  providerFetch,
  type ProviderFetchOptions,
} from "./provider.ts";

export { ProviderError } from "./errors.ts";
export {
  createMemoryReplayStore,
  dpopProofKey,
  type DpopReplayStore,
} from "./proof.ts";

export type TokenClaims = {
  iss: string;
  sub: string;
  aud: string | string[];
  exp: number;
  iat?: number;
  nbf?: number;
  scope?: string;
  client_id?: string;
  email?: string;
  name?: string;
  picture?: string;
  sid?: string;
  /** The key the token is bound to; `jkt` is a DPoP key's thumbprint. */
  cnf?: { jkt?: string };
} & Record<string, unknown>;

export type TokenVerifierConfig = {
  /** The provider's origin; Better Auth serves its API under `/api/auth` there. */
  issuer: string;
  /** The audience the token must name: the resource for an access token, the client id for an id token. */
  audience: string | string[];
  /** How long a key set is served, from when the provider gave it, before it is read again; ten minutes by default. */
  keysMaxAgeMs?: number;
  /** How soon after a failed read, or a read for an unknown key id, the next such read may happen; thirty seconds by default. */
  keysRetryMs?: number;
  /** The `typ` the token's header must carry: `at+jwt` for an RFC 9068 access token, which an id token never is. Any by default. */
  type?: string;
  /** Tolerance on `exp` and `nbf`; thirty seconds by default. */
  clockSkewMs?: number;
  /**
   * Where `verifyRequest` remembers the DPoP proofs it has seen; this
   * process's memory by default. A server running as several instances shares
   * one to stop a proof replayed at another instance within its minute.
   */
  dpopReplay?: DpopReplayStore;
  requestTimeoutMs?: number;
  /**
   * May answer the key set from a cache, if the answer's `Age` says how many
   * seconds ago the provider gave it. A request with `Cache-Control: no-cache`
   * must reach the provider: it looks for a key the last set did not hold.
   */
  fetch?: typeof fetch;
  now?: () => number;
};

type Jwk = {
  kty?: string;
  crv?: string;
  x?: string;
  kid?: string;
  alg?: string;
};

type KeySet = { keys: Map<string, CryptoKey>; loadedAt: number };

const DEFAULT_KEYS_MAX_AGE_MS = 10 * 60 * 1000;
const DEFAULT_KEYS_RETRY_MS = 30 * 1000;
const DEFAULT_CLOCK_SKEW_MS = 30 * 1000;

function normalizeType(type: string): string {
  return type.toLowerCase().replace(/^application\//, "");
}

/**
 * The Ed25519 keys of a key set, by key id. An entry that is not one, or
 * that WebCrypto refuses, is left out rather than failing the set, so one
 * bad entry in a rotation cannot take every token down with it.
 */
async function importKeys(jwks: unknown): Promise<Map<string, CryptoKey>> {
  const entries =
    typeof jwks === "object" &&
    jwks !== null &&
    Array.isArray((jwks as { keys?: unknown }).keys)
      ? ((jwks as { keys: unknown[] }).keys as Jwk[])
      : null;
  if (entries === null) throw new Error("The key set has no keys array");
  const keys = new Map<string, CryptoKey>();
  for (const [index, jwk] of entries.entries()) {
    if (
      typeof jwk !== "object" ||
      jwk === null ||
      jwk.kty !== "OKP" ||
      jwk.crv !== "Ed25519" ||
      typeof jwk.x !== "string"
    ) {
      continue;
    }
    try {
      const key = await crypto.subtle.importKey(
        "jwk",
        { kty: jwk.kty, crv: jwk.crv, x: jwk.x },
        { name: "Ed25519" },
        false,
        ["verify"],
      );
      keys.set(typeof jwk.kid === "string" ? jwk.kid : `#${index}`, key);
    } catch {}
  }
  return keys;
}

/**
 * Verifies a JWT the provider issued, for a server that receives one as a
 * bearer token: the EdDSA signature against the provider's key set at
 * `<issuer>/api/auth/jwks`, then `iss`, `aud`, `exp`, `nbf` and `sub`. A
 * token that fails any of them answers null; only a key set that cannot be
 * read at all, with nothing cached to fall back on, throws, because that is
 * the verifier's outage rather than the caller's bad token. Keys are cached
 * and re-read once when a token names a key id the cache does not hold,
 * which is how a rotation shows up. A failed read is not repeated for
 * `keysRetryMs`, so an outage costs one bounded request per interval rather
 * than one per token.
 *
 * A token bound to a key (`cnf`, RFC 7800) stands for its caller only with a
 * proof from that key: `verifyRequest` checks the DPoP proof on the request,
 * and `verify`, which takes the token alone, refuses it.
 */
export function createTokenVerifier(config: TokenVerifierConfig) {
  const now = config.now ?? Date.now;
  const issuer = apiBase(config.issuer);
  const audiences = new Set(
    Array.isArray(config.audience) ? config.audience : [config.audience],
  );
  const keysMaxAgeMs = config.keysMaxAgeMs ?? DEFAULT_KEYS_MAX_AGE_MS;
  const keysRetryMs = config.keysRetryMs ?? DEFAULT_KEYS_RETRY_MS;
  const clockSkewMs = config.clockSkewMs ?? DEFAULT_CLOCK_SKEW_MS;
  const expectedType = config.type && normalizeType(config.type);
  const fetchOptions: ProviderFetchOptions = {
    issuer: config.issuer,
    fetch: config.fetch,
    timeoutMs: config.requestTimeoutMs,
  };
  const replay = config.dpopReplay ?? createMemoryReplayStore(undefined, now);
  let cached: KeySet | null = null;

  /**
   * Reads the key set for this call alone. An in-flight read is never shared
   * between verifications: on Cloudflare Workers the read belongs to the
   * request that started it, and if that request is cancelled the read never
   * settles, and neither would any verification waiting on it.
   *
   * A cache's answer counts from when the provider gave it (`Age`), so a
   * withdrawn key lives no longer for it. `current` asks past the cache.
   */
  async function load(current: boolean): Promise<KeySet> {
    const startedAt = now();
    const response = await providerFetch(
      fetchOptions,
      "/api/auth/jwks",
      current ? { headers: { "cache-control": "no-cache" } } : {},
    );
    if (!response.ok) {
      throw new ProviderError(
        `Failed to load the key set: ${response.status}`,
        response.status,
      );
    }
    const age =
      Math.max(0, Number(response.headers.get("age")) || 0) * 1000;
    if (age >= keysMaxAgeMs && !current) return load(true);
    let keys: Map<string, CryptoKey>;
    try {
      keys = await importKeys(await response.json());
    } catch (error) {
      throw new ProviderError(
        `Failed to read the key set: ${
          error instanceof Error ? error.message : String(error)
        }`,
        response.status,
      );
    }
    const loadedAt = startedAt - age;
    // A slower read of an older set never replaces a newer one.
    if (!cached || loadedAt >= cached.loadedAt) cached = { keys, loadedAt };
    return cached;
  }

  let failure: { error: unknown; at: number } | null = null;

  async function reload(current = false): Promise<KeySet> {
    if (failure && now() - failure.at < keysRetryMs) {
      if (cached) return cached;
      throw failure.error;
    }
    try {
      return await load(current);
    } catch (error) {
      failure = { error, at: now() };
      if (cached) return cached;
      throw error;
    }
  }

  let missedAt = Number.NEGATIVE_INFINITY;

  async function candidates(kid: string | null): Promise<CryptoKey[]> {
    let set =
      cached && now() - cached.loadedAt < keysMaxAgeMs
        ? cached
        : await reload();
    if (kid !== null && !set.keys.has(kid) && now() - missedAt >= keysRetryMs) {
      missedAt = now();
      set = await reload(true);
    }
    if (kid === null) return [...set.keys.values()];
    const key = set.keys.get(kid);
    return key ? [key] : [];
  }

  async function verifyUnproven(
    token: string,
    options: { scopes?: string[] } = {},
  ): Promise<TokenClaims | null> {
    const segments = token.split(".");
    if (segments.length !== 3) return null;
    const header = decodeSegment(segments[0]!);
    const payload = decodeSegment(segments[1]!);
    if (!header || !payload || header.alg !== "EdDSA") return null;
    if (
      expectedType &&
      (typeof header.typ !== "string" ||
        normalizeType(header.typ) !== expectedType)
    ) {
      return null;
    }
    let signature: Uint8Array<ArrayBuffer>;
    try {
      signature = fromBase64Url(segments[2]!);
    } catch {
      return null;
    }
    const signed = new TextEncoder().encode(`${segments[0]}.${segments[1]}`);
    let valid = false;
    for (const key of await candidates(
      typeof header.kid === "string" ? header.kid : null,
    )) {
      if (await crypto.subtle.verify("Ed25519", key, signature, signed)) {
        valid = true;
        break;
      }
    }
    if (!valid) return null;
    if (payload.iss !== issuer) return null;
    const aud = Array.isArray(payload.aud)
      ? payload.aud
      : typeof payload.aud === "string"
        ? [payload.aud]
        : [];
    if (
      !aud.some((value) => typeof value === "string" && audiences.has(value))
    ) {
      return null;
    }
    const seconds = now() / 1000;
    const skew = clockSkewMs / 1000;
    if (typeof payload.exp !== "number" || payload.exp + skew <= seconds) {
      return null;
    }
    if (typeof payload.nbf === "number" && payload.nbf - skew > seconds) {
      return null;
    }
    if (typeof payload.sub !== "string" || payload.sub === "") return null;
    if (options.scopes?.length) {
      const granted = new Set(
        typeof payload.scope === "string" ? payload.scope.split(" ") : [],
      );
      if (!options.scopes.every((scope) => granted.has(scope))) return null;
    }
    return payload as TokenClaims;
  }

  async function verify(
    token: string,
    options: { scopes?: string[] } = {},
  ): Promise<TokenClaims | null> {
    const claims = await verifyUnproven(token, options);
    return claims?.cnf === undefined ? claims : null;
  }

  return {
    /**
     * The claims of a token the provider issued, or null. `scopes` names the
     * scopes the endpoint needs; a token missing any of them is null as well.
     */
    verify,

    /**
     * The claims of the token in a request's `Authorization` header, or null.
     * A token bound to a DPoP key counts only as `Authorization: DPoP` with a
     * proof from that key for this very request, seen for the first time; any
     * other counts only as `Bearer`. `url` is the URL the client called, for
     * a server that sees a rewritten one behind a proxy.
     */
    async verifyRequest(
      request: Request,
      options: { scopes?: string[]; url?: string } = {},
    ): Promise<TokenClaims | null> {
      const match = /^(Bearer|DPoP)\s+(\S+)$/i.exec(
        request.headers.get("authorization") ?? "",
      );
      if (!match) return null;
      const accessToken = match[2]!;
      if (match[1]!.toLowerCase() === "bearer") {
        return verify(accessToken, options);
      }
      const claims = await verifyUnproven(accessToken, options);
      const jkt = claims?.cnf?.jkt;
      const proof = request.headers.get("dpop");
      if (typeof jkt !== "string" || !proof) return null;
      const key = await dpopProofKey({
        proof,
        method: request.method,
        url: options.url ?? request.url,
        accessToken,
        jkt,
        now: now(),
        replay,
      });
      return key ? claims : null;
    },

    /**
     * `verify` that also answers a bound token without its proof, for a gate
     * in front of a handler that spends the proof with `verifyRequest`.
     */
    verifyUnproven,
  };
}

export type TokenVerifier = ReturnType<typeof createTokenVerifier>;
