import { encodeSegment, randomToken, sha256Base64Url, toBase64Url } from "./encoding.ts";
import { ProviderError } from "./errors.ts";

export { ProviderError } from "./errors.ts";

const ES256 = { name: "ECDSA", namedCurve: "P-256" } as const;

/** A P-256 key that signs DPoP proofs (RFC 9449). */
export type DpopKey = {
  /** The private JWK, to store; `dpopKeyFromJwk` reads it back. */
  jwk: JsonWebKey;
  privateKey: CryptoKey;
  publicJwk: { kty: "EC"; crv: "P-256"; x: string; y: string };
  /** The RFC 7638 thumbprint the provider binds tokens to (`cnf.jkt`). */
  jkt: string;
};

/** The key a stored private JWK describes, or null when it is not one. */
export async function dpopKeyFromJwk(jwk: unknown): Promise<DpopKey | null> {
  if (typeof jwk !== "object" || jwk === null) return null;
  const { kty, crv, x, y, d } = jwk as Record<string, unknown>;
  if (
    kty !== "EC" ||
    crv !== "P-256" ||
    typeof x !== "string" ||
    typeof y !== "string" ||
    typeof d !== "string"
  ) {
    return null;
  }
  let privateKey: CryptoKey;
  try {
    privateKey = await crypto.subtle.importKey(
      "jwk",
      { kty, crv, x, y, d },
      ES256,
      false,
      ["sign"],
    );
  } catch {
    return null;
  }
  return {
    jwk: { kty, crv, x, y, d },
    privateKey,
    publicJwk: { kty, crv, x, y },
    jkt: await sha256Base64Url(JSON.stringify({ crv, kty, x, y })),
  };
}

export async function generateDpopKey(): Promise<DpopKey> {
  const pair = (await crypto.subtle.generateKey(ES256, true, [
    "sign",
    "verify",
  ])) as CryptoKeyPair;
  return (await dpopKeyFromJwk(
    await crypto.subtle.exportKey("jwk", pair.privateKey),
  ))!;
}

/**
 * A proof for one request to `url`, good once and for about a minute. A
 * request that carries an access token passes it, and the proof names its
 * hash (`ath`).
 */
export async function dpopProof(
  key: DpopKey,
  method: string,
  url: string,
  accessToken?: string,
  now: () => number = Date.now,
): Promise<string> {
  const target = new URL(url);
  const input = `${encodeSegment({
    typ: "dpop+jwt",
    alg: "ES256",
    jwk: key.publicJwk,
  })}.${encodeSegment({
    jti: randomToken(16),
    htm: method.toUpperCase(),
    htu: `${target.origin}${target.pathname}`,
    iat: Math.floor(now() / 1000),
    ...(accessToken === undefined
      ? {}
      : { ath: await sha256Base64Url(accessToken) }),
  })}`;
  const signature = await crypto.subtle.sign(
    { name: "ECDSA", hash: "SHA-256" },
    key.privateKey,
    new TextEncoder().encode(input),
  );
  return `${input}.${toBase64Url(new Uint8Array(signature))}`;
}

/**
 * A `fetch` that signs a proof for every request and presents a bearer
 * access token as `DPoP` with the proof's `ath`; pass it as the `fetch` of a
 * device login or a token request. A token response the provider did not
 * bind to the key rejects, so a login never quietly becomes a bearer one.
 */
export function withDpop(
  fetchImpl: typeof fetch,
  key: DpopKey,
  now: () => number = Date.now,
): typeof fetch {
  return (async (target: RequestInfo | URL, init?: RequestInit) => {
    const request = target instanceof Request ? target : null;
    const url = request ? request.url : String(target);
    const method = init?.method ?? request?.method ?? "GET";
    const headers = new Headers(init?.headers ?? request?.headers);
    const accessToken = /^Bearer\s+(\S+)$/i.exec(
      headers.get("authorization") ?? "",
    )?.[1];
    if (accessToken) headers.set("authorization", `DPoP ${accessToken}`);
    headers.set("dpop", await dpopProof(key, method, url, accessToken, now));
    const response = await fetchImpl(target, { ...init, headers });
    if (response.ok && new URL(url).pathname.endsWith("/oauth2/token")) {
      const body = (await response
        .clone()
        .json()
        .catch(() => null)) as { token_type?: unknown } | null;
      const type = body?.token_type;
      if (typeof type !== "string" || type.toLowerCase() !== "dpop") {
        const answered =
          typeof type === "string" && type.toLowerCase() === "bearer"
            ? 'token_type "Bearer"'
            : "another token_type";
        throw new ProviderError(
          `The provider answered ${answered} instead of "DPoP", so the tokens are not bound to the key. Check that it supports DPoP and that any server in between passes the \`DPoP\` header on.`,
          response.status,
        );
      }
    }
    return response;
  }) as typeof fetch;
}
