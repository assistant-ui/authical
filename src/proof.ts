import { decodeSegment, fromBase64Url, sha256Base64Url } from "./encoding.ts";

/** How far a proof's `iat` may be from this server's clock, either way. */
const PROOF_WINDOW_SECONDS = 60;

/**
 * Remembers the proofs a server has seen, so one is good for a single
 * request. `use` answers false for an id it already holds and otherwise
 * holds it until `expiresAt` (milliseconds since the epoch).
 */
export type DpopReplayStore = {
  use(id: string, expiresAt: number): boolean | Promise<boolean>;
};

/**
 * A store in this process's memory. It forgets an id once its proof is too
 * old to pass anyway, and when full refuses new proofs rather than forget
 * one that could still be replayed.
 */
export function createMemoryReplayStore(
  limit = 100_000,
  now: () => number = Date.now,
): DpopReplayStore {
  const seen = new Map<string, number>();
  return {
    use(id, expiresAt) {
      const at = now();
      if (seen.size >= limit) {
        for (const [key, expiry] of seen) if (expiry <= at) seen.delete(key);
      }
      const held = seen.get(id);
      if (held !== undefined && held > at) return false;
      if (seen.size >= limit) return false;
      seen.set(id, expiresAt);
      return true;
    },
  };
}

type ProofKey = {
  /** The members of the RFC 7638 thumbprint, in its order. */
  thumbprint: Record<string, string>;
  algorithm: EcKeyImportParams | AlgorithmIdentifier;
  verify: EcdsaParams | AlgorithmIdentifier;
};

function proofKey(alg: unknown, jwk: unknown): ProofKey | null {
  if (typeof jwk !== "object" || jwk === null) return null;
  const { kty, crv, x, y } = jwk as Record<string, unknown>;
  // A proof carrying its private key proves nothing.
  if ("d" in jwk || typeof x !== "string") return null;
  if (alg === "ES256" && kty === "EC" && crv === "P-256") {
    if (typeof y !== "string") return null;
    return {
      thumbprint: { crv, kty, x, y },
      algorithm: { name: "ECDSA", namedCurve: "P-256" } as EcKeyImportParams,
      verify: { name: "ECDSA", hash: "SHA-256" } as EcdsaParams,
    };
  }
  if (alg === "EdDSA" && kty === "OKP" && crv === "Ed25519") {
    return {
      thumbprint: { crv, kty, x },
      algorithm: { name: "Ed25519" },
      verify: { name: "Ed25519" },
    };
  }
  return null;
}

/**
 * Checks a DPoP proof (RFC 9449, section 4.3) for one request and answers the
 * thumbprint (`jkt`) of the key that signed it, or null: an ES256 or EdDSA
 * `dpop+jwt` signed by the key in its own header, `htm` and `htu` naming this
 * request's method and URL without query or fragment, `iat` within a minute
 * of `now`, and a `jti` not seen before. With `accessToken`, `ath` must be
 * its hash; without one the proof must carry none. With `jkt`, the key must
 * be that one.
 */
export async function dpopProofKey(input: {
  proof: string;
  method: string;
  url: string;
  accessToken?: string;
  jkt?: string;
  now: number;
  replay: DpopReplayStore;
}): Promise<string | null> {
  const [header, payload, signature, ...rest] = input.proof.split(".");
  if (!header || !payload || !signature || rest.length > 0) return null;
  const head = decodeSegment(header);
  const claims = decodeSegment(payload);
  if (!head || !claims || head.typ !== "dpop+jwt") return null;
  const key = proofKey(head.alg, head.jwk);
  if (!key) return null;
  if (
    typeof claims.htu !== "string" ||
    typeof claims.iat !== "number" ||
    typeof claims.jti !== "string" ||
    claims.jti.length < 8 ||
    claims.jti.length > 256 ||
    claims.htm !== input.method.toUpperCase() ||
    Math.abs(input.now / 1000 - claims.iat) > PROOF_WINDOW_SECONDS
  ) {
    return null;
  }
  let target: URL;
  let claimed: URL;
  try {
    target = new URL(input.url);
    claimed = new URL(claims.htu);
  } catch {
    return null;
  }
  if (
    claimed.origin !== target.origin ||
    claimed.pathname !== target.pathname
  ) {
    return null;
  }
  const ath =
    input.accessToken === undefined
      ? undefined
      : await sha256Base64Url(input.accessToken);
  if (claims.ath !== ath) return null;
  const jkt = await sha256Base64Url(JSON.stringify(key.thumbprint));
  if (input.jkt !== undefined && jkt !== input.jkt) return null;

  try {
    const valid = await crypto.subtle.verify(
      key.verify,
      await crypto.subtle.importKey(
        "jwk",
        key.thumbprint as JsonWebKey,
        key.algorithm,
        false,
        ["verify"],
      ),
      fromBase64Url(signature),
      new TextEncoder().encode(`${header}.${payload}`),
    );
    if (!valid) return null;
  } catch {
    return null;
  }
  // Only a proof that verified takes a place in the store, keyed with the
  // key so one client cannot spend another's ids.
  const unseen = await input.replay.use(
    `${jkt}:${claims.jti}`,
    (claims.iat + 2 * PROOF_WINDOW_SECONDS) * 1000,
  );
  return unseen ? jkt : null;
}
