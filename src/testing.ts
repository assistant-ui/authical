import {
  decodeSegment,
  encodeSegment,
  fromBase64Url,
  randomToken,
  sha256Base64Url,
  toBase64Url,
} from "./encoding.ts";
import { createMemoryReplayStore, dpopProofKey } from "./proof.ts";

export type LocalIssuerOptions = {
  issuer?: string;
  now?: () => number;
  /** Access token lifetime in seconds; ten minutes by default. */
  accessTokenSeconds?: number;
  /** The audience of a token whose request named no `resource`; `<issuer>/api/auth` by default. */
  audience?: (clientId: string) => string;
};

type Grant = {
  clientId: string;
  sub: string;
  claims: Record<string, unknown>;
  scope: string;
  resource: string | undefined;
};

type PendingCode = Grant & {
  redirectUri: string;
  codeChallenge: string;
  nonce: string | null;
};

type StoredRefresh = Grant & {
  revoked: boolean;
  replacedBy: string | null;
  /** The DPoP key thumbprint the token is bound to. */
  jkt: string | null;
};

/**
 * A Better Auth OAuth provider's stand-in for tests: a real Ed25519 key set,
 * RFC 9068 access tokens (`typ: at+jwt`), and a token endpoint that redeems
 * authorization codes (PKCE checked) and approved device codes, rotates
 * refresh tokens, refuses a rotated one, and answers the revocation of a spent
 * one as Better Auth does, by revoking all the person has with that client. A token request with a DPoP proof
 * gets tokens bound to its key: their refresh needs a proof from that key,
 * and userinfo needs `Authorization: DPoP` with one. Pass `issuer.fetch` as
 * the `fetch` of the code under test.
 */
export async function createLocalIssuer(options: LocalIssuerOptions = {}) {
  const issuer = new URL(options.issuer ?? "https://provider.test").origin;
  const apiBase = `${issuer}/api/auth`;
  const now = options.now ?? Date.now;
  const audienceFor = options.audience ?? (() => apiBase);
  const lifetime = options.accessTokenSeconds ?? 600;
  const keyPair = (await crypto.subtle.generateKey({ name: "Ed25519" }, true, [
    "sign",
    "verify",
  ])) as CryptoKeyPair;
  const publicJwk = await crypto.subtle.exportKey("jwk", keyPair.publicKey);
  const kid = "local-issuer-key";
  const jwks = {
    keys: [
      {
        kty: "OKP",
        crv: "Ed25519",
        x: publicJwk.x,
        kid,
        alg: "EdDSA",
        use: "sig",
      },
    ],
  };
  const codes = new Map<string, PendingCode>();
  const refreshTokens = new Map<string, StoredRefresh>();
  /** Device codes the person has approved (`approveDevice`), by device code. */
  const devices = new Map<string, Grant | null>();
  const profiles = new Map<string, { email: string; name: string }>();
  const requests: {
    path: string;
    body: Record<string, string>;
    authorization: string | null;
    dpop: string | null;
  }[] = [];
  const replay = createMemoryReplayStore(undefined, now);
  let lastDevice: {
    deviceCode: string;
    clientId: string;
    scope: string;
    resource: string | undefined;
  } | null = null;
  /** Answers the next token requests with this status and error instead. */
  let failNext: { status: number; error: string; times: number } | null = null;

  async function sign(header: object, payload: object): Promise<string> {
    const input = `${encodeSegment(header)}.${encodeSegment(payload)}`;
    const signature = await crypto.subtle.sign(
      { name: "Ed25519" },
      keyPair.privateKey,
      new TextEncoder().encode(input),
    );
    return `${input}.${toBase64Url(new Uint8Array(signature))}`;
  }

  /** The claims of a token this issuer signed that has not expired, or null. */
  async function claimsOf(
    token: string,
  ): Promise<{ sub: string; cnf?: { jkt?: string } } | null> {
    const [header, payload, signature, ...rest] = token.split(".");
    if (!header || !payload || !signature || rest.length > 0) return null;
    const claims = decodeSegment(payload);
    try {
      const valid = await crypto.subtle.verify(
        { name: "Ed25519" },
        keyPair.publicKey,
        fromBase64Url(signature),
        new TextEncoder().encode(`${header}.${payload}`),
      );
      if (!valid) return null;
    } catch {
      return null;
    }
    return typeof claims?.sub === "string" &&
      typeof claims.exp === "number" &&
      claims.exp * 1000 > now()
      ? (claims as { sub: string; cnf?: { jkt?: string } })
      : null;
  }

  /** An access token as the provider would issue it; override any claim. */
  async function mintAccessToken(
    claims: { sub: string; clientId: string } & Record<string, unknown>,
    mintOptions: {
      typ?: string;
      expiresIn?: number;
      audience?: string | string[];
    } = {},
  ): Promise<string> {
    const { sub, clientId, ...extra } = claims;
    const iat = Math.floor(now() / 1000);
    return sign(
      { alg: "EdDSA", kid, typ: mintOptions.typ ?? "at+jwt" },
      {
        iss: apiBase,
        sub,
        aud: mintOptions.audience ?? audienceFor(clientId),
        azp: clientId,
        client_id: clientId,
        scope: "openid profile email offline_access",
        iat,
        exp: iat + (mintOptions.expiresIn ?? lifetime),
        jti: randomToken(12),
        ...extra,
      },
    );
  }

  async function mintIdToken(claims: {
    sub: string;
    clientId: string;
    nonce?: string | null;
  }): Promise<string> {
    const iat = Math.floor(now() / 1000);
    return sign(
      { alg: "EdDSA", kid, typ: "JWT" },
      {
        iss: apiBase,
        sub: claims.sub,
        aud: claims.clientId,
        iat,
        exp: iat + 3600,
        ...(claims.nonce ? { nonce: claims.nonce } : {}),
      },
    );
  }

  /** What the authorize endpoint does once the person has signed in. */
  function authorize(
    authorizeUrl: string,
    person: { sub: string; claims?: Record<string, unknown> },
  ): string {
    const url = new URL(authorizeUrl);
    const code = randomToken(16);
    codes.set(code, {
      clientId: url.searchParams.get("client_id")!,
      sub: person.sub,
      claims: person.claims ?? {},
      scope: url.searchParams.get("scope") ?? "",
      resource: url.searchParams.get("resource") ?? undefined,
      redirectUri: url.searchParams.get("redirect_uri")!,
      codeChallenge: url.searchParams.get("code_challenge")!,
      nonce: url.searchParams.get("nonce"),
    });
    const callback = new URL(url.searchParams.get("redirect_uri")!);
    callback.searchParams.set("code", code);
    callback.searchParams.set("state", url.searchParams.get("state")!);
    callback.searchParams.set("iss", apiBase);
    return callback.toString();
  }

  /**
   * The thumbprint of the key that signed the request's DPoP proof; null
   * without one, and `false` for a proof that does not hold.
   */
  async function proofKey(
    request: Request,
    accessToken?: string,
  ): Promise<string | null | false> {
    const proof = request.headers.get("dpop");
    if (!proof) return null;
    const key = await dpopProofKey({
      proof,
      method: request.method,
      url: request.url,
      accessToken,
      now: now(),
      replay,
    });
    return key ?? false;
  }

  async function tokenSet(
    grant: Grant,
    withIdToken: string | null | false,
    jkt: string | null,
  ) {
    const refreshToken = randomToken(24);
    refreshTokens.set(refreshToken, {
      ...grant,
      revoked: false,
      replacedBy: null,
      jkt,
    });
    return {
      access_token: await mintAccessToken(
        {
          sub: grant.sub,
          clientId: grant.clientId,
          scope: grant.scope,
          ...grant.claims,
          ...(jkt ? { cnf: { jkt } } : {}),
        },
        { audience: grant.resource },
      ),
      refresh_token: refreshToken,
      token_type: jkt ? "DPoP" : "Bearer",
      expires_in: lifetime,
      ...(withIdToken !== false
        ? {
            id_token: await mintIdToken({
              sub: grant.sub,
              clientId: grant.clientId,
              nonce: withIdToken,
            }),
          }
        : {}),
    };
  }

  function oauthError(status: number, error: string) {
    return Response.json({ error, error_description: error }, { status });
  }

  async function token(
    body: Record<string, string>,
    request: Request,
  ): Promise<Response> {
    if (failNext) {
      const { status, error } = failNext;
      failNext =
        failNext.times > 1 ? { ...failNext, times: failNext.times - 1 } : null;
      return oauthError(status, error);
    }
    const jkt = await proofKey(request);
    if (body.grant_type === "authorization_code") {
      const pending = codes.get(body.code ?? "");
      codes.delete(body.code ?? "");
      if (!pending || pending.clientId !== body.client_id) {
        return oauthError(400, "invalid_grant");
      }
      if (
        pending.redirectUri !== body.redirect_uri ||
        (await sha256Base64Url(body.code_verifier ?? "")) !==
          pending.codeChallenge
      ) {
        return oauthError(400, "invalid_grant");
      }
      if (jkt === false) return oauthError(400, "invalid_dpop_proof");
      return Response.json(await tokenSet(pending, pending.nonce, jkt));
    }
    if (body.grant_type === "refresh_token") {
      const stored = refreshTokens.get(body.refresh_token ?? "");
      if (!stored || stored.clientId !== body.client_id || stored.revoked) {
        return oauthError(400, "invalid_grant");
      }
      if (jkt === false || (stored.jkt && jkt !== stored.jkt)) {
        return oauthError(400, "invalid_dpop_proof");
      }
      stored.revoked = true;
      const next = await tokenSet(stored, false, jkt);
      stored.replacedBy = next.refresh_token;
      return Response.json(next);
    }
    if (body.grant_type === "urn:ietf:params:oauth:grant-type:device_code") {
      if (!devices.has(body.device_code ?? ""))
        return oauthError(400, "expired_token");
      const approved = devices.get(body.device_code!);
      if (!approved) return oauthError(400, "authorization_pending");
      if (approved.clientId !== body.client_id) {
        return oauthError(400, "invalid_grant");
      }
      if (jkt === false) return oauthError(400, "invalid_dpop_proof");
      devices.delete(body.device_code!);
      return Response.json(await tokenSet(approved, false, jkt));
    }
    return oauthError(400, "unsupported_grant_type");
  }

  const fetchImpl = (async (input: RequestInfo | URL, init?: RequestInit) => {
    const request = new Request(input, init);
    const url = new URL(request.url);
    const body =
      request.method === "POST"
        ? Object.fromEntries(new URLSearchParams(await request.text()))
        : {};
    requests.push({
      path: url.pathname,
      body,
      authorization: request.headers.get("authorization"),
      dpop: request.headers.get("dpop"),
    });
    if (url.origin !== issuer)
      return new Response("unknown host", { status: 502 });
    if (url.pathname === "/api/auth/jwks") return Response.json(jwks);
    if (url.pathname === "/api/auth/oauth2/token") return token(body, request);
    if (url.pathname === "/api/auth/device/code") {
      const deviceCode = randomToken(16);
      devices.set(deviceCode, null);
      lastDevice = {
        deviceCode,
        clientId: body.client_id!,
        scope: body.scope ?? "",
        resource: body.resource,
      };
      return Response.json({
        device_code: deviceCode,
        user_code: "ABCD-EFGH",
        verification_uri: `${issuer}/device`,
        verification_uri_complete: `${issuer}/device?user_code=ABCD-EFGH`,
        expires_in: 600,
        interval: 0,
      });
    }
    if (url.pathname === "/api/auth/oauth2/userinfo") {
      const [, scheme = "", token = ""] =
        /^(\S+)\s+(\S+)$/.exec(request.headers.get("authorization") ?? "") ??
        [];
      const payload = await claimsOf(token);
      const bound = payload?.cnf?.jkt;
      if (
        !payload ||
        (bound
          ? scheme.toLowerCase() !== "dpop" ||
            (await proofKey(request, token)) !== bound
          : scheme.toLowerCase() !== "bearer")
      ) {
        return oauthError(401, "invalid_token");
      }
      const profile = profiles.get(payload.sub) ?? {
        email: `${payload.sub}@test`,
        name: payload.sub,
      };
      return Response.json({ sub: payload.sub, ...profile, picture: null });
    }
    if (url.pathname === "/api/auth/oauth2/revoke") {
      const stored = refreshTokens.get(body.token ?? "");
      if (stored?.revoked) {
        for (const other of refreshTokens.values()) {
          if (other.clientId === stored.clientId && other.sub === stored.sub) {
            other.revoked = true;
          }
        }
      }
      if (stored) stored.revoked = true;
      return new Response(null, { status: 200 });
    }
    return new Response("not found", { status: 404 });
  }) as typeof fetch;

  return {
    issuer,
    apiBase,
    jwks,
    fetch: fetchImpl,
    requests,
    mintAccessToken,
    mintIdToken,
    authorize,
    /** What the person does on the device page: approves the last code. */
    approveDevice(person: { sub: string; email?: string; name?: string }) {
      if (!lastDevice) throw new Error("no device code was requested");
      profiles.set(person.sub, {
        email: person.email ?? `${person.sub}@test`,
        name: person.name ?? person.sub,
      });
      devices.set(lastDevice.deviceCode, {
        clientId: lastDevice.clientId,
        sub: person.sub,
        claims: {},
        scope: lastDevice.scope,
        resource: lastDevice.resource,
      });
    },
    isRevoked: (refreshToken: string) =>
      refreshTokens.get(refreshToken)?.revoked ?? true,
    failNextTokenRequest(status: number, error: string, times = 1) {
      failNext = { status, error, times };
    },
  };
}

export type LocalIssuer = Awaited<ReturnType<typeof createLocalIssuer>>;
