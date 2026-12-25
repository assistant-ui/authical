import assert from "node:assert/strict";
import test from "node:test";
import { createDeviceLogin, isAccessDenied } from "../src/device.ts";
import {
  dpopKeyFromJwk,
  dpopProof,
  generateDpopKey,
  ProviderError,
  withDpop,
} from "../src/dpop.ts";
import { sha256Base64Url } from "../src/encoding.ts";
import { createLocalIssuer } from "../src/testing.ts";
import {
  createMemoryReplayStore,
  createTokenVerifier,
  dpopProofKey,
} from "../src/verify.ts";

const API = "https://api.test";
const URL_CALLED = `${API}/v1/things?page=2`;

async function setup() {
  const issuer = await createLocalIssuer();
  const key = await generateDpopKey();
  const config = {
    issuer: issuer.issuer,
    audience: API,
    type: "at+jwt",
    fetch: issuer.fetch,
  };
  const verifier = createTokenVerifier(config);
  const mint = (cnf?: object) =>
    issuer.mintAccessToken(
      { sub: "u", clientId: "app", scope: "things:read", ...(cnf && { cnf }) },
      { audience: API },
    );
  const call = (
    token: string,
    proof?: string,
    scheme = "DPoP",
    options: { scopes?: string[]; url?: string } = {},
    url = URL_CALLED,
  ) =>
    verifier.verifyRequest(
      new Request(url, {
        headers: {
          authorization: `${scheme} ${token}`,
          ...(proof ? { dpop: proof } : {}),
        },
      }),
      { scopes: ["things:read"], ...options },
    );
  return { issuer, key, config, verifier, mint, call };
}

test("a bound token verifies only with a proof from its key for this request, once", async () => {
  const { key, mint, call, config, verifier } = await setup();
  const token = await mint({ jkt: key.jkt });
  const proof = (method = "GET", url = URL_CALLED, ath: string | undefined = token) =>
    dpopProof(key, method, url, ath);

  const good = await proof();
  assert.equal((await call(token, good))?.sub, "u");
  assert.equal(await call(token, good), null, "a proof is good once");
  assert.equal(await verifier.verify(token), null, "verify sees no request");
  assert.equal((await verifier.verifyUnproven(token))?.sub, "u");
  assert.equal(await call(token), null, "no proof");
  assert.equal(await call(token, await proof(), "Bearer"), null, "as Bearer");
  assert.equal(await call(token, await proof("POST")), null, "another method");
  assert.equal(await call(token, await proof("GET", `${API}/v1/x`)), null, "another URL");
  assert.equal(await call(token, await dpopProof(key, "GET", URL_CALLED)), null, "no ath");
  assert.equal(await call(token, await proof("GET", URL_CALLED, "x")), null, "another ath");
  assert.equal(
    await call(token, `${await proof()}, ${await proof()}`),
    null,
    "two proofs",
  );
  assert.equal(
    await call(token, await proof(), "DPoP", { scopes: ["things:write"] }),
    null,
    "a missing scope",
  );
  const other = await generateDpopKey();
  assert.equal(
    await call(token, await dpopProof(other, "GET", URL_CALLED, token)),
    null,
    "another key",
  );
  const [head, body, signature] = (await proof()).split(".");
  const broken = (signature![0] === "A" ? "B" : "A") + signature!.slice(1);
  assert.equal(await call(token, `${head}.${body}.${broken}`), null, "a broken signature");

  assert.equal(
    (
      await call(
        token,
        await proof(),
        "DPoP",
        { url: URL_CALLED },
        "http://internal:8080/v1/things",
      )
    )?.sub,
    "u",
    "the URL the client called, behind a proxy",
  );
  const late = createTokenVerifier({ ...config, now: () => Date.now() + 61_000 });
  assert.equal(
    await late.verifyRequest(
      new Request(URL_CALLED, {
        headers: { authorization: `DPoP ${token}`, dpop: await proof() },
      }),
    ),
    null,
    "a proof older than a minute",
  );
});

test("an unbound token counts as Bearer and never as DPoP, and any other binding is refused", async () => {
  const { key, mint, call, verifier } = await setup();
  const bearer = await mint();
  assert.equal((await call(bearer, undefined, "Bearer"))?.sub, "u");
  assert.equal((await verifier.verify(bearer))?.sub, "u");
  assert.equal(
    await call(bearer, await dpopProof(key, "GET", URL_CALLED, bearer)),
    null,
  );
  assert.equal(await verifier.verifyRequest(new Request(URL_CALLED)), null);

  const certificate = await mint({ "x5t#S256": "thumbprint" });
  assert.equal(await verifier.verify(certificate), null);
  assert.equal(await call(certificate, undefined, "Bearer"), null);
  assert.equal(
    await call(certificate, await dpopProof(key, "GET", URL_CALLED, certificate)),
    null,
  );
});

test("an EdDSA proof verifies; malformed proofs and one carrying its private key do not", async () => {
  const { mint, call } = await setup();
  const pair = (await crypto.subtle.generateKey({ name: "Ed25519" }, true, [
    "sign",
    "verify",
  ])) as CryptoKeyPair;
  const { kty, crv, x } = await crypto.subtle.exportKey("jwk", pair.publicKey);
  const token = await mint({
    jkt: await sha256Base64Url(JSON.stringify({ crv, kty, x })),
  });
  const encode = (value: object) =>
    Buffer.from(JSON.stringify(value)).toString("base64url");
  const sign = async (
    jwk: object,
    claims: Record<string, unknown> = {},
    head: Record<string, unknown> = {},
  ) => {
    const input = `${encode({ typ: "dpop+jwt", alg: "EdDSA", jwk, ...head })}.${encode({
      jti: crypto.randomUUID(),
      htm: "GET",
      htu: `${API}/v1/things`,
      iat: Math.floor(Date.now() / 1000),
      ath: await sha256Base64Url(token),
      ...claims,
    })}`;
    const signature = await crypto.subtle.sign(
      { name: "Ed25519" },
      pair.privateKey,
      new TextEncoder().encode(input),
    );
    return `${input}.${Buffer.from(signature).toString("base64url")}`;
  };
  const jwk = { kty, crv, x };

  assert.equal((await call(token, await sign(jwk)))?.sub, "u");
  for (const proof of [
    "a.b",
    "!.!.!",
    `${encode([])}.${encode({})}.AA`,
    await sign({ ...jwk, d: "AA" }),
    await sign({ kty: "EC", crv: "P-256", x }, {}, { alg: "ES256" }),
    await sign(jwk, {}, { alg: "RS256" }),
    await sign(jwk, {}, { typ: "jwt" }),
    await sign(jwk, { htu: "not a url" }),
    await sign(jwk, { htu: undefined }),
    await sign(jwk, { iat: "now" }),
    await sign(jwk, { jti: "short" }),
  ]) {
    assert.equal(await call(token, proof), null, proof.slice(0, 40));
  }
});

test("dpopProofKey answers the key a token request's proof is signed with", async () => {
  const key = await generateDpopKey();
  const replay = createMemoryReplayStore();
  const url = "https://provider.test/api/auth/oauth2/token";
  const check = (proof: string, extra: { accessToken?: string } = {}) =>
    dpopProofKey({ proof, method: "post", url, now: Date.now(), replay, ...extra });

  const proof = await dpopProof(key, "POST", url);
  assert.equal(await check(proof), key.jkt);
  assert.equal(await check(proof), null, "a proof is good once");
  assert.equal(
    await check(await dpopProof(key, "POST", url, "a-token")),
    null,
    "an ath where no token is sent",
  );
  assert.equal(
    await check(await dpopProof(key, "POST", url), { accessToken: "a-token" }),
    null,
    "no ath with a token",
  );
});

test("the memory store holds an id until it expires and refuses new ones when full", () => {
  let now = 1000;
  const store = createMemoryReplayStore(2, () => now);
  assert.equal(store.use("a", 5000), true);
  assert.equal(store.use("a", 5000), false);
  assert.equal(store.use("b", 2000), true);
  assert.equal(store.use("c", 5000), false, "full of live ids");
  now = 2000;
  assert.equal(store.use("c", 5000), true, "the expired id made room");
});

test("a stored key signs the same proofs, and anything else is not a key", async () => {
  const key = await generateDpopKey();
  const restored = await dpopKeyFromJwk(JSON.parse(JSON.stringify(key.jwk)));
  assert.equal(restored?.jkt, key.jkt);
  for (const jwk of [null, "x", {}, { ...key.jwk, d: undefined }, { ...key.jwk, x: "AA" }]) {
    assert.equal(await dpopKeyFromJwk(jwk), null);
  }
});

test("a device login through withDpop gets tokens bound to its key and refreshes with it", async () => {
  const issuer = await createLocalIssuer();
  const key = await generateDpopKey();
  const config = {
    issuer: issuer.issuer,
    clientId: "cli",
    audience: API,
    sleep: async () => {},
  };
  const login = createDeviceLogin({ ...config, fetch: withDpop(issuer.fetch, key) });
  const authorization = await login.start();
  issuer.approveDevice({ sub: "u" });
  const credentials = await login.wait(authorization);
  assert.equal(credentials.user.id, "u");

  const verifier = createTokenVerifier({
    issuer: issuer.issuer,
    audience: API,
    fetch: issuer.fetch,
  });
  const claims = await verifier.verifyUnproven(credentials.tokens.accessToken);
  assert.equal(claims?.cnf?.jkt, key.jkt);

  await assert.rejects(
    createDeviceLogin({ ...config, fetch: issuer.fetch }).refresh(credentials),
    (error: unknown) => /invalid_dpop_proof/.test(String(error)) && !isAccessDenied(error),
  );
  const refreshed = await login.refresh(credentials);
  assert.notEqual(refreshed.tokens.refreshToken, credentials.tokens.refreshToken);
});

test("withDpop rejects tokens the provider did not bind, which does not read as a refusal", async () => {
  const key = await generateDpopKey();
  const login = createDeviceLogin({
    issuer: "https://provider.test",
    clientId: "cli",
    fetch: withDpop(
      async () => Response.json({ access_token: "at", token_type: "Bearer" }),
      key,
    ),
  });
  await assert.rejects(
    login.refresh({
      user: { id: "u", email: "", name: "", image: null },
      tokens: { accessToken: "a", refreshToken: "r", idToken: null, accessTokenExpiresAt: 0 },
    }),
    (error: unknown) =>
      error instanceof ProviderError &&
      /token_type "Bearer"/.test(error.message) &&
      !isAccessDenied(error),
  );
});

test("withDpop signs on the clock it is given", async () => {
  const now = () => Date.now() + 3_600_000;
  const issuer = await createLocalIssuer({ now });
  const key = await generateDpopKey();
  const login = createDeviceLogin({
    issuer: issuer.issuer,
    clientId: "cli",
    now,
    sleep: async () => {},
    fetch: withDpop(issuer.fetch, key, now),
  });
  const authorization = await login.start();
  issuer.approveDevice({ sub: "u" });
  assert.equal((await login.wait(authorization)).user.id, "u");
});

test("withDpop never quotes a token_type it does not know", async () => {
  const send = withDpop(
    async () => Response.json({ token_type: { refresh_token: "leaked" } }),
    await generateDpopKey(),
  );
  await assert.rejects(
    send("https://provider.test/api/auth/oauth2/token", { method: "POST" }),
    (error: Error) => /another token_type/.test(error.message) && !/leaked/.test(error.message),
  );
});
