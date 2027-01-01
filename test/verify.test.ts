import assert from "node:assert/strict";
import test from "node:test";
import { createTokenVerifier, ProviderError } from "../src/verify.ts";
import { createProviderStub, TEST_NOW, toBase64Url } from "./helpers.ts";

const AUDIENCE = "https://accounts.test/api/auth";

async function keyPair(kid: string) {
  const pair = (await crypto.subtle.generateKey({ name: "Ed25519" }, true, [
    "sign",
    "verify",
  ])) as CryptoKeyPair;
  const exported = await crypto.subtle.exportKey("jwk", pair.publicKey);
  return {
    privateKey: pair.privateKey,
    jwk: {
      kid,
      kty: exported.kty,
      crv: exported.crv,
      x: exported.x,
      alg: "EdDSA",
    },
  };
}

function encode(value: unknown): string {
  return toBase64Url(new TextEncoder().encode(JSON.stringify(value)));
}

async function sign(
  privateKey: CryptoKey,
  header: Record<string, unknown>,
  payload: Record<string, unknown>,
): Promise<string> {
  const signed = `${encode(header)}.${encode(payload)}`;
  const signature = await crypto.subtle.sign(
    "Ed25519",
    privateKey,
    new TextEncoder().encode(signed),
  );
  return `${signed}.${toBase64Url(new Uint8Array(signature))}`;
}

function claims(overrides: Record<string, unknown> = {}) {
  return {
    iss: AUDIENCE,
    sub: "user_1",
    aud: AUDIENCE,
    exp: Math.floor(TEST_NOW / 1000) + 3600,
    iat: Math.floor(TEST_NOW / 1000),
    scope: "openid profile email",
    client_id: "test-client",
    ...overrides,
  };
}

async function setup(audience: string | string[] = AUDIENCE) {
  const harness = createProviderStub();
  const key = await keyPair("k1");
  const verifier = createTokenVerifier({
    issuer: "https://accounts.test",
    audience,
    fetch: harness.fetch,
    now: harness.now,
  });
  harness.responses.push({ body: { keys: [key.jwk] } });
  return { ...harness, key, verifier };
}

test("a token the provider signed verifies against its key set, fetched once", async () => {
  const { key, verifier, requests } = await setup();
  const token = await sign(
    key.privateKey,
    { alg: "EdDSA", kid: "k1" },
    claims(),
  );

  const first = await verifier.verify(token);
  const second = await verifier.verify(token);

  assert.equal(first?.sub, "user_1");
  assert.equal(first?.client_id, "test-client");
  assert.equal(second?.sub, "user_1");
  assert.equal(requests.length, 1);
  assert.equal(requests[0]?.url, "https://accounts.test/api/auth/jwks");
});

test("a key set read that never settles does not hold up the next verify", async () => {
  const harness = createProviderStub();
  const key = await keyPair("k1");
  let reads = 0;
  // On Cloudflare Workers, the I/O of a request that is cancelled never
  // settles: the first read stands for that request, left behind.
  const fetch: typeof globalThis.fetch = (input, init) =>
    ++reads === 1 ? new Promise<Response>(() => {}) : harness.fetch(input, init);
  const verifier = createTokenVerifier({
    issuer: "https://accounts.test",
    audience: AUDIENCE,
    fetch,
    now: harness.now,
  });
  const token = await sign(
    key.privateKey,
    { alg: "EdDSA", kid: "k1" },
    claims(),
  );

  void verifier.verify(token);
  harness.responses.push({ body: { keys: [key.jwk] } });
  let timer: ReturnType<typeof setTimeout> | undefined;
  const second = await Promise.race([
    verifier.verify(token),
    new Promise<"hung">((resolve) => {
      timer = setTimeout(() => resolve("hung"), 1000);
    }),
  ]);
  clearTimeout(timer);

  assert.notEqual(second, "hung", "the second verify waited on the first read");
  assert.equal(second?.sub, "user_1");
  assert.equal(reads, 2);
});

test("a key id the cache does not hold reads the key set again", async () => {
  const { key, verifier, requests, responses } = await setup();
  const rotated = await keyPair("k2");
  responses.push({ body: { keys: [key.jwk, rotated.jwk] } });
  const token = await sign(
    rotated.privateKey,
    { alg: "EdDSA", kid: "k2" },
    claims(),
  );

  assert.equal((await verifier.verify(token))?.sub, "user_1");
  assert.equal(requests.length, 2);
});

test("a forged, foreign, expired or premature token answers null", async () => {
  const { key, verifier } = await setup();
  const other = await keyPair("k1");
  const cases = [
    await sign(other.privateKey, { alg: "EdDSA", kid: "k1" }, claims()),
    await sign(key.privateKey, { alg: "RS256", kid: "k1" }, claims()),
    await sign(
      key.privateKey,
      { alg: "EdDSA", kid: "k1" },
      claims({ iss: "https://other.test/api/auth" }),
    ),
    await sign(
      key.privateKey,
      { alg: "EdDSA", kid: "k1" },
      claims({ aud: "someone-else" }),
    ),
    await sign(
      key.privateKey,
      { alg: "EdDSA", kid: "k1" },
      claims({ exp: Math.floor(TEST_NOW / 1000) - 60 }),
    ),
    await sign(
      key.privateKey,
      { alg: "EdDSA", kid: "k1" },
      claims({ nbf: Math.floor(TEST_NOW / 1000) + 600 }),
    ),
    await sign(
      key.privateKey,
      { alg: "EdDSA", kid: "k1" },
      claims({ sub: "" }),
    ),
    await sign(
      key.privateKey,
      { alg: "EdDSA", kid: "k1" },
      claims({ exp: "soon" }),
    ),
    "not.a.jwt.at.all",
    "garbage",
  ];
  for (const token of cases) {
    assert.equal(await verifier.verify(token), null, token.slice(0, 40));
  }
});

test("an audience list and an aud array match on any common entry", async () => {
  const { key, verifier } = await setup([AUDIENCE, "test-client"]);
  const idToken = await sign(
    key.privateKey,
    { alg: "EdDSA", kid: "k1" },
    claims({ aud: "test-client" }),
  );
  const listed = await sign(
    key.privateKey,
    { alg: "EdDSA", kid: "k1" },
    claims({ aud: ["other", AUDIENCE] }),
  );

  assert.equal((await verifier.verify(idToken))?.aud, "test-client");
  assert.deepEqual((await verifier.verify(listed))?.aud, ["other", AUDIENCE]);
});

test("a token inside the clock skew still verifies", async () => {
  const { key, verifier } = await setup();
  const token = await sign(
    key.privateKey,
    { alg: "EdDSA", kid: "k1" },
    claims({
      exp: Math.floor(TEST_NOW / 1000) - 10,
      nbf: Math.floor(TEST_NOW / 1000) + 10,
    }),
  );

  assert.equal((await verifier.verify(token))?.sub, "user_1");
});

test("a token without a key id is checked against every key", async () => {
  const { key, verifier } = await setup();
  const token = await sign(key.privateKey, { alg: "EdDSA" }, claims());

  assert.equal((await verifier.verify(token))?.sub, "user_1");
});

test("a key set that cannot be read throws unless a cached one exists", async () => {
  const harness = createProviderStub();
  const key = await keyPair("k1");
  const verifier = createTokenVerifier({
    issuer: "https://accounts.test",
    audience: AUDIENCE,
    keysMaxAgeMs: 1000,
    fetch: harness.fetch,
    now: harness.now,
  });
  const token = await sign(
    key.privateKey,
    { alg: "EdDSA", kid: "k1" },
    claims(),
  );

  harness.responses.push({ status: 503, body: {} });
  await assert.rejects(
    verifier.verify(token),
    (error: unknown) =>
      error instanceof ProviderError && error.status === 503,
  );

  harness.setNow(TEST_NOW + 30_000);
  harness.responses.push({ body: { keys: [key.jwk] } });
  assert.equal((await verifier.verify(token))?.sub, "user_1");

  harness.setNow(TEST_NOW + 32_000);
  harness.responses.push({ status: 503, body: {} });
  assert.equal((await verifier.verify(token))?.sub, "user_1");
  assert.equal(harness.requests.length, 3);
});

test("a failed read of the key set is not repeated until keysRetryMs has passed", async () => {
  const harness = createProviderStub();
  const key = await keyPair("k1");
  const verifier = createTokenVerifier({
    issuer: "https://accounts.test",
    audience: AUDIENCE,
    keysMaxAgeMs: 1000,
    fetch: harness.fetch,
    now: harness.now,
  });
  const token = await sign(
    key.privateKey,
    { alg: "EdDSA", kid: "k1" },
    claims(),
  );

  harness.responses.push({ status: 503, body: {} });
  const refused = (error: unknown) =>
    error instanceof ProviderError && error.status === 503;
  await assert.rejects(verifier.verify(token), refused);
  await assert.rejects(verifier.verify(token), refused);
  assert.equal(harness.requests.length, 1, "nothing cached, one read");

  harness.setNow(TEST_NOW + 30_000);
  harness.responses.push({ body: { keys: [key.jwk] } });
  assert.equal((await verifier.verify(token))?.sub, "user_1");

  harness.setNow(TEST_NOW + 32_000);
  harness.responses.push({ status: 503, body: {} });
  for (let index = 0; index < 3; index++) {
    assert.equal((await verifier.verify(token))?.sub, "user_1");
  }
  assert.equal(harness.requests.length, 3, "cached keys expired, one read");

  harness.setNow(TEST_NOW + 62_000);
  harness.responses.push({ body: { keys: [key.jwk] } });
  assert.equal((await verifier.verify(token))?.sub, "user_1");
  assert.equal(harness.requests.length, 4, "the outage over, read again");
});

test("type refuses a token whose header says otherwise", async () => {
  const harness = createProviderStub();
  const key = await keyPair("k1");
  const verifier = createTokenVerifier({
    issuer: "https://accounts.test",
    audience: AUDIENCE,
    type: "at+jwt",
    fetch: harness.fetch,
    now: harness.now,
  });
  harness.responses.push({ body: { keys: [key.jwk] } });
  const signed = (typ?: unknown) =>
    sign(
      key.privateKey,
      { alg: "EdDSA", kid: "k1", ...(typ === undefined ? {} : { typ }) },
      claims(),
    );
  assert.ok(await verifier.verify(await signed("at+jwt")));
  assert.ok(await verifier.verify(await signed("AT+JWT")));
  assert.ok(await verifier.verify(await signed("application/at+jwt")));
  assert.equal(await verifier.verify(await signed("JWT")), null);
  assert.equal(await verifier.verify(await signed()), null);
  assert.equal(await verifier.verify(await signed(1)), null);
});

test("an endpoint's scopes are checked against the token's scope claim", async () => {
  const { key, verifier } = await setup();
  const token = await sign(
    key.privateKey,
    { alg: "EdDSA", kid: "k1" },
    claims(),
  );
  const bare = await sign(
    key.privateKey,
    { alg: "EdDSA", kid: "k1" },
    claims({ scope: undefined }),
  );

  assert.equal(
    (await verifier.verify(token, { scopes: ["openid", "email"] }))?.sub,
    "user_1",
  );
  assert.equal(
    await verifier.verify(token, { scopes: ["openid", "api:write"] }),
    null,
  );
  assert.equal(await verifier.verify(bare, { scopes: ["openid"] }), null);
  assert.equal((await verifier.verify(bare, { scopes: [] }))?.sub, "user_1");
});

test("a key set that answers 200 without keys is a read failure, and a bad entry is skipped", async () => {
  const harness = createProviderStub();
  const key = await keyPair("k1");
  const verifier = createTokenVerifier({
    issuer: "https://accounts.test",
    audience: AUDIENCE,
    fetch: harness.fetch,
    now: harness.now,
  });
  const token = await sign(
    key.privateKey,
    { alg: "EdDSA", kid: "k1" },
    claims(),
  );

  harness.responses.push({ body: "not a key set" });
  await assert.rejects(
    verifier.verify(token),
    (error: unknown) =>
      error instanceof ProviderError &&
      error.status === 200 &&
      /key set/.test(error.message),
  );

  harness.setNow(TEST_NOW + 30_000);
  harness.responses.push({
    body: {
      keys: [
        { kid: "bad", kty: "OKP", crv: "Ed25519", x: "not-a-key" },
        "not an object",
        key.jwk,
      ],
    },
  });
  assert.equal((await verifier.verify(token))?.sub, "user_1");
});

test("a key set from a cache counts from when the provider gave it", async () => {
  const { key, verifier, requests, responses, setNow } = await setup();
  responses[0]!.headers = { age: "400" };
  const token = await sign(
    key.privateKey,
    { alg: "EdDSA", kid: "k1" },
    claims(),
  );

  assert.equal((await verifier.verify(token))?.sub, "user_1");
  setNow(TEST_NOW + 199_000);
  assert.equal((await verifier.verify(token))?.sub, "user_1");
  assert.equal(requests.length, 1);

  // Ten minutes after the provider gave it, and the key was withdrawn since.
  setNow(TEST_NOW + 200_000);
  responses.push({ body: { keys: [] } }, { body: { keys: [] } });
  assert.equal(await verifier.verify(token), null);
});

test("a cached key set past its age is not used: the provider is asked", async () => {
  const { key, verifier, requests, responses } = await setup();
  responses[0]!.headers = { age: "600" };
  const other = await keyPair("k2");
  responses.push({ body: { keys: [other.jwk] } }, { body: { keys: [] } });
  const token = await sign(
    key.privateKey,
    { alg: "EdDSA", kid: "k1" },
    claims(),
  );

  assert.equal(await verifier.verify(token), null);
  assert.equal(requests[1]?.headers.get("cache-control"), "no-cache");
});

test("an unknown key id asks past a cache, at most once per keysRetryMs", async () => {
  const { key, verifier, requests, responses } = await setup();
  responses[0]!.headers = { age: "400" };
  const rotated = await keyPair("k2");
  responses.push({ body: { keys: [key.jwk, rotated.jwk] } });
  const token = await sign(
    rotated.privateKey,
    { alg: "EdDSA", kid: "k2" },
    claims(),
  );

  assert.equal((await verifier.verify(token))?.sub, "user_1");
  assert.equal(requests[0]?.headers.get("cache-control"), null);
  assert.equal(requests[1]?.headers.get("cache-control"), "no-cache");

  const made = await sign(
    rotated.privateKey,
    { alg: "EdDSA", kid: "made-up" },
    claims(),
  );
  for (let index = 0; index < 5; index++) {
    assert.equal(await verifier.verify(made), null);
  }
  assert.equal(requests.length, 2);
});

test("a slow read of an older key set does not replace a newer one", async () => {
  const old = await keyPair("k1");
  const current = await keyPair("k2");
  const answers: ((response: Response) => void)[] = [];
  const verifier = createTokenVerifier({
    issuer: "https://accounts.test",
    audience: AUDIENCE,
    fetch: () => new Promise<Response>((resolve) => answers.push(resolve)),
    now: () => TEST_NOW,
  });
  const token = await sign(
    old.privateKey,
    { alg: "EdDSA", kid: "k1" },
    claims(),
  );
  const fresh = await sign(
    current.privateKey,
    { alg: "EdDSA", kid: "k2" },
    claims(),
  );

  const slow = verifier.verify(token);
  const quick = verifier.verify(fresh);
  await new Promise((resolve) => setTimeout(resolve, 0));
  answers[1]!(Response.json({ keys: [current.jwk] }));
  assert.equal((await quick)?.sub, "user_1");
  answers[0]!(
    Response.json({ keys: [old.jwk] }, { headers: { age: "300" } }),
  );
  // The newer set lacks k1: the miss asks once more, and the provider agrees.
  await new Promise((resolve) => setTimeout(resolve, 0));
  answers[2]!(Response.json({ keys: [current.jwk] }));
  assert.equal(await slow, null);
});
