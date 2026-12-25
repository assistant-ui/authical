import assert from "node:assert/strict";
import test from "node:test";
import { sha256Base64Url } from "../src/encoding.ts";
import { createDeviceLogin } from "../src/device.ts";
import { fetchUserInfo, OAuthTokenError, requestToken } from "../src/index.ts";
import { createLocalIssuer } from "../src/testing.ts";
import { createTokenVerifier } from "../src/verify.ts";

const REDIRECT = "https://app.test/callback";

async function authorized(resource?: string) {
  const issuer = await createLocalIssuer();
  const verifier = "a-code-verifier";
  const authorize = new URL(`${issuer.apiBase}/oauth2/authorize`);
  authorize.search = new URLSearchParams({
    client_id: "app",
    redirect_uri: REDIRECT,
    scope: "openid",
    state: "s",
    nonce: "n",
    code_challenge: await sha256Base64Url(verifier),
    ...(resource ? { resource } : {}),
  }).toString();
  const callback = new URL(issuer.authorize(authorize.toString(), { sub: "u" }));
  const redeem = (code_verifier = verifier) =>
    requestToken(
      {
        issuer: issuer.issuer,
        clientId: "app",
        audience: resource ?? null,
        fetch: issuer.fetch,
      },
      {
        grant_type: "authorization_code",
        code: callback.searchParams.get("code")!,
        redirect_uri: REDIRECT,
        code_verifier,
      },
    );
  return { issuer, callback, redeem };
}

test("a code is redeemed once for tokens that verify against the issuer's key set", async () => {
  const { issuer, callback, redeem } = await authorized("https://api.test");
  assert.equal(callback.searchParams.get("iss"), issuer.apiBase);
  const tokens = await redeem();
  const verify = (audience: string, token: string) =>
    createTokenVerifier({
      issuer: issuer.issuer,
      audience,
      fetch: issuer.fetch,
    }).verify(token);
  assert.equal((await verify("https://api.test", tokens.access_token))?.sub, "u");
  assert.equal((await verify("app", tokens.id_token!))?.nonce, "n");
  await assert.rejects(redeem(), OAuthTokenError);
});

test("a wrong code verifier is refused, and no resource means the provider's own API", async () => {
  await assert.rejects((await authorized()).redeem("wrong"), /invalid_grant/);
  const { issuer, redeem } = await authorized();
  const claims = await createTokenVerifier({
    issuer: issuer.issuer,
    audience: issuer.apiBase,
    type: "at+jwt",
    fetch: issuer.fetch,
  }).verify((await redeem()).access_token);
  assert.equal(claims?.sub, "u");
});

test("userinfo takes only a live token this issuer signed, and a device code only its own client", async () => {
  const issuer = await createLocalIssuer();
  const profile = (token: string) => fetchUserInfo(issuer, token);
  const token = await issuer.mintAccessToken({ sub: "u", clientId: "app" });
  assert.equal((await profile(token)).id, "u");
  const [head, body, signature] = token.split(".");
  const broken = (signature![0] === "A" ? "B" : "A") + signature!.slice(1);
  for (const bad of [
    `${head}.${body}.${broken}`,
    `${head}.${body}`,
    await issuer.mintAccessToken({ sub: "u", clientId: "app" }, { expiresIn: -1 }),
  ]) {
    await assert.rejects(profile(bad), /invalid_token/);
  }

  const device = (clientId: string) =>
    createDeviceLogin({ issuer: issuer.issuer, clientId, fetch: issuer.fetch, sleep: async () => {} });
  const authorization = await device("app").start();
  issuer.approveDevice({ sub: "u" });
  await assert.rejects(device("other").wait(authorization), /invalid_grant/);
  assert.equal((await device("app").wait(authorization)).user.id, "u");
});
