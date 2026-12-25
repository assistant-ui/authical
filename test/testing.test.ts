import assert from "node:assert/strict";
import test from "node:test";
import { sha256Base64Url } from "../src/encoding.ts";
import { OAuthTokenError, requestToken } from "../src/index.ts";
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
