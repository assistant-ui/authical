import assert from "node:assert/strict";
import test from "node:test";
import {
  isAccessDenied,
  OAuthTokenError,
  ProviderError,
  REFRESH_REFUSAL_RETRIES_MS,
  refreshTokens,
  requestToken,
} from "../src/index.ts";
import { createProviderStub } from "./helpers.ts";

test("a refused resource is not asked for again without it, and does not end the login", async () => {
  const stub = createProviderStub();
  stub.responses.push({
    status: 400,
    body: { error: "invalid_target", error_description: "unknown resource" },
  });

  await assert.rejects(
    refreshTokens(
      {
        issuer: "https://accounts.test",
        clientId: "test-client",
        clientSecret: "secret",
        audience: "https://api.test",
        fetch: stub.fetch,
      },
      "rt_0",
    ),
    (error: unknown) =>
      error instanceof OAuthTokenError &&
      error.code === "invalid_target" &&
      !isAccessDenied(error),
  );

  assert.equal(stub.requests.length, 1);
  assert.equal(
    stub.requests[0]?.url,
    "https://accounts.test/api/auth/oauth2/token",
  );
  assert.deepEqual(stub.requests[0]?.body, {
    client_id: "test-client",
    grant_type: "refresh_token",
    refresh_token: "rt_0",
    client_secret: "secret",
    resource: "https://api.test",
  });
});

test("a 4xx ends the login only when it carries an OAuth error about the grant", async () => {
  const answer = (body: string, status = 403) =>
    requestToken(
      {
        issuer: "https://accounts.test",
        clientId: "test-client",
        audience: null,
        fetch: async () => new Response(body, { status }),
      },
      { grant_type: "refresh_token", refresh_token: "rt_0" },
    ).then(
      () => assert.fail("the request succeeded"),
      (error: unknown) => isAccessDenied(error),
    );

  for (const body of [
    "<html>blocked</html>",
    "",
    "null",
    "[]",
    JSON.stringify({ error: { code: 403 } }),
    JSON.stringify({ message: "forbidden" }),
    JSON.stringify({ error: "Forbidden" }),
    JSON.stringify({ error: "forbidden" }),
    JSON.stringify({ error: "invalid_dpop_proof" }),
  ]) {
    assert.equal(await answer(body), false, body);
  }
  assert.equal(await answer(JSON.stringify({ error: "invalid_grant" }), 400), true);
  const invalidRequest = (error_description: string) =>
    answer(JSON.stringify({ error: "invalid_request", error_description }), 400);
  assert.equal(await invalidRequest("requested resource invalid"), false);
  assert.equal(await invalidRequest("user not found"), true);
  assert.equal(await answer(JSON.stringify({ error: "invalid_client" }), 401), true);
  assert.equal(isAccessDenied(new ProviderError("userinfo", 401)), true);
});

test("a token request past its deadline fails without asking", async () => {
  const stub = createProviderStub();

  await assert.rejects(
    requestToken(
      {
        issuer: "https://accounts.test",
        clientId: "test-client",
        audience: null,
        fetch: stub.fetch,
      },
      { grant_type: "refresh_token", refresh_token: "rt_0" },
      Date.now() - 1,
    ),
    (error: unknown) => error instanceof ProviderError && error.status === 0,
  );
  assert.equal(stub.requests.length, 0);
});

test("refreshTokens tries again after a refusal, and only a refusal", async () => {
  const { fetch, responses, requests } = createProviderStub();
  const options = {
    issuer: "https://accounts.test",
    clientId: "cloud",
    audience: null,
    fetch,
  };
  const pauses: number[] = [];
  const sleep = async (ms: number) => {
    pauses.push(ms);
  };
  const refused = {
    status: 400,
    body: { error: "invalid_grant", error_description: "rotated" },
  };

  responses.push(refused, { body: { access_token: "at_1" } });
  assert.equal(
    (await refreshTokens(options, "rt_0", sleep)).access_token,
    "at_1",
  );
  assert.deepEqual(pauses, [300]);
  assert.equal(requests.length, 2);

  pauses.length = 0;
  responses.push(refused, refused, { body: { access_token: "at_2" } });
  assert.equal(
    (await refreshTokens(options, "rt_0", sleep)).access_token,
    "at_2",
  );
  assert.deepEqual(pauses, [300, 1000]);
  assert.equal(requests.length, 5);

  pauses.length = 0;
  responses.push(refused, refused, refused);
  await assert.rejects(refreshTokens(options, "rt_0", sleep), /invalid_grant/);
  assert.deepEqual(pauses, [...REFRESH_REFUSAL_RETRIES_MS]);
  assert.equal(requests.length, 8);

  responses.push(
    { status: 429, body: { error: "slow_down" } },
    { body: { access_token: "at_2" } },
  );
  await assert.rejects(refreshTokens(options, "rt_0", sleep), /slow_down/);
  assert.equal(requests.length, 9);
});

test("a redirect is refused before the credentials reach another host, and keeps the login", async () => {
  for (const status of [301, 302, 303, 307, 308]) {
    const asked: string[] = [];
    await assert.rejects(
      requestToken(
        {
          issuer: "https://accounts.test",
          clientId: "test-client",
          clientSecret: "secret",
          audience: null,
          fetch: async (input, init) => {
            asked.push(`${input} ${init?.redirect}`);
            return new Response(null, {
              status,
              headers: { location: "https://elsewhere.test/" },
            });
          },
        },
        { grant_type: "refresh_token", refresh_token: "rt_0" },
      ),
      (error: unknown) =>
        error instanceof ProviderError &&
        error.status === status &&
        !isAccessDenied(error),
    );
    assert.deepEqual(asked, [
      "https://accounts.test/api/auth/oauth2/token manual",
    ]);
  }
});

test("a success without a usable token rejects, and no error quotes a body", async () => {
  const answer = (body: string, status = 200) =>
    requestToken(
      {
        issuer: "https://accounts.test",
        clientId: "test-client",
        audience: null,
        fetch: async () => new Response(body, { status }),
      },
      { grant_type: "refresh_token", refresh_token: "rt_0" },
    ).then(
      () => assert.fail(`accepted ${body}`),
      (error: unknown) => {
        assert.ok(error instanceof ProviderError, String(error));
        assert.equal(isAccessDenied(error), false);
        assert.doesNotMatch(
          `${error.message} ${JSON.stringify(error)}`,
          /leaked/,
        );
      },
    );
  for (const body of [
    "<html>leaked</html>",
    "",
    "null",
    "{}",
    JSON.stringify({ access_token: "", refresh_token: "leaked" }),
    JSON.stringify({ access_token: 1 }),
    JSON.stringify({ access_token: "leaked\r\nx: y" }),
  ]) {
    await answer(body);
  }
  await answer("client_secret=leaked", 403);
});
