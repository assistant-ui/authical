import assert from "node:assert/strict";
import test from "node:test";
import {
  createDeviceLogin,
  isAccessDenied,
  type DeviceCredentials,
} from "../src/device.ts";
import { createQueue } from "../src/queue.ts";
import { createLoginKeeper, type LoginStore } from "../src/keeper.ts";
import { createLocalIssuer } from "../src/testing.ts";

type Stored = DeviceCredentials & { label?: string; keyGone?: boolean };

/** One store that several keepers share, as processes share a file. */
function sharedStore() {
  const tails = new Map<string, Promise<unknown>>();
  const state: { login: string | null; failWrites: boolean } = {
    login: null,
    failWrites: false,
  };
  const store: LoginStore<Stored> = {
    read: async () => (state.login ? JSON.parse(state.login) : null),
    write: async (login) => {
      if (state.failWrites) throw new Error("disk full");
      state.login = JSON.stringify(login);
    },
    remove: async () => {
      state.login = null;
    },
    lock: (name, action) => {
      const run = (tails.get(name) ?? Promise.resolve()).then(action);
      tails.set(name, run.catch(() => {}));
      return run;
    },
  };
  const stored = (): Stored | null =>
    state.login ? JSON.parse(state.login) : null;
  return { state, store, stored };
}

async function setup() {
  const issuer = await createLocalIssuer();
  const shared = sharedStore();
  const device = (fetch: typeof globalThis.fetch = issuer.fetch) =>
    createDeviceLogin({
      issuer: issuer.issuer,
      clientId: "cli",
      fetch,
      sleep: async () => {},
    });
  const keeper = (
    fetch?: typeof globalThis.fetch,
    store = shared.store,
    waitMs?: number,
  ) =>
    createLoginKeeper<Stored>({
      store,
      waitMs,
      login: device(fetch),
      isUsable: (login) => !login.keyGone,
    });
  const signIn = async (sub: string): Promise<Stored> => {
    const login = device();
    const authorization = await login.start();
    issuer.approveDevice({ sub });
    return login.wait(authorization);
  };
  const due = (login: Stored, accessTokenExpiresAt = 1): Stored => ({
    ...login,
    tokens: { ...login.tokens, accessTokenExpiresAt },
  });
  const refreshes = () =>
    issuer.requests.filter((r) => r.body.grant_type === "refresh_token").length;
  return { issuer, ...shared, keeper, signIn, due, refreshes };
}

/** A fetch that holds its first answer until `release`, after the provider gave it. */
function held(fetch: typeof globalThis.fetch) {
  let release!: () => void;
  let answered!: () => void;
  const resume = new Promise<void>((resolve) => (release = resolve));
  const pending = new Promise<void>((resolve) => (answered = resolve));
  let first = true;
  return {
    release: () => release(),
    pending,
    fetch: (async (input, init) => {
      const response = await fetch(input, init);
      if (first) {
        first = false;
        answered();
        await resume;
      }
      return response;
    }) as typeof globalThis.fetch,
  };
}

test("a login with time left is answered as stored, and nothing stored is null", async () => {
  const { keeper, signIn, stored, refreshes } = await setup();
  assert.equal(await keeper().fresh(), null);
  await keeper().save(await signIn("u"));
  assert.deepEqual(await keeper().fresh(), stored());
  assert.equal(refreshes(), 0);
});

test("a due login is refreshed once for every caller, stored, and keeps its other fields", async () => {
  const { keeper, signIn, due, stored, refreshes } = await setup();
  await keeper().save({ ...due(await signIn("u")), label: "work" });
  const one = keeper();
  const results = await Promise.all([one.fresh(), one.fresh(), keeper().fresh(), keeper().fresh()]);
  assert.equal(refreshes(), 1);
  for (const result of results) assert.deepEqual(result, stored());
  assert.equal(stored()?.label, "work");
});

test("a store without a lock is serialized inside the process", async () => {
  const { keeper, signIn, due, store, refreshes } = await setup();
  const { lock: _, ...plain } = store;
  const one = keeper(undefined, plain);
  await one.save(due(await signIn("u")));
  await Promise.all([one.fresh(), one.fresh()]);
  assert.equal(refreshes(), 1);
  assert.ok(await one.fresh());
});

test("a refusal removes the login; an outage keeps it and serves it until it expires", async () => {
  const { issuer, keeper, signIn, due, stored } = await setup();
  const login = await signIn("u");

  await keeper().save(due(login, Date.now() + 60_000));
  issuer.failNextTokenRequest(503, "temporarily_unavailable");
  assert.equal((await keeper().fresh())?.tokens.accessToken, login.tokens.accessToken);

  await keeper().save(due(login));
  issuer.failNextTokenRequest(503, "temporarily_unavailable");
  await assert.rejects(keeper().fresh(), (error: unknown) => !isAccessDenied(error));
  issuer.failNextTokenRequest(400, "invalid_target");
  await assert.rejects(keeper().fresh(), /invalid_target/);
  assert.ok(stored());

  issuer.failNextTokenRequest(400, "invalid_grant", 2);
  assert.equal(await keeper().fresh(), null);
  assert.equal(stored(), null);
});

test("an unusable login is removed without asking the provider", async () => {
  const { issuer, keeper, signIn, stored } = await setup();
  await keeper().save({ ...(await signIn("u")), keyGone: true });
  const sent = issuer.requests.length;
  assert.equal(await keeper().fresh(), null);
  assert.equal(stored(), null);
  assert.equal(issuer.requests.length, sent);
});

test("a sign-out during a refresh is not undone, and the rotated token is revoked too", async () => {
  const { issuer, keeper, signIn, due, stored } = await setup();
  await keeper().save(due(await signIn("u")));
  const network = held(issuer.fetch);
  let rotated: string | undefined;
  const refreshing = keeper(async (input, init) => {
    const response = await network.fetch(input, init);
    const body = await response.clone().json().catch(() => null);
    rotated ??= body?.refresh_token;
    return response;
  }).fresh();
  await network.pending;
  await keeper().signOut();
  network.release();
  assert.equal(await refreshing, null);
  assert.equal(stored(), null);
  assert.ok(rotated, "another process signed out");
  assert.equal(issuer.isRevoked(rotated), true);
});

test("a login saved during a refresh is the one answered, whether the refresh succeeds or is refused", async () => {
  for (const refused of [false, true]) {
    const { issuer, keeper, signIn, due, stored } = await setup();
    await keeper().save(due(await signIn("one")));
    const replacement = await signIn("two");
    const network = held(issuer.fetch);
    if (refused) issuer.failNextTokenRequest(400, "invalid_grant", 2);
    const refreshing = keeper(network.fetch).fresh();
    await network.pending;
    await keeper().save(replacement);
    network.release();
    assert.equal((await refreshing)?.user.id, "two");
    assert.deepEqual(stored(), replacement);
  }
});

test("a failed write rejects, and the next call saves the refresh token it brought back", async () => {
  const { issuer, keeper, signIn, due, state, stored, refreshes } = await setup();
  const one = keeper();
  await one.save(due(await signIn("u")));
  state.failWrites = true;
  await assert.rejects(one.fresh(), /disk full/);
  await assert.rejects(one.fresh(), /disk full/);
  state.failWrites = false;
  const saved = await one.fresh();
  assert.equal(refreshes(), 1);
  assert.deepEqual(stored(), saved);
  assert.equal(issuer.isRevoked(saved!.tokens.refreshToken!), false);

  await one.save(due(saved!));
  state.failWrites = true;
  await assert.rejects(one.fresh(), /disk full/);
  await one.signOut();
  assert.equal(issuer.requests.at(-1)!.path, "/api/auth/oauth2/revoke");
  assert.equal(issuer.isRevoked(issuer.requests.at(-1)!.body.token!), true);
  assert.notEqual(issuer.requests.at(-1)!.body.token, saved!.tokens.refreshToken);
});

test("an outage never answers a login signed out or replaced meanwhile", async () => {
  for (const [replace, lasts] of [[false, true], [true, true], [false, false], [true, false]]) {
    const { issuer, keeper, signIn, due, stored } = await setup();
    await keeper().save(due(await signIn("one"), lasts ? Date.now() + 60_000 : 1));
    const replacement = await signIn("two");
    const network = held(issuer.fetch);
    issuer.failNextTokenRequest(503, "temporarily_unavailable");
    const refreshing = keeper(network.fetch).fresh();
    await network.pending;
    if (replace) await keeper().save(replacement);
    else await keeper().signOut();
    network.release();
    assert.equal((await refreshing)?.user.id ?? null, replace ? "two" : null);
    assert.deepEqual(stored(), replace ? replacement : null);
  }
});

test("a refresh keeps a field saved while it was in flight", async () => {
  const { issuer, keeper, signIn, due, stored } = await setup();
  const login = { ...due(await signIn("u")), label: "old" };
  await keeper().save(login);
  const network = held(issuer.fetch);
  const refreshing = keeper(network.fetch).fresh();
  await network.pending;
  await keeper().save({
    ...login,
    label: "new",
    user: { ...login.user, name: "New" },
  });
  network.release();
  assert.equal((await refreshing)?.label, "new");
  assert.equal(stored()?.label, "new");
  assert.equal(stored()?.user.name, "New");
});

test("a sign-out and a new sign-in during a refresh leave no token of the old login alive", async () => {
  const { issuer, keeper, signIn, due, stored } = await setup();
  await keeper().save(due(await signIn("one")));
  const replacement = await signIn("two");
  const network = held(issuer.fetch);
  let rotated: string | undefined;
  const one = keeper(async (input, init) => {
    const response = await network.fetch(input, init);
    const body = await response.clone().json().catch(() => null);
    rotated ??= body?.refresh_token;
    return response;
  });
  const refreshing = one.fresh();
  await network.pending;
  const signingOut = one.signOut();
  await one.save(replacement);
  network.release();
  await signingOut;
  assert.equal((await refreshing)?.user.id, "two");
  assert.equal(issuer.isRevoked(rotated!), true);
  assert.equal(issuer.isRevoked(stored()!.tokens.refreshToken!), false);
});

test("a sign-out and the refresh it overtakes revoke once, so the person's other logins live on", async () => {
  const revoked = (issuer: { requests: { path: string; body: Record<string, string> }[] }) =>
    issuer.requests.filter((r) => r.path.endsWith("/revoke")).map((r) => r.body.token);
  for (const phase of ["request", "write", "outage", "refusal"] as const) {
    const { issuer, keeper, signIn, due, store, stored } = await setup();
    const elsewhere = await signIn("u");
    const login = due(await signIn("u"));
    await keeper().save(login);
    const network = held(issuer.fetch);
    const writing = held(async () => new Response());
    const one = keeper(phase === "write" ? undefined : network.fetch, {
      ...store,
      write: async (next) => {
        if (phase === "write") {
          await writing.fetch("https://write.test");
          throw new Error("disk full");
        }
        return store.write(next);
      },
    });
    if (phase === "outage") issuer.failNextTokenRequest(503, "temporarily_unavailable");
    if (phase === "refusal") issuer.failNextTokenRequest(400, "invalid_grant", 2);
    const refreshing = one.fresh().catch(() => "failed");
    await (phase === "write" ? writing : network).pending;
    const signingOut = one.signOut();
    network.release();
    writing.release();
    await signingOut;
    await refreshing;
    assert.equal(stored(), null, phase);
    const tokens = revoked(issuer);
    assert.equal(tokens.length, phase === "refusal" ? 0 : 1, phase);
    if (phase === "outage") assert.deepEqual(tokens, [login.tokens.refreshToken]);
    if (phase === "request" || phase === "write") {
      assert.notEqual(tokens[0], login.tokens.refreshToken, phase);
    }
    assert.equal(issuer.isRevoked(elsewhere.tokens.refreshToken!), false, phase);
  }
});

test("signing out past a refresh that never settles revokes the stored token after waitMs", async () => {
  const { issuer, keeper, signIn, due, stored } = await setup();
  const login = due(await signIn("u"));
  await keeper().save(login);
  let calls = 0;
  const one = keeper(
    (input, init) => (++calls === 1 ? new Promise(() => {}) : issuer.fetch(input, init)),
    undefined,
    20,
  );
  void one.fresh();
  await new Promise((resolve) => setTimeout(resolve, 5));
  await one.signOut();
  assert.equal(stored(), null);
  assert.equal(issuer.isRevoked(login.tokens.refreshToken!), true);
});

test("a late refresh of one login does not lose what a failed write kept for the next", async () => {
  const { issuer, keeper, signIn, due, state, store } = await setup();
  const { lock: _, ...plain } = store;
  const one = due(await signIn("one"));
  const two = due(await signIn("two"));
  const network = held(issuer.fetch);
  const shared = keeper(network.fetch, plain, 20);
  await shared.save(one);
  const late = shared.fresh();
  await network.pending;
  await shared.save(two);
  state.failWrites = true;
  await assert.rejects(shared.fresh(), /disk full/);
  state.failWrites = false;
  network.release();
  assert.equal((await late)?.user.id, "two");
  assert.equal((await shared.fresh())?.user.id, "two");
});

test("a login without a refresh token lasts as long as its access token", async () => {
  const { issuer, keeper, signIn, stored } = await setup();
  const login = await signIn("u");
  const without = (accessTokenExpiresAt: number): Stored => ({
    ...login,
    tokens: { ...login.tokens, refreshToken: null, accessTokenExpiresAt },
  });
  const sent = issuer.requests.length;
  await keeper().save(without(Date.now() + 60_000));
  assert.equal((await keeper().fresh())?.user.id, "u");
  await keeper().save(without(1));
  assert.equal(await keeper().fresh(), null);
  assert.equal(stored(), null);
  assert.equal(issuer.requests.length, sent);
});

test("the queue runs one action at a time, in order, past one that hangs", async () => {
  const queue = createQueue(20);
  const ran: number[] = [];
  let running = 0;
  let most = 0;
  void queue(() => new Promise(() => {}));
  await Promise.all(
    [1, 2, 3, 4].map((n) =>
      queue(async () => {
        most = Math.max(most, ++running);
        await new Promise((resolve) => setTimeout(resolve, 5));
        ran.push(n);
        running -= 1;
      }),
    ),
  );
  assert.deepEqual(ran, [1, 2, 3, 4]);
  assert.equal(most, 1);
  await assert.rejects(queue(async () => assert.fail("no")), /no/);
  assert.equal(await queue(async () => "next"), "next");
});

test("signing out forgets the login even when the revocation fails", async () => {
  const { issuer, keeper, signIn, stored } = await setup();
  const login = await signIn("u");
  await keeper().save(login);
  await keeper().signOut();
  assert.equal(stored(), null);
  assert.equal(issuer.isRevoked(login.tokens.refreshToken!), true);
  await keeper().signOut();

  await keeper().save(await signIn("u"));
  const offline = keeper(async () => {
    throw new TypeError("offline");
  });
  await assert.rejects(offline.signOut(), /offline/);
  assert.equal(stored(), null);
});

test("a refresh or a write left behind by a cancelled request holds up later calls only for waitMs", async () => {
  const { issuer, keeper, signIn, due, store, stored } = await setup();
  const { lock: _, ...plain } = store;
  let calls = 0;
  const hangsOnce: typeof globalThis.fetch = (input, init) =>
    ++calls === 1 ? new Promise<Response>(() => {}) : issuer.fetch(input, init);
  // A keeper builds its login per call here, as an app with a stored key does,
  // so the wait under test is the keeper's own.
  await keeper().save(due(await signIn("u")));
  const one = createLoginKeeper<Stored>({
    store: plain,
    waitMs: 20,
    login: () =>
      createDeviceLogin({
        issuer: issuer.issuer,
        clientId: "cli",
        fetch: hangsOnce,
        sleep: async () => {},
      }),
  });
  void one.fresh();
  const [second, third] = await Promise.all([one.fresh(), one.fresh()]);
  assert.ok(second);
  assert.deepEqual(third, second);
  assert.deepEqual(stored(), second);
  assert.equal(calls, 2);

  let writes = 0;
  const stuck = keeper(undefined, {
    ...plain,
    write: (login) =>
      ++writes === 1 ? new Promise<void>(() => {}) : plain.write(login),
  }, 20);
  const next = await signIn("two");
  void stuck.save(next);
  await stuck.save(next);
  assert.equal(stored()?.user.id, "two");
});

test("a refresh that answers after a sign-out stopped waiting revokes the token it brought back", async () => {
  const { issuer, keeper, signIn, due, stored } = await setup();
  await keeper().save(due(await signIn("u")));
  const network = held(issuer.fetch);
  const one = keeper(network.fetch, undefined, 20);
  const refreshing = one.fresh();
  await network.pending;
  await one.signOut();
  network.release();
  assert.equal(await refreshing, null);
  assert.equal(stored(), null);
  const sent = issuer.requests.filter((r) => r.path.endsWith("/revoke"));
  assert.equal(new Set(sent.map((r) => r.body.token)).size, 2);
});

test("a login another call just refreshed is kept whatever the keeper's own clock says", async () => {
  const { issuer, signIn, due, store, stored } = await setup();
  await store.write(due(await signIn("u")));
  const config = {
    store,
    now: () => Date.now() + 3_600_000,
    login: createDeviceLogin({
      issuer: issuer.issuer,
      clientId: "cli",
      fetch: issuer.fetch,
      sleep: async () => {},
    }),
  };
  const results = await Promise.all([
    createLoginKeeper<Stored>(config).fresh(),
    createLoginKeeper<Stored>(config).fresh(),
  ]);
  assert.ok(stored());
  assert.deepEqual(results, [stored(), stored()]);
});
