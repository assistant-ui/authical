import type { DeviceCredentials, DeviceLogin } from "./device.ts";
import { isAccessDenied } from "./errors.ts";
import { createSingleFlight, within } from "./flight.ts";
import { createQueue } from "./queue.ts";
import { refreshBoundMs } from "./token.ts";

/**
 * Where an app keeps one login: a file, a keychain, a secrets API. `T` may
 * carry more than the credentials (the provider it belongs to, the key it is
 * bound to); a refresh keeps those fields.
 */
export type LoginStore<T extends DeviceCredentials = DeviceCredentials> = {
  /** The stored login, or null when there is none or it cannot be read as one. */
  read(): Promise<T | null>;
  /** Replaces the stored login whole, so a reader never sees half of one. */
  write(login: T): Promise<void>;
  remove(): Promise<void>;
  /**
   * Runs `action` while no other holder of the same `name` runs, across
   * every process that shares the store, and throws when it gives up waiting.
   * `refresh` is held for a refresh's requests and the pauses between
   * them, and `write` is taken inside it for reads and writes of the store
   * alone. Omit it for a store only this process uses.
   */
  lock?<R>(name: "refresh" | "write", action: () => Promise<R>): Promise<R>;
};

export type LoginKeeperConfig<T extends DeviceCredentials> = {
  store: LoginStore<T>;
  /** The device login the credentials came from, or how to build it from what is stored. */
  login: DeviceLogin | ((stored: T) => DeviceLogin);
  /** False for a stored login that cannot be used any more, as when its key is gone; it is removed. */
  isUsable?: (stored: T) => boolean;
  /**
   * How long a call waits for work another call in this process started
   * before it starts its own; 32.3 seconds by default, longer than a
   * refresh takes unless the device login's `requestTimeoutMs` is raised.
   */
  waitMs?: number;
  now?: () => number;
};

/** One refresh token on its way to being spent, until the store holds its successor. */
type Spending = {
  /** Settles when the refresh has run its course. */
  done: Promise<unknown>;
  /** What the refresh brought back; kept through a failed write, because nothing else holds it. */
  refreshed: DeviceCredentials | null;
  /** The provider refused the token, so there is nothing left to revoke. */
  refused: boolean;
  signedOut: boolean;
  revocation: Promise<void> | null;
};

/**
 * Keeps one stored login alive for everything that shares it. Refreshes take
 * turns, so a refresh token is spent once however many processes find it due,
 * while saving a login and forgetting one never wait for the provider. Whatever a request
 * brings back is applied only while the login it was made for is still the
 * stored one: a sign-out is not undone, and a replacement login is neither
 * overwritten nor removed.
 */
export function createLoginKeeper<
  T extends DeviceCredentials = DeviceCredentials,
>(config: LoginKeeperConfig<T>) {
  const { store } = config;
  const now = config.now ?? Date.now;
  const waitMs = config.waitMs ?? refreshBoundMs();
  const shareRefresh = createSingleFlight<Settled>(waitMs);
  const queueWrite = createQueue(waitMs);
  const lockWrite = <R>(action: () => Promise<R>): Promise<R> =>
    store.lock ? store.lock("write", action) : queueWrite(action);
  const loginFor = (stored: T): DeviceLogin =>
    typeof config.login === "function" ? config.login(stored) : config.login;
  const isUsable = (stored: T) => config.isUsable?.(stored) ?? true;

  const spending = new Map<string, Spending>();

  /**
   * Better Auth answers the revocation of a spent or revoked token by ending
   * every login the person has with this client, so a sign-out and the
   * refresh it overtakes share one revocation, of the newest token.
   */
  function revokeOnce(
    record: Spending,
    login: DeviceLogin,
    credentials: DeviceCredentials,
  ): Promise<void> {
    record.revocation ??= login.revoke(credentials);
    return record.revocation;
  }

  /** `action`'s answer when `held` is still what is stored, else what became of it. */
  function whileStored<R>(
    held: T,
    action: (stored: T) => Promise<R>,
  ): Promise<{ value: R } | "replaced" | "gone"> {
    return lockWrite(async () => {
      const stored = await store.read();
      if (!stored) return "gone";
      if (
        stored.tokens.accessToken !== held.tokens.accessToken ||
        stored.tokens.refreshToken !== held.tokens.refreshToken ||
        isUsable(stored) !== isUsable(held)
      ) {
        return "replaced";
      }
      return { value: await action(stored) };
    });
  }

  type Settled = { login: T | null } | "replaced";

  async function end(held: T): Promise<Settled> {
    const outcome = await whileStored(held, () => store.remove());
    return outcome === "replaced" ? outcome : { login: null };
  }

  /** `held` as it is stored now, while its access token lasts; `reject` after. */
  async function serve(held: T, reject: () => never): Promise<Settled> {
    const outcome = await whileStored(held, async (stored) => stored);
    if (outcome === "replaced") return outcome;
    if (outcome === "gone") return { login: null };
    if (held.tokens.accessTokenExpiresAt <= now()) reject();
    return { login: outcome.value };
  }

  async function settle(): Promise<Settled> {
    let finish = () => {};
    const done = new Promise<void>((resolve) => {
      finish = resolve;
    });
    try {
      // Read and marked as being spent in one step, so that a sign-out sees
      // either the mark or a login this refresh never reads.
      const start = await lockWrite(async () => {
        const held = await store.read();
        const spent = held?.tokens.refreshToken;
        if (!held || !isUsable(held) || !spent || loginFor(held).isFresh(held)) {
          return { held, record: null };
        }
        const record = spending.get(spent) ?? {
          done,
          refreshed: null,
          refused: false,
          signedOut: false,
          revocation: null,
        };
        record.done = done;
        spending.set(spent, record);
        return { held, spent, record };
      });
      const { held } = start;
      if (!held) return { login: null };
      if (start.record) return await spend(held, start.spent, start.record);
      const lasts =
        loginFor(held).isFresh(held) ||
        held.tokens.accessTokenExpiresAt > now();
      return isUsable(held) && lasts ? { login: held } : await end(held);
    } finally {
      finish();
    }
  }

  async function spend(
    held: T,
    spent: string,
    record: Spending,
  ): Promise<Settled> {
    const login = loginFor(held);
    const kept = record.refreshed !== null;
    const forget = () => {
      if (spending.get(spent) === record) spending.delete(spent);
    };
    try {
      record.refreshed ??= await login.refresh(held);
    } catch (error) {
      // Another refresh of this token, taken for abandoned, can have succeeded.
      if (!record.refreshed) {
        forget();
        record.refused = isAccessDenied(error);
        if (record.refused) return end(held);
        return serve(held, () => {
          throw error;
        });
      }
    }
    const { refreshed } = record;
    const outcome = await whileStored(held, async (stored) => {
      const next = { ...stored, tokens: refreshed!.tokens };
      await store.write(next);
      return next;
    });
    forget();
    if (outcome === "gone" || (outcome === "replaced" && record.signedOut)) {
      await revokeOnce(record, login, refreshed!).catch(() => {});
    }
    if (outcome === "gone") return { login: null };
    // What an earlier refresh brought back can be due again by now.
    if (outcome === "replaced" || kept) return "replaced";
    return { login: outcome.value };
  }

  return {
    /** Stores the credentials of a sign-in in place of whatever was stored. */
    save(login: T): Promise<void> {
      return lockWrite(() => store.write(login));
    },

    /**
     * The stored login with an access token that has time left, refreshed and
     * stored first when it is due, or null when signed out. A refusal
     * (`isAccessDenied`) removes the login and answers null. An outage answers
     * the login as it is until its access token expires, and rejects after. A
     * failed write rejects, and the next call writes what it had brought back.
     */
    async fresh(): Promise<T | null> {
      for (;;) {
        const stored = await store.read();
        if (!stored) return null;
        if (isUsable(stored) && loginFor(stored).isFresh(stored)) return stored;
        const settled = await shareRefresh("refresh", () =>
          store.lock ? store.lock("refresh", settle) : settle(),
        );
        if (settled !== "replaced") return settled.login;
      }
    },

    /**
     * Forgets the login, then revokes it at the provider, after a refresh in
     * flight here has brought back the token to revoke. Rejects when the
     * revocation fails, with the login already gone from the store.
     */
    async signOut(): Promise<void> {
      const left = await lockWrite(async () => {
        const stored = await store.read();
        if (!stored) return null;
        await store.remove();
        const spent = stored.tokens.refreshToken;
        const record = spent ? spending.get(spent) : undefined;
        if (spent && record) {
          record.signedOut = true;
          spending.delete(spent);
        }
        return { stored, record };
      });
      if (!left) return;
      const { stored, record } = left;
      const login = loginFor(stored);
      if (!record) return login.revoke(stored);
      // A refresh that answers later still finds its own token to revoke.
      if (!(await within(record.done, waitMs))) return login.revoke(stored);
      if (record.refused) return;
      return revokeOnce(record, login, record.refreshed ?? stored);
    },
  };
}

export type LoginKeeper<T extends DeviceCredentials = DeviceCredentials> =
  ReturnType<typeof createLoginKeeper<T>>;
