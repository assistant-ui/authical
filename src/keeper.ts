import type { DeviceCredentials, DeviceLogin } from "./device.ts";
import { isAccessDenied } from "./errors.ts";
import { createQueue, createSingleFlight } from "./flight.ts";

const DEFAULT_WAIT_MS = 30 * 1000;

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
   * `refresh` is held for a refresh's requests (two, and a second between
   * them), and `write` is taken inside it for reads and writes of the store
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
   * before it starts its own; thirty seconds by default, longer than a
   * refresh takes unless the device login's `requestTimeoutMs` is raised.
   */
  waitMs?: number;
  now?: () => number;
};

/**
 * Keeps one stored login alive for everything that shares it. Refreshes take
 * turns, so a refresh token is spent once however many processes find it due,
 * while signing in and out never wait for the provider. Whatever a request
 * brings back is applied only while the login it was made for is still the
 * stored one: a sign-out is not undone, and a replacement login is neither
 * overwritten nor removed.
 */
export function createLoginKeeper<
  T extends DeviceCredentials = DeviceCredentials,
>(config: LoginKeeperConfig<T>) {
  const { store } = config;
  const now = config.now ?? Date.now;
  const waitMs = config.waitMs ?? DEFAULT_WAIT_MS;
  const shareRefresh = createSingleFlight<Settled>(waitMs);
  const queueWrite = createQueue(waitMs);
  const lockWrite = <R>(action: () => Promise<R>): Promise<R> =>
    store.lock ? store.lock("write", action) : queueWrite(action);
  const loginFor = (stored: T): DeviceLogin =>
    typeof config.login === "function" ? config.login(stored) : config.login;
  const isUsable = (stored: T) => config.isUsable?.(stored) ?? true;

  /** Runs `action` while `held` is still what is stored; says what is there otherwise. */
  function whileStored(
    held: T,
    action: (stored: T) => Promise<void>,
  ): Promise<"done" | "replaced" | "gone"> {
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
      await action(stored);
      return "done";
    });
  }

  type Settled = { login: T | null } | "replaced";

  async function end(held: T): Promise<Settled> {
    const outcome = await whileStored(held, () => store.remove());
    return outcome === "replaced" ? outcome : { login: null };
  }

  async function settle(): Promise<Settled> {
    const held = await store.read();
    if (!held) return { login: null };
    if (!isUsable(held)) return end(held);
    const login = loginFor(held);
    if (login.isFresh(held)) return { login: held };
    let next: T;
    try {
      next = { ...held, ...(await login.refresh(held)) };
    } catch (error) {
      if (isAccessDenied(error)) return end(held);
      if (held.tokens.accessTokenExpiresAt > now()) return { login: held };
      throw error;
    }
    const outcome = await whileStored(held, () => store.write(next));
    if (outcome === "replaced") return outcome;
    if (outcome === "done") return { login: next };
    // Signed out meanwhile, which revoked only the token this refresh spent.
    await login.revoke(next).catch(() => {});
    return { login: null };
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
     * the login as it is until its access token expires, and rejects after.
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
     * Forgets the login, then revokes it at the provider. Rejects when the
     * revocation fails, with the login already gone from the store.
     */
    async signOut(): Promise<void> {
      const stored = await lockWrite(async () => {
        const current = await store.read();
        if (current) await store.remove();
        return current;
      });
      if (stored) await loginFor(stored).revoke(stored);
    },
  };
}

export type LoginKeeper<T extends DeviceCredentials = DeviceCredentials> =
  ReturnType<typeof createLoginKeeper<T>>;
