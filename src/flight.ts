async function within<T>(
  work: Promise<T>,
  ms: number,
): Promise<{ value: T } | null> {
  let timer: ReturnType<typeof setTimeout> | undefined;
  const limit = new Promise<null>((resolve) => {
    timer = setTimeout(() => resolve(null), ms);
  });
  try {
    return await Promise.race([work.then((value) => ({ value })), limit]);
  } finally {
    clearTimeout(timer);
  }
}

/**
 * Runs one `start` per key at a time and shares it with whoever asks
 * meanwhile. A caller waits `waitMs` for work another caller started, then
 * starts its own: on Cloudflare Workers the work of a request that was
 * cancelled never settles.
 */
export function createSingleFlight<T>(waitMs: number) {
  const pending = new Map<string, Promise<T>>();
  return async (key: string, start: () => Promise<T>): Promise<T> => {
    for (;;) {
      const current = pending.get(key);
      if (!current) {
        const own = start().finally(() => {
          if (pending.get(key) === own) pending.delete(key);
        });
        pending.set(key, own);
        return own;
      }
      const settled = await within(current, waitMs);
      if (settled) return settled.value;
      if (pending.get(key) === current) pending.delete(key);
    }
  };
}

/** Runs actions one after another, waiting at most `waitMs` for the one before. */
export function createQueue(waitMs: number) {
  let last: Promise<unknown> = Promise.resolve();
  return <R>(action: () => Promise<R>): Promise<R> => {
    const run = within(last, waitMs).then(action);
    last = run.catch(() => {});
    return run;
  };
}
