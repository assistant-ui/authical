import { within } from "./flight.ts";

type Turn = { grant: () => void };

/**
 * Runs actions one at a time, in order. An action that has run for `waitMs`
 * while another waits counts as abandoned, and the next one runs.
 */
export function createQueue(waitMs: number) {
  let holder: Turn | null = null;
  const waiting: Turn[] = [];
  function pass(from: Turn | null) {
    if (holder !== from) return;
    holder = waiting.shift() ?? null;
    holder?.grant();
  }
  return async <R>(action: () => Promise<R>): Promise<R> => {
    let grant = () => {};
    const granted = new Promise<void>((resolve) => {
      grant = resolve;
    });
    const turn = { grant };
    if (holder) {
      waiting.push(turn);
      for (;;) {
        const ahead: Turn | null = holder;
        if (await within(granted, waitMs)) break;
        pass(ahead);
      }
    } else {
      holder = turn;
    }
    try {
      return await action();
    } finally {
      pass(turn);
    }
  };
}
