/**
 * Host access for the browser SDK.
 *
 * The SDK is type-checked without the DOM library and must load without
 * throwing wherever its module is imported (server-side rendering included),
 * so every host object is reached through `hostWindow()` and typed loosely.
 *
 * Language level: sources under `src/` are shipped as written (types are
 * stripped, nothing is transpiled), so they stay within ES2017 syntax.
 */

// eslint-disable-next-line @typescript-eslint/no-explicit-any
export type Host = any;

declare const self: Host;

export const SDK_VERSION = '0.1.0';

/** The window of the embedding document, or null outside one (SSR, workers). */
export function hostWindow(): Host | null {
  try {
    if (typeof self === 'object' && self !== null && self.document && self.navigator) return self;
  } catch (e) {
    // Not a browser.
  }
  return null;
}

/** Monotonic milliseconds where available. */
export function clockMs(): number {
  try {
    if (typeof performance === 'object' && performance !== null && typeof performance.now === 'function') {
      return performance.now();
    }
  } catch (e) {
    // Fall through to the wall clock.
  }
  return Date.now();
}

export function pause(ms: number): Promise<void> {
  return new Promise((resolve) => {
    setTimeout(resolve, ms);
  });
}

/**
 * Ends the current task so the page can paint and handle input before the
 * SDK continues. `scheduler.yield()` resumes without the 4 ms clamp browsers
 * put on nested timers.
 */
export function yieldTask(win: Host): Promise<void> {
  try {
    const scheduler = win.scheduler;
    if (scheduler && typeof scheduler.yield === 'function') {
      return Promise.resolve(scheduler.yield()).then(
        () => undefined,
        () => pause(0),
      );
    }
  } catch (e) {
    // Fall through to a timer.
  }
  return pause(0);
}

/**
 * Resolves when the main thread is idle, and no later than ~60 ms from now:
 * `requestIdleCallback` may never fire in a background tab.
 */
export function idle(win: Host): Promise<void> {
  return new Promise((resolve) => {
    let done = false;
    const go = (): void => {
      if (!done) {
        done = true;
        resolve();
      }
    };
    try {
      if (typeof win.requestIdleCallback === 'function') {
        win.requestIdleCallback(go, { timeout: 40 });
        setTimeout(go, 60);
        return;
      }
    } catch (e) {
      // Fall through to a plain task.
    }
    setTimeout(go, 0);
  });
}
