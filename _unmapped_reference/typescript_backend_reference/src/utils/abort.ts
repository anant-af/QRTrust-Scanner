/**
 * Rejects as soon as `signal` aborts, even if `promise` never settles. This is what lets a
 * hung third-party provider be abandoned instead of holding a request open indefinitely.
 */
export function abortable<T>(promise: Promise<T>, signal: AbortSignal): Promise<T> {
  return new Promise<T>((resolve, reject) => {
    if (signal.aborted) {
      reject(signal.reason);
      return;
    }

    const onAbort = () => reject(signal.reason);
    signal.addEventListener("abort", onAbort, { once: true });

    promise
      .then(resolve, reject)
      .finally(() => signal.removeEventListener("abort", onAbort));
  });
}

export const isTimeoutError = (error: unknown): boolean =>
  error instanceof Error && error.name === "TimeoutError";

export const errorMessage = (error: unknown): string =>
  error instanceof Error ? error.message : String(error);
