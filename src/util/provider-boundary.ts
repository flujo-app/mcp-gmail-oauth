/** A signal race also bounds provider adapters which fail to settle on abort. */
export async function abortable<T>(promise: Promise<T>, signal: AbortSignal): Promise<T> {
  if (signal.aborted) { void promise.catch(() => undefined); signal.throwIfAborted(); }
  let abort!: () => void;
  const cancelled = new Promise<never>((_resolve, reject) => {
    abort = () => reject(signal.reason ?? new Error('Operation cancelled.'));
    signal.addEventListener('abort', abort, { once: true });
  });
  try { return await Promise.race([promise, cancelled]); }
  finally { signal.removeEventListener('abort', abort); }
}

/** Bound token refresh, code exchange and Google's certificate downloads too. */
export function providerBoundary(signal: AbortSignal) {
  return {
    resolved: async <T>(request: T) => {
      signal.throwIfAborted();
      return { ...request, signal, timeout: 30_000, retry: false,
        retryConfig: { retry: 0 }, maxRedirects: 0, maxContentLength: 32 * 1024 * 1024 };
    },
  };
}
