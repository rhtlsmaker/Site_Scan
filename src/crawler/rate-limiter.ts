function sleep(ms: number): Promise<void> {
  return new Promise((resolve) => {
    setTimeout(resolve, ms);
  });
}

/**
 * Per-host minimum-interval rate limiting combined with a global concurrency cap.
 *
 * `acquire(hostname)` resolves once a concurrency slot is free and the per-host
 * `rateLimitMs` interval since the previous request has elapsed. The slot is reserved
 * synchronously (before any rate-limit wait) so the concurrency bound can never be
 * exceeded. Callers MUST pair every successful `acquire` with a `release`.
 */
export class HostRateLimiter {
  private readonly rateLimitMs: number;
  private readonly maxConcurrency: number;
  private lastRequestAt = new Map<string, number>();
  private inFlight = 0;

  constructor(rateLimitMs: number, maxConcurrency: number) {
    this.rateLimitMs = Math.max(0, rateLimitMs);
    this.maxConcurrency = Math.max(1, maxConcurrency);
  }

  async acquire(hostname: string): Promise<void> {
    while (this.inFlight >= this.maxConcurrency) {
      await sleep(10);
    }
    // Reserve the slot synchronously — no await between the check above and this line.
    this.inFlight += 1;

    const last = this.lastRequestAt.get(hostname);
    if (last !== undefined) {
      const waitMs = last + this.rateLimitMs - Date.now();
      if (waitMs > 0) {
        await sleep(waitMs);
      }
    }
    this.lastRequestAt.set(hostname, Date.now());
  }

  release(): void {
    this.inFlight = Math.max(0, this.inFlight - 1);
  }
}
