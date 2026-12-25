export type JudgeFailureCode =
  | "JUDGE_QUEUE_SATURATED" | "JUDGE_TIMEOUT" | "JUDGE_CANCELLED"
  | "JUDGE_QUOTA_EXHAUSTED" | "JUDGE_AUTHENTICATION_FAILED"
  | "JUDGE_INVALID_REQUEST" | "JUDGE_UNAVAILABLE" | "JUDGE_REQUEST_FAILED";

export class JudgeRequestError extends Error {
  constructor(public readonly code: JudgeFailureCode, public readonly retryAfterMs = 0) {
    super(code);
    this.name = "JudgeRequestError";
  }
}

export function classifyProviderFailure(error: any): JudgeFailureCode {
  if (error instanceof JudgeRequestError) return error.code;
  const status = Number(error?.status ?? error?.code ?? error?.response?.status);
  const message = error instanceof Error ? error.message : String(error);
  if (status === 429 || /RESOURCE_EXHAUSTED|quota exceeded/i.test(message)) return "JUDGE_QUOTA_EXHAUSTED";
  if (status === 401 || status === 403 || /UNAUTHENTICATED|API.?KEY.*invalid/i.test(message)) return "JUDGE_AUTHENTICATION_FAILED";
  if (status === 400 || status === 404 || /INVALID_ARGUMENT|NOT_FOUND/i.test(message)) return "JUDGE_INVALID_REQUEST";
  if (error?.name === "AbortError" || /abort|timeout/i.test(message)) return "JUDGE_TIMEOUT";
  if (status >= 500 || /UNAVAILABLE|ECONNRESET|ETIMEDOUT|fetch failed/i.test(message)) return "JUDGE_UNAVAILABLE";
  return "JUDGE_REQUEST_FAILED";
}

export function providerRetryDelayMs(error: any): number {
  const headers = error?.response?.headers ?? error?.headers;
  const retryAfter = typeof headers?.get === "function" ? headers.get("retry-after") : headers?.["retry-after"];
  if (retryAfter) {
    const seconds = Number(retryAfter);
    const delay = Number.isFinite(seconds) ? seconds * 1000 : Date.parse(retryAfter) - Date.now();
    if (delay > 0) return Math.min(delay, 3_600_000);
  }
  for (const detail of Array.isArray(error?.details) ? error.details : []) {
    const delay = Number.parseFloat(detail?.retryDelay);
    if (Number.isFinite(delay) && delay > 0) return Math.min(delay * 1000, 3_600_000);
  }
  return 60_000;
}

interface PendingJob {
  start: () => void;
  cancel: () => void;
  enqueuedAt: number;
}

interface Circuit {
  failures: number;
  until: number;
  reason: JudgeFailureCode;
  probeInFlight: boolean;
}

export interface JudgeSchedulerOptions {
  concurrency: number;
  maxQueued: number;
  failureThreshold?: number;
  cooldownMs?: number;
  backoffMs?: number;
}

/** Process-local provider capacity. Contains counters and circuit state only;
 * request content is held only by a bounded pending operation and never logged. */
export class JudgeScheduler {
  private active = 0;
  private readonly queue: PendingJob[] = [];
  private readonly circuits = new Map<string, Circuit>();
  private readonly counts = { completed: 0, failed: 0, rejected: 0, cancelled: 0, timedOut: 0, retries: 0 };
  private lastSuccessAt: string | null = null;
  private lastFailureAt: string | null = null;

  constructor(private readonly options: JudgeSchedulerOptions) {
    if (!Number.isInteger(options.concurrency) || options.concurrency < 1 ||
        !Number.isInteger(options.maxQueued) || options.maxQueued < 0) {
      throw new Error("Invalid judge queue capacity");
    }
  }

  snapshot(model: string) {
    const circuit = this.circuits.get(model);
    return {
      active: this.active, queued: this.queue.length,
      oldestQueueAgeMs: this.queue.length
        ? Math.max(0, Date.now() - this.queue[0].enqueuedAt)
        : 0,
      concurrency: this.options.concurrency, maxQueued: this.options.maxQueued,
      ...this.counts,
      lastSuccessAt: this.lastSuccessAt, lastFailureAt: this.lastFailureAt,
      circuit: !circuit || (!circuit.until && !circuit.probeInFlight) ? "CLOSED"
        : circuit.probeInFlight ? "HALF_OPEN" : "OPEN",
      circuitReason: circuit?.until ? circuit.reason : null,
      retryAfterMs: circuit ? Math.max(0, circuit.until - Date.now()) : 0,
    };
  }

  isQuotaExhausted(model: string): boolean {
    const circuit = this.circuits.get(model);
    return !!circuit && circuit.reason === "JUDGE_QUOTA_EXHAUSTED" && circuit.until > Date.now();
  }

  private enterCircuit(model: string): void {
    const circuit = this.circuits.get(model);
    if (!circuit?.until) return;
    if (circuit.until > Date.now() || circuit.probeInFlight) {
      throw new JudgeRequestError(circuit.reason, Math.max(0, circuit.until - Date.now()));
    }
    circuit.probeInFlight = true;
  }

  private recordFailure(model: string, error: unknown): JudgeFailureCode {
    const reason = classifyProviderFailure(error);
    if (reason === "JUDGE_CANCELLED" || reason === "JUDGE_INVALID_REQUEST") {
      const circuit = this.circuits.get(model);
      if (circuit?.probeInFlight) this.circuits.delete(model);
      return reason;
    }
    const previous = this.circuits.get(model);
    const failures = (previous?.failures || 0) + 1;
    const immediate = reason === "JUDGE_QUOTA_EXHAUSTED" || reason === "JUDGE_AUTHENTICATION_FAILED";
    const shouldOpen = immediate || previous?.probeInFlight || failures >= (this.options.failureThreshold ?? 3);
    this.circuits.set(model, {
      failures,
      until: shouldOpen ? Date.now() + (reason === "JUDGE_QUOTA_EXHAUSTED"
        ? providerRetryDelayMs(error) : this.options.cooldownMs ?? 30_000) : 0,
      reason, probeInFlight: false,
    });
    return reason;
  }

  run<T>(model: string, operation: (signal: AbortSignal) => Promise<T>, options: {
    timeoutMs: number;
    maxAttempts?: number;
    signal?: AbortSignal;
  }): Promise<T> {
    if (options.signal?.aborted) return Promise.reject(new JudgeRequestError("JUDGE_CANCELLED"));
    const circuit = this.circuits.get(model);
    if (circuit && (circuit.until > Date.now() || circuit.probeInFlight)) {
      this.counts.rejected++;
      return Promise.reject(new JudgeRequestError(circuit.reason, Math.max(0, circuit.until - Date.now())));
    }
    if (this.active >= this.options.concurrency && this.queue.length >= this.options.maxQueued) {
      this.counts.rejected++;
      return Promise.reject(new JudgeRequestError("JUDGE_QUEUE_SATURATED"));
    }

    const controller = new AbortController();
    const deadline = Date.now() + Math.max(1, options.timeoutMs);
    return new Promise<T>((resolve, reject) => {
      let settled = false;
      let started = false;
      const cleanup = () => {
        clearTimeout(timer);
        options.signal?.removeEventListener("abort", externalAbort);
      };
      const fail = (error: unknown) => {
        if (settled) return;
        settled = true;
        this.counts.failed++;
        this.lastFailureAt = new Date().toISOString();
        cleanup();
        reject(error);
      };
      const abort = (code: "JUDGE_CANCELLED" | "JUDGE_TIMEOUT") => {
        if (settled) return;
        controller.abort();
        if (code === "JUDGE_CANCELLED") this.counts.cancelled++;
        else this.counts.timedOut++;
        if (!started) {
          const index = this.queue.indexOf(job);
          if (index >= 0) this.queue.splice(index, 1);
        }
        fail(new JudgeRequestError(code));
      };
      const externalAbort = () => abort("JUDGE_CANCELLED");
      const timer = setTimeout(() => abort("JUDGE_TIMEOUT"), Math.max(1, options.timeoutMs));
      const job: PendingJob = {
        enqueuedAt: Date.now(),
        cancel: () => abort("JUDGE_CANCELLED"),
        start: () => {
          if (settled) return;
          started = true;
          this.active++;
          const execute = async () => {
            const attempts = Math.min(4, Math.max(1, options.maxAttempts ?? 4));
            for (let attempt = 0; attempt < attempts; attempt++) {
              if (controller.signal.aborted) throw new JudgeRequestError("JUDGE_CANCELLED");
              this.enterCircuit(model);
              try {
                const result = await operation(controller.signal);
                this.circuits.delete(model);
                return result;
              } catch (error) {
                if (controller.signal.aborted) {
                  const circuit = this.circuits.get(model);
                  if (circuit?.probeInFlight) {
                    circuit.probeInFlight = false;
                    circuit.until = Date.now() + (this.options.cooldownMs ?? 30_000);
                  }
                  throw new JudgeRequestError("JUDGE_CANCELLED");
                }
                const reason = classifyProviderFailure(error);
                const recoveryProbe = this.circuits.get(model)?.probeInFlight === true;
                // Count a provider operation against the circuit only after its
                // bounded retries are exhausted. Otherwise one request could
                // open the circuit by consuming several retry attempts. A
                // half-open recovery probe remains single-attempt by design.
                const canRetry = reason === "JUDGE_UNAVAILABLE"
                  && attempt + 1 < attempts
                  && !recoveryProbe;
                if (!canRetry) {
                  this.recordFailure(model, error);
                  throw error;
                }
                const delay = Math.round((this.options.backoffMs ?? 1_000) * 2 ** attempt * (0.5 + Math.random()));
                if (Date.now() + delay >= deadline) throw new JudgeRequestError("JUDGE_TIMEOUT");
                this.counts.retries++;
                await new Promise<void>((done, stop) => {
                  const cancel = () => { clearTimeout(retryTimer); stop(new JudgeRequestError("JUDGE_CANCELLED")); };
                  const retryTimer = setTimeout(() => { controller.signal.removeEventListener("abort", cancel); done(); }, delay);
                  controller.signal.addEventListener("abort", cancel, { once: true });
                });
              }
            }
            throw new JudgeRequestError("JUDGE_REQUEST_FAILED");
          };
          execute().then((value) => {
            if (settled) return;
            settled = true;
            this.counts.completed++;
            this.lastSuccessAt = new Date().toISOString();
            cleanup();
            resolve(value);
          }, fail).finally(() => {
            // Keep capacity occupied until the transport actually settles, even
            // if it ignores abort. Otherwise timed-out calls create hidden load.
            this.active--;
            while (this.active < this.options.concurrency && this.queue.length) this.queue.shift()!.start();
          });
        },
      };
      options.signal?.addEventListener("abort", externalAbort, { once: true });
      if (this.active < this.options.concurrency) job.start();
      else this.queue.push(job);
    });
  }
}
