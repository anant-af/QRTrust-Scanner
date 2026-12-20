import { Agent, fetch as undiciFetch } from "undici";
import type { RedirectTrace } from "../../types/domain.js";
import { errorMessage, isTimeoutError } from "../../utils/abort.js";
import {
  assertSafeDestination,
  createGuardedLookup,
  SsrfBlockedError,
  type DestinationPolicy
} from "../network/ssrfGuard.js";

export interface RedirectTracerOptions extends DestinationPolicy {
  readonly enabled: boolean;
  readonly maxHops: number;
  /** Budget for a single request in the chain. */
  readonly hopTimeoutMs: number;
  /** Budget for the whole chain, so N slow hops cannot multiply into N × hopTimeoutMs. */
  readonly totalTimeoutMs: number;
}

export interface RedirectTracer {
  trace(startUrl: string): Promise<RedirectTrace>;
  close(): Promise<void>;
}

const USER_AGENT = "QRTrust-Demo-Analyzer/1.0";

const isRedirectStatus = (status: number): boolean => status >= 300 && status < 400;

function describeFailure(error: unknown): string {
  if (isTimeoutError(error)) return "Redirect analysis timed out.";

  const cause = error instanceof Error ? error.cause : undefined;
  if (error instanceof SsrfBlockedError || cause instanceof SsrfBlockedError) {
    return "Redirect analysis was blocked by the network safety policy.";
  }

  return `Redirect analysis failed: ${errorMessage(error)}`;
}

/**
 * Follows a redirect chain hop by hop with `HEAD` requests, never letting the HTTP client
 * follow redirects itself so that every hop is individually validated by the SSRF guard.
 */
export function createRedirectTracer(options: RedirectTracerOptions): RedirectTracer {
  // One pooled agent for the process: connection reuse, and a single place the guard is wired in.
  const dispatcher = new Agent({
    connect: { lookup: createGuardedLookup(options.allowPrivateAddresses) },
    keepAliveTimeout: 1_000,
    keepAliveMaxTimeout: 5_000
  });

  async function trace(startUrl: string): Promise<RedirectTrace> {
    if (!options.enabled) {
      return {
        status: "UNAVAILABLE",
        redirected: false,
        hops: [],
        finalUrl: startUrl,
        reason: "Redirect analysis is disabled for this analysis mode."
      };
    }

    const hops: RedirectTrace["hops"] = [];
    const deadline = AbortSignal.timeout(options.totalTimeoutMs);
    let currentUrl = startUrl;

    try {
      for (let hop = 0; hop < options.maxHops; hop += 1) {
        assertSafeDestination(new URL(currentUrl), options);

        const response = await undiciFetch(currentUrl, {
          method: "HEAD",
          redirect: "manual",
          dispatcher,
          signal: AbortSignal.any([AbortSignal.timeout(options.hopTimeoutMs), deadline]),
          headers: { "user-agent": USER_AGENT }
        });

        // A HEAD response has no body, but release the socket deterministically regardless.
        await response.body?.cancel().catch(() => undefined);

        const location = response.headers.get("location");
        hops.push({ from: currentUrl, statusCode: response.status, location: location || null });

        if (!location || !isRedirectStatus(response.status)) {
          return { status: "SUCCESS", redirected: hops.length > 1, hops, finalUrl: currentUrl };
        }

        currentUrl = new URL(location, currentUrl).toString();
      }

      return {
        status: "UNAVAILABLE",
        redirected: hops.length > 1,
        hops,
        finalUrl: currentUrl,
        reason: "Maximum redirect hops reached."
      };
    } catch (error) {
      return {
        status: "UNAVAILABLE",
        redirected: hops.length > 0,
        hops,
        finalUrl: currentUrl,
        reason: describeFailure(error)
      };
    }
  }

  return { trace, close: () => dispatcher.close() };
}
