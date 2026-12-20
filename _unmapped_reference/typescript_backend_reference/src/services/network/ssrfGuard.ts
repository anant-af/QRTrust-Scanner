import dns from "node:dns";
import { BlockList, isIP, type LookupFunction } from "node:net";
import { stripIpv6Brackets } from "../../utils/hostname.js";

/**
 * SSRF defences for any server-side fetch of an attacker-influenced URL.
 *
 * Two layers, because neither is sufficient alone:
 *  1. `assertSafeDestination` – cheap, synchronous pre-flight (scheme, port, IP literals).
 *  2. `guardedLookup`         – validates every resolved address at *connect time*. Because
 *     the check happens inside the very DNS lookup the socket uses, there is no gap between
 *     "check" and "use" for a DNS-rebinding attack to exploit.
 */

export class SsrfBlockedError extends Error {
  readonly code = "SSRF_BLOCKED";

  constructor(message: string) {
    super(message);
    this.name = "SsrfBlockedError";
  }
}

const NON_PUBLIC = new BlockList();

const IPV4_RANGES: ReadonlyArray<readonly [string, number]> = [
  ["0.0.0.0", 8], // "this" network
  ["10.0.0.0", 8], // RFC 1918
  ["100.64.0.0", 10], // carrier-grade NAT
  ["127.0.0.0", 8], // loopback
  ["169.254.0.0", 16], // link-local, incl. cloud metadata 169.254.169.254
  ["172.16.0.0", 12], // RFC 1918
  ["192.0.0.0", 24], // IETF protocol assignments
  ["192.0.2.0", 24], // TEST-NET-1
  ["192.88.99.0", 24], // 6to4 relay anycast
  ["192.168.0.0", 16], // RFC 1918
  ["198.18.0.0", 15], // benchmarking
  ["198.51.100.0", 24], // TEST-NET-2
  ["203.0.113.0", 24], // TEST-NET-3
  ["224.0.0.0", 4], // multicast
  ["240.0.0.0", 4] // reserved + broadcast
];

const IPV6_RANGES: ReadonlyArray<readonly [string, number]> = [
  ["::", 96], // unspecified, loopback and deprecated IPv4-compatible
  ["64:ff9b::", 96], // NAT64 (embeds an IPv4 address)
  ["100::", 64], // discard-only
  ["2001::", 32], // Teredo
  ["2001:db8::", 32], // documentation
  ["2002::", 16], // 6to4 (embeds an IPv4 address)
  ["fc00::", 7], // unique local
  ["fe80::", 10], // link-local
  ["ff00::", 8] // multicast
];

for (const [network, prefix] of IPV4_RANGES) NON_PUBLIC.addSubnet(network, prefix, "ipv4");
for (const [network, prefix] of IPV6_RANGES) NON_PUBLIC.addSubnet(network, prefix, "ipv6");

/** True only for a syntactically valid IP that is not in any reserved/private range. */
export function isPublicIp(address: string): boolean {
  const family = isIP(address);
  if (family === 0) return false;
  // BlockList folds IPv4-mapped IPv6 (::ffff:a.b.c.d) onto the IPv4 rules for us.
  return !NON_PUBLIC.check(address, family === 4 ? "ipv4" : "ipv6");
}

export interface DestinationPolicy {
  readonly allowedPorts: ReadonlySet<number>;
  /** DEV/TEST ONLY. Disables the address checks (not the scheme/port checks). */
  readonly allowPrivateAddresses: boolean;
}

/** Throws `SsrfBlockedError` unless `url` is an http(s) URL the policy permits contacting. */
export function assertSafeDestination(url: URL, policy: DestinationPolicy): void {
  if (url.protocol !== "http:" && url.protocol !== "https:") {
    throw new SsrfBlockedError(`Scheme ${url.protocol} is not allowed.`);
  }

  const port = url.port === "" ? (url.protocol === "https:" ? 443 : 80) : Number(url.port);
  if (!policy.allowedPorts.has(port)) {
    throw new SsrfBlockedError(`Port ${port} is not allowed.`);
  }

  if (url.username !== "" || url.password !== "") {
    throw new SsrfBlockedError("URLs with embedded credentials are not allowed.");
  }

  // `connect()` never consults DNS for IP literals, so they must be vetted here.
  const host = stripIpv6Brackets(url.hostname);
  if (!policy.allowPrivateAddresses && isIP(host) !== 0 && !isPublicIp(host)) {
    throw new SsrfBlockedError("Destination address is not publicly routable.");
  }
}

/**
 * A drop-in `lookup` for `net.connect` / undici that refuses to hand back any non-public
 * address. If a hostname resolves to a *mix* of public and private records the whole lookup
 * is rejected, since the resolver (not us) would otherwise pick which one is dialled.
 */
export function createGuardedLookup(allowPrivateAddresses: boolean): LookupFunction {
  return (hostname, options, callback) => {
    dns.lookup(hostname, { ...options, all: true }, (error, addresses) => {
      if (error) {
        callback(error, "", 0);
        return;
      }

      if (!allowPrivateAddresses) {
        const blocked = addresses.find((entry) => !isPublicIp(entry.address));
        if (blocked) {
          callback(new SsrfBlockedError(`${hostname} resolves to a non-public address.`), "", 0);
          return;
        }
      }

      if (options.all) {
        callback(null, addresses);
        return;
      }

      const [first] = addresses;
      if (!first) {
        callback(new SsrfBlockedError(`${hostname} did not resolve.`), "", 0);
        return;
      }
      callback(null, first.address, first.family);
    });
  };
}
