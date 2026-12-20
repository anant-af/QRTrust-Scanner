import type { ParsedUrl } from "../../types/domain.js";

export function parseAndNormalizeUrl(raw: string): ParsedUrl {
  const url = new URL(raw);

  if (url.protocol !== "http:" && url.protocol !== "https:") {
    throw new Error("Only HTTP and HTTPS URLs are supported.");
  }

  return {
    href: url.toString(),
    protocol: url.protocol,
    hostname: url.hostname.toLowerCase(),
    port: url.port || null,
    pathname: url.pathname || "/",
    search: url.search,
    hashPresent: url.hash !== ""
  };
}
