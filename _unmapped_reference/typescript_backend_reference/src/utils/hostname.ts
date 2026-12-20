/** `URL.hostname` keeps the brackets around IPv6 literals (`[::1]`); `net.isIP` does not accept them. */
export const stripIpv6Brackets = (hostname: string): string =>
  hostname.startsWith("[") && hostname.endsWith("]") ? hostname.slice(1, -1) : hostname;
