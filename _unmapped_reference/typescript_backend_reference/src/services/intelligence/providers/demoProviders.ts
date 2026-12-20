import { createStaticIndicatorProvider } from "./staticIndicatorProvider.js";

const NO_DEMO_MATCH = { source: "demo-mock", meaning: "No configured demo indicator matched." };
const DEMO_MATCH = { matchedDemoIndicator: true };

export const mockReputationProvider = createStaticIndicatorProvider({
  name: "MOCK_REPUTATION",
  supports: ["DOMAIN"],
  malicious: new Set(["malicious-demo.example", "phishing-demo.example"]),
  suspicious: new Set(["suspicious-demo.example"]),
  maliciousDetails: DEMO_MATCH,
  noMatch: { verdict: "CLEAN", details: NO_DEMO_MATCH }
});

export const mockThreatIntelProvider = createStaticIndicatorProvider({
  name: "MOCK_THREAT_INTEL",
  supports: ["UPI_VPA"],
  malicious: new Set(["fraud-demo@upi", "scam-demo@upi"]),
  suspicious: new Set(["suspicious-demo@upi"]),
  maliciousDetails: DEMO_MATCH,
  noMatch: { verdict: "UNKNOWN", details: NO_DEMO_MATCH }
});

const INTERNAL_SOURCE = "in-memory-demo-blacklist";

/** Placeholder for the MongoDB-backed `ThreatIndicators` collection. */
export const internalThreatProvider = createStaticIndicatorProvider({
  name: "INTERNAL_THREAT_DB",
  supports: ["DOMAIN", "UPI_VPA"],
  malicious: new Set<string>(),
  maliciousDetails: { source: INTERNAL_SOURCE },
  noMatch: { verdict: "UNKNOWN", details: { source: INTERNAL_SOURCE, matched: false } }
});
