import assert from "node:assert/strict";
import test from "node:test";
import { loadEnv } from "../src/config/env.js";

test("defaults", () => {
  const env = loadEnv({});
  assert.equal(env.port, 5000);
  assert.equal(env.redirect.maxHops, 5);
  assert.deepEqual([...env.redirect.allowedPorts], [80, 443]);
  assert.equal(env.redirect.allowPrivateAddresses, false);
});

test("REGRESSION: blank values fall back to defaults instead of becoming 0", () => {
  const env = loadEnv({ PORT: "", MAX_REDIRECT_HOPS: "", ENABLE_REDIRECT_ANALYSIS: "" });
  assert.equal(env.port, 5000);
  assert.equal(env.redirect.maxHops, 5);
  assert.equal(env.redirect.enabled, true);
});

test("invalid values fail fast with every problem listed", () => {
  assert.throws(() => loadEnv({ PORT: "abc", DEFAULT_ANALYSIS_MODE: "TURBO", ENABLE_REDIRECT_ANALYSIS: "ture" }),
    (e: Error) => /PORT/.test(e.message) && /DEFAULT_ANALYSIS_MODE/.test(e.message) && /ENABLE_REDIRECT_ANALYSIS/.test(e.message));
  assert.throws(() => loadEnv({ PORT: "70000" }), /PORT/);
});
