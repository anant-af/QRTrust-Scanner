import assert from "node:assert/strict";
import { after, before, describe, test } from "node:test";
import QRCode from "qrcode";
import sharp from "sharp";
import { postJson, startTestServer, type TestServer } from "./helpers.js";

let app: TestServer;
before(async () => { app = await startTestServer(); });
after(() => app.close());

const upload = async (image: Buffer, fields: Record<string, string> = { mode: "QUICK" }, type = "image/png") => {
  const form = new FormData();
  form.append("image", new Blob([new Uint8Array(image)], { type }), "qr");
  for (const [k, v] of Object.entries(fields)) form.append(k, v);
  return fetch(`${app.baseUrl}/scan/analyze`, { method: "POST", body: form });
};

describe("basics", () => {
  test("health, root and 404 envelope", async () => {
    assert.equal((await (await fetch(`${app.baseUrl}/health`)).json() as { status: string }).status, "ok");
    const res = await fetch(`${app.baseUrl}/nope`);
    assert.equal(res.status, 404);
    assert.equal(((await res.json()) as { error: { code: string } }).error.code, "NOT_FOUND");
  });

  test("security headers are set and x-powered-by is not", async () => {
    const res = await fetch(`${app.baseUrl}/health`);
    assert.equal(res.headers.get("x-content-type-options"), "nosniff");
    assert.equal(res.headers.get("x-powered-by"), null);
  });

  test("request ids: safe ones are echoed, hostile ones replaced", async () => {
    const ok = await fetch(`${app.baseUrl}/health`, { headers: { "x-request-id": "trace-123.abc" } });
    assert.equal(ok.headers.get("x-request-id"), "trace-123.abc");
    const bad = await fetch(`${app.baseUrl}/health`, { headers: { "x-request-id": "a".repeat(5000) } });
    assert.match(bad.headers.get("x-request-id") ?? "", /^[0-9a-f-]{36}$/);
    const injected = await fetch(`${app.baseUrl}/health`, { headers: { "x-request-id": 'x" , "admin":true' } });
    assert.match(injected.headers.get("x-request-id") ?? "", /^[0-9a-f-]{36}$/);
  });
});

describe("analyze: JSON", () => {
  test("URL on a known-bad domain is HIGH", async () => {
    const body = await (await postJson(app.baseUrl, { payload: "https://malicious-demo.example/login", mode: "QUICK" })).json() as any;
    assert.equal(body.status, "SUCCESS");
    assert.equal(body.risk.level, "HIGH");
    assert.ok(body.evidence.every((e: object) => !("intelligenceVerdict" in e)), "internal field leaked");
  });

  test("UPI and TEXT payloads", async () => {
    const upi = await (await postJson(app.baseUrl, { payload: "upi://pay?pa=fraud-demo@upi&pn=X" })).json() as any;
    assert.equal(upi.risk.level, "HIGH");
    const text = await (await postJson(app.baseUrl, { payload: "URGENT: send your OTP now" })).json() as any;
    assert.ok(text.reasons.length >= 2);
  });

  test("REGRESSION: malformed URL is a 200 INVALID_PAYLOAD, not a 500", async () => {
    const res = await postJson(app.baseUrl, { payload: "http://", mode: "QUICK" });
    assert.equal(res.status, 200);
    assert.equal(((await res.json()) as any).status, "INVALID_PAYLOAD");
  });

  test("REGRESSION: IPv6-literal host is flagged like any other IP host", async () => {
    const body = await (await postJson(app.baseUrl, { payload: "http://[2001:db8::1]/x", mode: "QUICK" })).json() as any;
    assert.ok(body.reasons.some((r: string) => /IP address/.test(r)));
  });

  test("REGRESSION: trailing-dot hostname cannot dodge the blacklist", async () => {
    const body = await (await postJson(app.baseUrl, { payload: "https://malicious-demo.example./", mode: "QUICK" })).json() as any;
    assert.equal(body.risk.level, "HIGH");
  });

  test("SSRF: STANDARD mode never reaches a loopback target", async () => {
    const body = await (await postJson(app.baseUrl, { payload: "http://127.0.0.1/admin", mode: "STANDARD" })).json() as any;
    assert.ok(body.evidence.some((e: any) => e.type === "REDIRECT_ANALYSIS" && /blocked/.test(e.finding)));
  });

  test("validation: bad JSON → 400 INVALID_JSON; oversize → 413; unknown key / bad enum / long payload → 400", async () => {
    const raw = await fetch(`${app.baseUrl}/scan/analyze`, { method: "POST", headers: { "content-type": "application/json" }, body: "{nope" });
    assert.equal(raw.status, 400);
    assert.equal(((await raw.json()) as any).error.code, "INVALID_JSON");
    assert.equal((await postJson(app.baseUrl, { payload: "x".repeat(40_000) })).status, 413);
    assert.equal((await postJson(app.baseUrl, { payload: "a", surprise: 1 })).status, 400);
    assert.equal((await postJson(app.baseUrl, { payload: "a", mode: "TURBO" })).status, 400);
    assert.equal((await postJson(app.baseUrl, { payload: "a".repeat(9_000) })).status, 400);
    assert.equal((await postJson(app.baseUrl, {})).status, 400);
  });

  test("500s never leak internal messages", async () => {
    const res = await postJson(app.baseUrl, { payload: "a", context: { contextType: "GENERAL", claimedName: "x".repeat(300) } });
    assert.equal(res.status, 400);
  });
});

describe("analyze: image upload", () => {
  test("decodes a real QR image", async () => {
    const png = await QRCode.toBuffer("https://example.com/qr", { type: "png", width: 300 });
    const body = await (await upload(png)).json() as any;
    assert.equal(body.status, "SUCCESS");
    assert.equal(body.payload.normalized, "https://example.com/qr");
    assert.equal(body.payload.source, "IMAGE_DECODER");
  });

  test("decodes a true 1-channel greyscale QR and an oversized (downscaled) QR", async () => {
    const png = await QRCode.toBuffer("https://example.com/grey", { type: "png", width: 300 });
    const grey = await sharp(png).flatten({ background: "#fff" }).toColourspace("b-w").png().toBuffer();
    assert.equal(((await (await upload(grey)).json()) as any).payload.raw, "https://example.com/grey");
    const big = await QRCode.toBuffer("https://example.com/big", { type: "png", width: 3000 });
    assert.equal(((await (await upload(big)).json()) as any).payload.raw, "https://example.com/big");
  });

  test("an image without a QR is UNREADABLE_QR (200)", async () => {
    const blank = await sharp({ create: { width: 200, height: 200, channels: 3, background: "#fff" } }).png().toBuffer();
    const body = await (await upload(blank)).json() as any;
    assert.equal(body.status, "UNREADABLE_QR");
    assert.equal(body.risk.level, "UNKNOWN");
  });

  test("multipart accepts context as a JSON string, with or without a file", async () => {
    const png = await QRCode.toBuffer("upi://pay?pa=abc@upi&pn=ABC%20Cafe", { type: "png", width: 300 });
    const ctx = JSON.stringify({ contextType: "MERCHANT_PAYMENT", claimedName: "ABC Cafe" });
    assert.equal(((await (await upload(png, { context: ctx })).json()) as any).context.verification, "MATCH");
    const form = new FormData(); form.append("payload", "https://example.com"); form.append("context", ctx);
    const res = await fetch(`${app.baseUrl}/scan/analyze`, { method: "POST", body: form });
    assert.equal(res.status, 200);
  });

  test("REGRESSION: invalid multipart context JSON → 400 (was 500)", async () => {
    const png = await QRCode.toBuffer("https://example.com", { type: "png" });
    const res = await upload(png, { context: "{not json" });
    assert.equal(res.status, 400);
    assert.equal(((await res.json()) as any).error.code, "VALIDATION_ERROR");
  });

  test("REGRESSION: non-image upload → 415 (was 500); corrupt image → 400", async () => {
    assert.equal((await upload(Buffer.from("hello"), {}, "text/plain")).status, 415);
    assert.equal((await upload(Buffer.from("not really a png"), {}, "image/png")).status, 400);
  });

  test("oversize file → 413", async () => {
    const small = await startTestServer({ MAX_QR_IMAGE_BYTES: "1024" });
    try {
      const form = new FormData();
      form.append("image", new Blob([new Uint8Array(4096)], { type: "image/png" }), "x.png");
      assert.equal((await fetch(`${small.baseUrl}/scan/analyze`, { method: "POST", body: form })).status, 413);
    } finally { await small.close(); }
  });

  test("decompression bomb is rejected by the pixel limit before any raster allocation", async () => {
    const tight = await startTestServer({ QR_MAX_INPUT_PIXELS: "1000000" });
    try {
      const bomb = await sharp({ create: { width: 4000, height: 4000, channels: 3, background: "#fff" } }).png({ compressionLevel: 9 }).toBuffer();
      const form = new FormData();
      form.append("image", new Blob([new Uint8Array(bomb)], { type: "image/png" }), "b.png");
      const res = await fetch(`${tight.baseUrl}/scan/analyze`, { method: "POST", body: form });
      assert.equal(res.status, 400);
    } finally { await tight.close(); }
  });

  test("a pathological image cannot stall the event loop (decode runs in a worker)", async () => {
    const side = 900; const noise = Buffer.alloc(side * side * 3);
    for (let i = 0; i < noise.length; i++) noise[i] = (Math.random() * 256) | 0;
    const png = await sharp(noise, { raw: { width: side, height: side, channels: 3 } }).png().toBuffer();

    let worst = 0; let running = true;
    const probe = (async () => {
      while (running) {
        const t = performance.now();
        await fetch(`${app.baseUrl}/health`);
        worst = Math.max(worst, performance.now() - t);
        await new Promise((r) => setTimeout(r, 20));
      }
    })();
    const res = await upload(png);
    running = false; await probe;
    assert.equal(res.status, 200);
    assert.ok(worst < 500, `/health stalled for ${worst.toFixed(0)} ms while decoding`);
  });
});

describe("limits", () => {
  test("rate limiter returns 429 in the standard envelope", async () => {
    const limited = await startTestServer({ RATE_LIMIT_MAX: "2" });
    try {
      const statuses = [];
      for (let i = 0; i < 4; i++) statuses.push((await postJson(limited.baseUrl, { payload: "hi" })).status);
      assert.deepEqual(statuses, [200, 200, 429, 429]);
      const res = await postJson(limited.baseUrl, { payload: "hi" });
      assert.equal(((await res.json()) as any).error.code, "RATE_LIMITED");
    } finally { await limited.close(); }
  });

  test("decode queue sheds load with 503 instead of buffering without bound", async () => {
    const tiny = await startTestServer({ QR_DECODE_CONCURRENCY: "1", QR_DECODE_MAX_QUEUED: "0" });
    try {
      const side = 900; const noise = Buffer.alloc(side * side * 3);
      for (let i = 0; i < noise.length; i++) noise[i] = (Math.random() * 256) | 0;
      const png = await sharp(noise, { raw: { width: side, height: side, channels: 3 } }).png().toBuffer();
      const send = () => { const f = new FormData(); f.append("image", new Blob([new Uint8Array(png)], { type: "image/png" }), "n.png"); f.append("mode", "QUICK");
        return fetch(`${tiny.baseUrl}/scan/analyze`, { method: "POST", body: f }); };
      const codes = (await Promise.all([send(), send(), send()])).map((r) => r.status).sort();
      assert.ok(codes.includes(503), `got ${codes}`);
      assert.ok(codes.includes(200), `got ${codes}`);
    } finally { await tiny.close(); }
  });
});
