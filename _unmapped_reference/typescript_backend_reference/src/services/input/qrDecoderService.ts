import { extname } from "node:path";
import { fileURLToPath } from "node:url";
import { Worker } from "node:worker_threads";
import sharp from "sharp";
import { errors } from "../../utils/errors.js";
import { errorMessage } from "../../utils/abort.js";
import type { WorkerInput, WorkerOutput } from "./qrDecodeWorker.js";

export type QrDecodeResult =
  | { success: true; payload: string }
  | { success: false; reason: string };

export interface QrDecoder {
  decode(image: Buffer): Promise<QrDecodeResult>;
}

export interface QrDecoderOptions {
  /** Reject (before decoding) images with more pixels than this: decompression-bomb guard. */
  maxInputPixels: number;
  /** Longest side after downscaling. Images are never enlarged. */
  maxDimension: number;
  timeoutMs: number;
  concurrency: number;
  maxQueued: number;
}

const UNREADABLE = "QR code could not be decoded from the supplied image.";

// Resolves to `qrDecodeWorker.ts` under tsx and to `qrDecodeWorker.js` in the compiled build.
const WORKER_URL = new URL(`./qrDecodeWorker${extname(fileURLToPath(import.meta.url))}`, import.meta.url);

export function createQrDecoder(options: QrDecoderOptions): QrDecoder {
  const runInWorker = createBoundedRunner(options);

  async function rasterize(image: Buffer): Promise<WorkerInput> {
    try {
      const { data, info } = await sharp(image, { limitInputPixels: options.maxInputPixels })
        .rotate()
        .resize({
          width: options.maxDimension,
          height: options.maxDimension,
          fit: "inside",
          withoutEnlargement: true
        })
        .ensureAlpha()
        .raw()
        .toBuffer({ resolveWithObject: true });

      // sharp's buffer is backed by external native memory, which cannot be transferred to a
      // worker. Copy once into a plain ArrayBuffer; after the downscale above this is <= ~10 MB.
      const pixels = new Uint8Array(data.byteLength);
      pixels.set(data);

      return { pixels: pixels.buffer, width: info.width, height: info.height };
    } catch (error) {
      throw errors.invalidRequest("The supplied image could not be processed.", {
        reason: errorMessage(error)
      });
    }
  }

  return {
    async decode(image) {
      if (!Buffer.isBuffer(image) || image.length === 0) {
        throw errors.invalidRequest("QR image is empty.");
      }

      const output = await runInWorker(await rasterize(image));

      if (output === "TIMEOUT") return { success: false, reason: "QR decoding timed out." };
      return output.found ? { success: true, payload: output.payload } : { success: false, reason: UNREADABLE };
    }
  };
}

/**
 * Runs each job in a short-lived worker, with at most `concurrency` running at once, a bounded
 * wait queue (excess load is shed with 503 rather than buffered without limit) and a hard
 * timeout after which the worker is terminated.
 */
function createBoundedRunner({ concurrency, maxQueued, timeoutMs }: QrDecoderOptions) {
  let active = 0;
  const waiting: Array<() => void> = [];

  const acquire = async (): Promise<void> => {
    if (active < concurrency) {
      active += 1;
      return;
    }
    if (waiting.length >= maxQueued) throw errors.busy();
    // The releasing job hands its slot straight to us, so `active` is unchanged.
    await new Promise<void>((resolve) => waiting.push(resolve));
  };

  const release = (): void => {
    const next = waiting.shift();
    if (next) next();
    else active -= 1;
  };

  const spawn = (job: WorkerInput) =>
    new Promise<WorkerOutput | "TIMEOUT">((resolve, reject) => {
      const worker = new Worker(WORKER_URL, { workerData: job, transferList: [job.pixels] });
      let settled = false;

      const finish = (settle: () => void) => {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        void worker.terminate();
        settle();
      };

      const timer = setTimeout(() => finish(() => resolve("TIMEOUT")), timeoutMs);
      worker.once("message", (message: WorkerOutput) => finish(() => resolve(message)));
      worker.once("error", (error) => finish(() => reject(error)));
      worker.once("exit", (code) =>
        finish(() => reject(new Error(`QR decode worker exited unexpectedly (code ${code}).`)))
      );
    });

  return async (job: WorkerInput) => {
    await acquire();
    try {
      return await spawn(job);
    } finally {
      release();
    }
  };
}
