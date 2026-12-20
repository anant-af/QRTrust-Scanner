/**
 * Runs in a worker thread. `jsQR` is synchronous and CPU-bound (≈2.5 s for a 1-megapixel
 * noisy image), so on the main thread a single upload could freeze every other request.
 */
import { parentPort, workerData } from "node:worker_threads";
import jsQRModule from "jsqr";

/**
 * `jsqr` is CommonJS whose runtime default export is the decode function, but its typings
 * declare an ESM-style `default` that NodeNext resolves to the whole module. Narrow cast, once.
 */
type JsQr = (data: Uint8ClampedArray, width: number, height: number) => { data: string } | null;
const jsQR = jsQRModule as unknown as JsQr;

export interface WorkerInput {
  pixels: ArrayBuffer;
  width: number;
  height: number;
}

export type WorkerOutput = { found: true; payload: string } | { found: false };

const { pixels, width, height } = workerData as WorkerInput;
const decoded = jsQR(new Uint8ClampedArray(pixels), width, height);

const output: WorkerOutput = decoded?.data ? { found: true, payload: decoded.data } : { found: false };
parentPort?.postMessage(output);
