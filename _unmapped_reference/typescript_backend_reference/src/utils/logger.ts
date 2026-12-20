type Level = "info" | "warn" | "error";
type Meta = Record<string, unknown>;

export interface Logger {
  info(message: string, meta?: Meta): void;
  warn(message: string, meta?: Meta): void;
  error(message: string, meta?: Meta): void;
}

/** Structured JSON logs, one object per line (what Render / Datadog / Loki expect). */
export function createLogger(write: (level: Level, line: string) => void = defaultWrite): Logger {
  const emit = (level: Level) => (message: string, meta: Meta = {}) =>
    write(level, JSON.stringify({ level, timestamp: new Date().toISOString(), message, ...meta }));

  return { info: emit("info"), warn: emit("warn"), error: emit("error") };
}

function defaultWrite(level: Level, line: string): void {
  (level === "error" ? console.error : level === "warn" ? console.warn : console.log)(line);
}

export const silentLogger: Logger = { info() {}, warn() {}, error() {} };
