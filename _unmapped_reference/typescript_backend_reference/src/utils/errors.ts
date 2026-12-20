export class AppError extends Error {
  readonly code: string;
  readonly statusCode: number;
  readonly details?: unknown;

  constructor(code: string, message: string, statusCode = 500, details?: unknown) {
    super(message);
    this.name = "AppError";
    this.code = code;
    this.statusCode = statusCode;
    this.details = details;
  }
}

/** Factory helpers keep error codes and HTTP statuses defined in exactly one place. */
export const errors = {
  invalidRequest: (message: string, details?: unknown) =>
    new AppError("INVALID_REQUEST", message, 400, details),
  validation: (message: string, details?: unknown) =>
    new AppError("VALIDATION_ERROR", message, 400, details),
  unsupportedMediaType: (message: string, details?: unknown) =>
    new AppError("UNSUPPORTED_MEDIA_TYPE", message, 415, details),
  fileTooLarge: (message: string, details?: unknown) =>
    new AppError("FILE_TOO_LARGE", message, 413, details),
  rateLimited: () => new AppError("RATE_LIMITED", "Too many requests. Please retry later.", 429),
  busy: () => new AppError("SERVICE_BUSY", "The service is busy. Please retry shortly.", 503),
  internal: (message: string, details?: unknown) =>
    new AppError("INTERNAL_ERROR", message, 500, details)
};
