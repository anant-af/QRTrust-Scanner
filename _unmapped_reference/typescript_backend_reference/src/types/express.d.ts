declare global {
  namespace Express {
    interface Request {
      /** Set by `requestIdMiddleware` on every request. */
      requestId: string;
    }
  }
}

export {};
