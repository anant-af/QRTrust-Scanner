import type { Server } from "node:http";
import { createApp } from "./app.js";
import { loadEnv } from "./config/env.js";
import { createContainer } from "./container.js";
import { createLogger } from "./utils/logger.js";

const SHUTDOWN_GRACE_MS = 10_000;

const logger = createLogger();
const env = loadEnv();
const container = createContainer(env, logger);
const app = createApp({ env, analysisService: container.analysisService, logger });

if (env.redirect.allowPrivateAddresses) {
  logger.warn("REDIRECT_ALLOW_PRIVATE_ADDRESSES is enabled: SSRF protection is OFF. Never use in production.");
}

const server = app.listen(env.port, env.host, () => {
  logger.info("QRTrust backend started", {
    host: env.host,
    port: env.port,
    apiPrefix: env.apiPrefix,
    nodeEnv: env.nodeEnv
  });
});

// Slow-client (slowloris) hygiene. `keepAliveTimeout` must exceed the load balancer's idle
// timeout (60 s on most platforms) or the proxy can reuse a socket the app just closed.
server.requestTimeout = 30_000;
server.keepAliveTimeout = 65_000;
server.headersTimeout = 66_000;

let shuttingDown = false;

async function shutdown(reason: string, exitCode: number): Promise<void> {
  if (shuttingDown) return;
  shuttingDown = true;
  logger.info("shutting down", { reason });

  // Hard stop if in-flight requests refuse to finish.
  const forceExit = setTimeout(() => {
    logger.error("graceful shutdown timed out; forcing exit");
    process.exit(1);
  }, SHUTDOWN_GRACE_MS);
  forceExit.unref();

  await closeServer(server);
  await container.shutdown();
  process.exit(exitCode);
}

function closeServer(target: Server): Promise<void> {
  return new Promise((resolve) => {
    target.close(() => resolve()); // stop accepting; wait for in-flight requests
    target.closeIdleConnections(); // don't wait on idle keep-alive sockets
  });
}

process.on("SIGTERM", () => void shutdown("SIGTERM", 0));
process.on("SIGINT", () => void shutdown("SIGINT", 0));

process.on("unhandledRejection", (reason) => {
  logger.error("unhandled promise rejection", { reason: reason instanceof Error ? reason.stack : String(reason) });
  void shutdown("unhandledRejection", 1);
});
process.on("uncaughtException", (error) => {
  logger.error("uncaught exception", { reason: error.stack });
  void shutdown("uncaughtException", 1);
});
