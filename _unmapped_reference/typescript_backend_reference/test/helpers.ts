import type { AddressInfo } from "node:net";
import { createApp } from "../src/app.js";
import { loadEnv, type Env } from "../src/config/env.js";
import { createContainer } from "../src/container.js";
import { silentLogger } from "../src/utils/logger.js";

export interface TestServer {
  baseUrl: string;
  env: Env;
  close(): Promise<void>;
}

/** Boots the real app + container on an ephemeral port. */
export async function startTestServer(envOverrides: Record<string, string> = {}): Promise<TestServer> {
  const env = loadEnv({ NODE_ENV: "test", RATE_LIMIT_MAX: "0", ...envOverrides });
  const container = createContainer(env, silentLogger);
  const app = createApp({ env, analysisService: container.analysisService, logger: silentLogger });

  const server = await new Promise<import("node:http").Server>((resolve) => {
    const s = app.listen(0, "127.0.0.1", () => resolve(s));
  });
  const { port } = server.address() as AddressInfo;

  return {
    baseUrl: `http://127.0.0.1:${port}${env.apiPrefix}`,
    env,
    close: async () => {
      await new Promise<void>((resolve) => {
        server.close(() => resolve());
        server.closeAllConnections();
      });
      await container.shutdown();
    }
  };
}

export const postJson = (baseUrl: string, body: unknown, headers: Record<string, string> = {}) =>
  fetch(`${baseUrl}/scan/analyze`, {
    method: "POST",
    headers: { "content-type": "application/json", ...headers },
    body: JSON.stringify(body)
  });
