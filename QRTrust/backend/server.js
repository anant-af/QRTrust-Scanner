'use strict';
const config = require('./config');
const app = require('./app');
const { connectDb, disconnectDb } = require('./config/db');

async function main() {
  await connectDb();
  const server = app.listen(config.port, () => {
    console.log(`[server] QRTrust backend listening on port ${config.port} (${config.nodeEnv})`);
  });

  const shutdown = async (signal) => {
    console.log(`[server] ${signal} received, shutting down`);
    server.close(async () => {
      await disconnectDb().catch(() => {});
      process.exit(0);
    });
    setTimeout(() => process.exit(1), 10000).unref();
  };
  process.on('SIGINT', () => shutdown('SIGINT'));
  process.on('SIGTERM', () => shutdown('SIGTERM'));
}

main().catch((err) => {
  console.error('[server] Fatal startup error:', err.name || 'Error', '-', err.message);
  process.exit(1);
});


