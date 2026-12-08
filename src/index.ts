import { createApp } from './app';
import { prisma } from './lib/prisma';

const port = Number(process.env.PORT || 3000);
const app = createApp();

app.listen(port, () => {
  console.log(`rbac-service listening on http://localhost:${port}`);
  console.log(`OpenAPI docs available at http://localhost:${port}/docs`);
});

async function shutdown(signal: string) {
  console.log(`Received ${signal}, shutting down rbac-service gracefully...`);
  await app.stop();
  await prisma.$disconnect();
  process.exit(0);
}

process.on('SIGINT', () => shutdown('SIGINT'));
process.on('SIGTERM', () => shutdown('SIGTERM'));
