import { serve } from '@hono/node-server';
import { createFinCoreErpApp } from './app.ts';

const port = Number(process.env.PORT || 8080);
const app = createFinCoreErpApp();

serve({
  fetch: app.fetch,
  port
});

console.log(`zerotrust-fincore-erp listening on :${port}`);
