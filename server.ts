import 'dotenv/config';
import express from 'express';
import fs from 'node:fs';
import http from 'node:http';
import path from 'node:path';
import { createApiApp } from './src/server/app.ts';

function readCliFlag(flagNames: string[]): string | undefined {
  const args = process.argv.slice(2);
  for (let i = 0; i < args.length; i++) {
    const arg = args[i];
    for (const name of flagNames) {
      if (arg === name && i + 1 < args.length) {
        return args[i + 1];
      }
      if (arg.startsWith(`${name}=`)) {
        return arg.slice(name.length + 1);
      }
    }
  }
  return undefined;
}

const cliPort = Number(readCliFlag(['--port', '-p']));
const envPort = Number(process.env.PORT);
const PORT =
  Number.isInteger(cliPort) && cliPort > 0
    ? cliPort
    : Number.isInteger(envPort) && envPort > 0
      ? envPort
      : 3000;
const HOST = readCliFlag(['--host']) || process.env.HOST || '0.0.0.0';
const isProd = process.env.NODE_ENV === 'production';

// Clean zero-WebSocket /@vite/client implementation used ONLY when DISABLE_HMR=true
// in Vite middleware mode, preventing Vite 8 from opening a dead WebSocket to port 24678.
const NO_HMR_VITE_CLIENT_MODULE = `
const sheetsMap = new Map();

export function updateStyle(id, content) {
  let style = sheetsMap.get(id);
  if (!style) {
    style = document.createElement('style');
    style.setAttribute('type', 'text/css');
    style.setAttribute('data-vite-dev-id', id);
    style.textContent = content;
    document.head.appendChild(style);
    sheetsMap.set(id, style);
  } else {
    style.textContent = content;
  }
}

export function removeStyle(id) {
  const style = sheetsMap.get(id);
  if (style) {
    document.head.removeChild(style);
    sheetsMap.delete(id);
  }
}

export function createHotContext() {
  return {
    data: {},
    accept() {},
    acceptExports() {},
    dispose() {},
    prune() {},
    decline() {},
    invalidate() {},
    on() {},
    off() {},
    send() {},
  };
}

export function injectQuery(url, queryToInject) {
  if (!url || (!url.startsWith('.') && !url.startsWith('/'))) return url;
  const [pathname, searchAndHash = ''] = url.split('?');
  const [search = '', hash = ''] = searchAndHash.split('#');
  return pathname + '?' + queryToInject + (search ? '&' + search : '') + (hash ? '#' + hash : '');
}

export class ErrorOverlay extends (typeof HTMLElement !== 'undefined' ? HTMLElement : class {}) {}
`;

async function startServer(): Promise<void> {
  const app = createApiApp();
  const httpServer = http.createServer(app);
  httpServer.keepAliveTimeout = 65_000;
  httpServer.headersTimeout = 66_000;
  httpServer.requestTimeout = 120_000;
  const rootDir = process.cwd();
  let viteServer: { middlewares: express.RequestHandler; close(): Promise<void> } | null = null;

  if (!isProd) {
    const { createServer: createViteServer } = await import('vite');
    const hmrDisabled = process.env.DISABLE_HMR === 'true';

    if (hmrDisabled) {
      app.get('/@vite/client', (_req, res) => {
        res.setHeader('Content-Type', 'application/javascript; charset=utf-8');
        res.setHeader('Cache-Control', 'no-cache');
        res.send(NO_HMR_VITE_CLIENT_MODULE);
      });
    }

    viteServer = await createViteServer({
      server: {
        middlewareMode: true,
        allowedHosts: true,
        hmr: hmrDisabled ? false : { server: httpServer },
        ws: hmrDisabled ? false : undefined,
        watch: hmrDisabled ? null : undefined,
      },
      appType: 'spa',
    });
    app.use(viteServer.middlewares);
  } else {
    const distDir = path.resolve(rootDir, 'dist');
    app.use(express.static(distDir, { index: false }));
    app.get('*', (_req, res) => {
      const indexHtml = path.join(distDir, 'index.html');
      if (fs.existsSync(indexHtml)) {
        res.setHeader('X-Content-Type-Options', 'nosniff');
        res.setHeader('Referrer-Policy', 'strict-origin-when-cross-origin');
        res.setHeader('Cache-Control', 'no-cache');
        res.sendFile(indexHtml);
      } else {
        res.status(404).send('Production build not found. Run npm run build first.');
      }
    });
  }

  httpServer.listen(PORT, HOST, () => {
    console.log(`Parivahan Scrappers server listening on http://${HOST}:${PORT}`);
    import('./src/server/crypto.ts')
      .then(({ getSessionSecretStatus, isStrictSessionSecretRequired }) => {
        const s = getSessionSecretStatus();
        if (s.status !== 'configured' || !s.strongHex64) {
          console.warn(
            JSON.stringify({
              event: 'SECURITY_CONFIG_WARNING',
              code: 'ADMIN_SESSION_SECRET_NOT_HEX64',
              status: s.status,
              strongHex64: s.strongHex64,
              strictRequired: isStrictSessionSecretRequired(),
              action: 'Set a dedicated 64-character hex ADMIN_SESSION_SECRET in server Secrets.',
            })
          );
        }
        if (!process.env.CRON_SECRET?.trim()) {
          console.warn(
            JSON.stringify({
              event: 'SECURITY_CONFIG_WARNING',
              code: 'CRON_SECRET_MISSING',
              action: 'Set CRON_SECRET and configure a daily scheduler calling /api/cron/backup.',
            })
          );
        }
      })
      .catch(() => {
        // non-fatal startup advisory
      });
  });

  const shutdown = () => {
    httpServer.close(() => {
      if (viteServer) {
        void viteServer.close().finally(() => process.exit(0));
      } else {
        process.exit(0);
      }
    });
    setTimeout(() => process.exit(0), 2000).unref();
  };

  process.once('SIGTERM', shutdown);
  process.once('SIGINT', shutdown);
}

startServer().catch((err) => {
  console.error('Failed to start server:', err);
  process.exit(1);
});
