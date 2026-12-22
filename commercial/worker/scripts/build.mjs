// Writes dist/*.js from src/*.ts by stripping the type annotations (Node 22.13 or later). This is for deploying through
// the Cloudflare API without wrangler; `npx wrangler deploy` builds src/index.ts itself and does not need it.
import { stripTypeScriptTypes } from 'node:module';
import { mkdirSync, readFileSync, readdirSync, writeFileSync } from 'node:fs';

const src = new URL('../src/', import.meta.url);
const out = new URL('../dist/', import.meta.url);
mkdirSync(out, { recursive: true });
for (const f of readdirSync(src).filter((f) => f.endsWith('.ts') && f !== 'types.ts')) {
  const js = stripTypeScriptTypes(readFileSync(new URL(f, src), 'utf8'), { mode: 'strip' })
    .replace(/(from\s+['"]\.\/[\w-]+)\.ts(['"])/g, '$1.js$2');
  writeFileSync(new URL(f.replace(/\.ts$/, '.js'), out), js);
  console.log('dist/' + f.replace(/\.ts$/, '.js'), js.length, 'bytes');
}
