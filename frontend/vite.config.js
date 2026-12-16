import { defineConfig } from 'vite';
import { resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const projectRoot = fileURLToPath(new URL('.', import.meta.url));

export default defineConfig({
  root: resolve(projectRoot),
  base: '/',
  build: {
    outDir: resolve(projectRoot, 'web/build'),
    emptyOutDir: true,
    sourcemap: false,
  },
});
