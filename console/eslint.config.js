import js from '@eslint/js';
import { defineConfig } from 'eslint/config';
import tseslint from 'typescript-eslint';

// Minimal base config (T0.2). The real console app arrives in Phase 3;
// extend this file with separate scoped objects then (browser globals,
// React plugins, type-aware rules) instead of rewriting the base.
// See the T0.2 PR body for the upstream sources behind this shape.
export default defineConfig([
  {
    ignores: ['dist/**'],
  },
  {
    files: ['**/*.{js,cjs,mjs,ts,cts,mts,tsx,jsx}'],
    extends: [js.configs.recommended, tseslint.configs.recommended],
  },
]);
