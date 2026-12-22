// @vitest-environment node

import { existsSync, readFileSync, readdirSync } from 'node:fs';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';

const webRoot = fileURLToPath(new URL('../', import.meta.url));
const sourceRoot = join(webRoot, 'src');
const sourceEntry = readFileSync(join(webRoot, 'index.html'), 'utf8');
const builtIndex = join(webRoot, 'dist', 'index.html');

function sourceFiles(directory: string): string[] {
  return readdirSync(directory, { withFileTypes: true }).flatMap((entry) => {
    const path = join(directory, entry.name);
    return entry.isDirectory() ? sourceFiles(path) : entry.isFile() ? [path] : [];
  });
}

function expectCspSafeEntry(html: string): void {
  expect(html).not.toMatch(/<script\b(?![^>]*\bsrc=)[^>]*>/i);
  expect(html).not.toMatch(/\sstyle\s*=/i);
  expect(html).not.toMatch(/three-scene/i);
}

describe('static content safety', () => {
  it('does not render API data using dangerouslySetInnerHTML', () => {
    for (const file of sourceFiles(sourceRoot)) {
      expect(readFileSync(file, 'utf8'), file).not.toMatch(/dangerouslySetInnerHTML/);
    }
  });

  it('keeps the source document free of inline script and style attributes', () => {
    expectCspSafeEntry(sourceEntry);
  });

  const hasBuiltIndex = existsSync(builtIndex);
  (hasBuiltIndex ? it : it.skip)(
    hasBuiltIndex
      ? 'keeps the production entry CSP safe after build'
      : 'keeps the production entry CSP safe after build (skipped: dist/index.html is missing)',
    () => {
      expectCspSafeEntry(readFileSync(builtIndex, 'utf8'));
    },
  );
});
