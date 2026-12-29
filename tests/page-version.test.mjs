import test from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { appendFileSync, cpSync, mkdtempSync, readFileSync, readdirSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const root = fileURLToPath(new URL('../', import.meta.url));

// Builds the page as a package does without a bundler. `change` edits the files before that.
function build(t, change = () => {}) {
  const directory = mkdtempSync(path.join(tmpdir(), 'tailremote-page-version-'));
  t.after(() => rmSync(directory, { recursive: true, force: true }));
  const web = path.join(directory, 'web');
  cpSync(path.join(root, 'web'), web, { recursive: true });
  change(web);
  execFileSync('python3', [path.join(root, 'scripts/minify-web.py'), '--no-esbuild', web], { stdio: 'pipe' });
  const read = (name) => readFileSync(path.join(web, name), 'utf8');
  const scripts = readdirSync(web).filter((name) => name.endsWith('.js'));
  // Every address of a page file, as the browser asks for it.
  const addresses = [
    ...[...read('index.html').matchAll(/(?:src|href)="(\/[^"]+\.(?:js|css)[^"]*)"/g)].map((m) => m[1]),
    ...scripts.flatMap((name) => [...read(name).matchAll(/["']\.\/([\w-]+\.js[^"']*)["']/g)].map((m) => `/${m[1]}`)),
  ];
  return { addresses, html: read('index.html') };
}

const versions = (addresses) => new Set(addresses.map((address) => new URL(address, 'http://x').search));

test('every script and style of a built page is asked for with the same version', (t) => {
  const { addresses } = build(t);
  const names = new Set(addresses.map((address) => new URL(address, 'http://x').pathname));
  for (const name of ['/app.js', '/style.css', '/api.js', '/login-strings.js', '/full-screen-panel.js']) assert.ok(names.has(name), name);
  assert.equal(versions(addresses).size, 1, [...versions(addresses)].join(' '));
  assert.match([...versions(addresses)][0], /^\?v=[0-9a-f]{12}$/);
});

test('a change in one file gives every file a new address, and the same files give the same one', (t) => {
  const [version] = versions(build(t).addresses);
  const again = build(t, (web) => cpSync(path.join(web, 'icon.svg'), path.join(web, 'other.svg')));
  assert.deepEqual([...versions(again.addresses)], [version]);
  for (const name of ['clipboard-data.js', 'style.css']) {
    const changed = build(t, (web) => appendFileSync(path.join(web, name), name.endsWith('.js') ? '\nexport const added = 1;\n' : '\n.added { color: red; }\n'));
    assert.equal(versions(changed.addresses).size, 1);
    assert.notEqual([...versions(changed.addresses)][0], version, name);
  }
});

// WebKit gives a preloaded module again from its memory when the page loads again, also with `Cache-Control: no-store`.
test('the page preloads no modules, before and after the build', (t) => {
  assert.doesNotMatch(readFileSync(path.join(root, 'web/index.html'), 'utf8'), /modulepreload/);
  const { html } = build(t, (web) => {
    const file = path.join(web, 'index.html');
    const source = readFileSync(file, 'utf8').replace('<script', '<link rel="modulepreload" href="/api.js" />\n<script');
    rmSync(file);
    appendFileSync(file, source);
  });
  assert.doesNotMatch(html, /modulepreload/);
});
