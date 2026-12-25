import assert from "node:assert/strict";
import { existsSync, readFileSync } from "node:fs";
import test from "node:test";

const ENTRY_BUDGET_BYTES = 16_000;

const built = {
  skip: existsSync(new URL("../dist/index.js", import.meta.url))
    ? false
    : "dist/index.js does not exist",
};

// The specifier is computed so that a typecheck without a build has nothing to resolve.
const entry = (path: string): Promise<Record<string, any>> =>
  import(new URL(`../dist/${path}`, import.meta.url).href);

function shippedBytes(path: string, seen = new Set<string>()): number {
  if (seen.has(path)) return 0;
  seen.add(path);
  const source = readFileSync(new URL(`../dist/${path}`, import.meta.url));
  let bytes = source.byteLength;
  for (const [, chunk] of source.toString().matchAll(/from "\.\/([^"]+)"/g)) {
    bytes += shippedBytes(chunk, seen);
  }
  return bytes;
}

test("the package takes no runtime dependency", () => {
  const manifest = JSON.parse(
    readFileSync(new URL("../package.json", import.meta.url), "utf8"),
  );
  for (const field of ["dependencies", "peerDependencies", "optionalDependencies"]) {
    assert.deepEqual(Object.keys(manifest[field] ?? {}), [], field);
  }
});

test("built entries share error classes", built, async () => {
  const [index, device, dpop, verify] = await Promise.all([
    entry("index.js"),
    entry("device.js"),
    entry("dpop.js"),
    entry("verify.js"),
  ]);
  assert.strictEqual(device.ProviderError, index.ProviderError);
  assert.strictEqual(dpop.ProviderError, index.ProviderError);
  assert.strictEqual(verify.ProviderError, index.ProviderError);
  assert.strictEqual(device.OAuthTokenError, index.OAuthTokenError);
  assert.strictEqual(device.isAccessDenied, index.isAccessDenied);
});

test("each built entry ships within its byte budget", built, () => {
  const { exports } = JSON.parse(
    readFileSync(new URL("../package.json", import.meta.url), "utf8"),
  ) as { exports: Record<string, { default: string }> };
  for (const target of Object.values(exports)) {
    const path = target.default.replace("./dist/", "");
    const bytes = shippedBytes(path);
    assert.ok(bytes <= ENTRY_BUDGET_BYTES, `${path} ships ${bytes} bytes`);
  }
});
