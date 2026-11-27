import assert from "node:assert/strict";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import test from "node:test";
import { pathToFileURL } from "node:url";
import { build } from "vite";

const WEB_ROOT = resolve(import.meta.dirname, "..");
const REPO_ROOT = resolve(WEB_ROOT, "..");
const VECTORS_PATH = resolve(
  REPO_ROOT,
  "crates/cinder-core/tests/fixtures/password_policy_vectors.json",
);

async function loadPasswordPolicyModule() {
  const dir = mkdtempSync(join(tmpdir(), "cinderdesk-pw-policy-test-"));
  const entryFile = join(dir, "entry.ts");
  writeFileSync(
    entryFile,
    `export * from ${JSON.stringify(resolve(WEB_ROOT, "src/lib/passwordPolicy.ts"))};\n`,
  );
  await build({
    root: WEB_ROOT,
    configFile: false,
    logLevel: "silent",
    build: {
      outDir: dir,
      emptyOutDir: false,
      minify: false,
      lib: {
        entry: entryFile,
        formats: ["es"],
        fileName: () => "bundle.mjs",
      },
    },
  });
  const mod = await import(pathToFileURL(join(dir, "bundle.mjs")).href);
  return { dir, mod };
}

test("TypeScript password policy matches all shared Unicode boundary vectors identically to Rust", async () => {
  const { dir, mod } = await loadPasswordPolicyModule();
  try {
    const raw = JSON.parse(readFileSync(VECTORS_PATH, "utf8"));
    assert.ok(Array.isArray(raw.cases) && raw.cases.length >= 20);

    for (const c of raw.cases) {
      const policy = c.policy ?? mod.DEFAULT_PASSWORD_POLICY;
      const res =
        c.mode === "long_term"
          ? mod.evaluateLongTermPassword(c.password, c.username, policy)
          : mod.evaluateTemporaryPassword(c.password, c.username);

      assert.equal(res.analysis.scalarLen, c.expected_scalar_len, `case '${c.name}' scalarLen`);
      assert.deepEqual(res.analysis.classNames, c.expected_classes, `case '${c.name}' classes`);
      assert.deepEqual(res.codes, c.expected_codes, `case '${c.name}' violation codes`);
      assert.equal(res.valid, c.expected_valid, `case '${c.name}' valid flag`);
    }

    // Also verify temporary password generator produces 8-char unambiguous valid passwords
    for (let i = 0; i < 50; i += 1) {
      const pw = mod.generateTemporaryPassword("alice");
      assert.equal(Array.from(pw).length, 8);
      assert.equal(/[0Oo1lI]/.test(pw), false);
      assert.equal(mod.evaluateTemporaryPassword(pw, "alice").valid, true);
    }
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
