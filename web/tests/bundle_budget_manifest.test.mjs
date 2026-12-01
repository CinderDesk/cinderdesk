import assert from "node:assert/strict";
import { mkdtempSync, mkdirSync, rmSync, writeFileSync } from "node:fs";
import os from "node:os";
import { join } from "node:path";
import test from "node:test";
import {
  evaluateManifestBundleBudget,
  MAX_INITIAL_JS_GZIP_BYTES,
} from "../../scripts/check_web_bundle_budget.mjs";

function makeFixture(manifest, files) {
  const root = mkdtempSync(join(os.tmpdir(), "cinderdesk-bundle-budget-test-"));
  mkdirSync(join(root, ".vite"), { recursive: true });
  mkdirSync(join(root, "assets"), { recursive: true });
  writeFileSync(join(root, ".vite", "manifest.json"), JSON.stringify(manifest, null, 2));
  for (const [relPath, content] of Object.entries(files)) {
    writeFileSync(join(root, relPath), content);
  }
  return root;
}

test("includes recursive static imports, deduplicates shared chunks, and excludes dynamicImports", () => {
  const fixture = makeFixture(
    {
      "index.html": {
        file: "assets/index-entry.js",
        isEntry: true,
        imports: ["_vendor-a.js", "_vendor-b.js"],
        dynamicImports: ["src/pages/LazyAuditPage.tsx"],
      },
      "_vendor-a.js": {
        file: "assets/vendor-a.js",
        imports: ["_shared-core.js"],
      },
      "_vendor-b.js": {
        file: "assets/vendor-b.js",
        imports: ["_shared-core.js"],
      },
      "_shared-core.js": {
        file: "assets/shared-core.js",
      },
      "src/pages/LazyAuditPage.tsx": {
        file: "assets/lazy-audit.js",
        isDynamicEntry: true,
        imports: ["_lazy-only-dep.js"],
      },
      "_lazy-only-dep.js": {
        file: "assets/lazy-only-dep.js",
      },
    },
    {
      "assets/index-entry.js": "export const entry = 1;",
      "assets/vendor-a.js": "export const a = 2;",
      "assets/vendor-b.js": "export const b = 3;",
      "assets/shared-core.js": "export const shared = 4;",
      "assets/lazy-audit.js": "export const lazy = 5;".repeat(5000),
      "assets/lazy-only-dep.js": "export const lazyDep = 6;".repeat(5000),
    },
  );

  try {
    const mockSizes = new Map([
      [join(fixture, "assets/index-entry.js"), 50_000],
      [join(fixture, "assets/vendor-a.js"), 30_000],
      [join(fixture, "assets/vendor-b.js"), 20_000],
      [join(fixture, "assets/shared-core.js"), 10_000],
      // Lazy chunks intentionally exceed the entire budget to prove they are excluded
      [join(fixture, "assets/lazy-audit.js"), 200_000],
      [join(fixture, "assets/lazy-only-dep.js"), 200_000],
    ]);

    const res = evaluateManifestBundleBudget(fixture, {
      measureFileGzipBytes: (absPath) => {
        const sz = mockSizes.get(absPath);
        assert.notEqual(sz, undefined, `unexpected file measured: ${absPath}`);
        return sz;
      },
    });

    assert.equal(res.passed, true);
    assert.deepEqual(
      res.files.map((f) => f.file),
      [
        "assets/index-entry.js",
        "assets/shared-core.js",
        "assets/vendor-a.js",
        "assets/vendor-b.js",
      ],
    );
    // 50_000 + 30_000 + 20_000 + 10_000 (shared counted once!) = 110_000
    assert.equal(res.totalGzipBytes, 110_000);
  } finally {
    rmSync(fixture, { recursive: true, force: true });
  }
});

test("enforces strict < 153600 boundary: 153599 passes, 153600 fails", () => {
  const fixture = makeFixture(
    {
      "index.html": {
        file: "assets/index-entry.js",
        isEntry: true,
        imports: ["_sub.js"],
      },
      "_sub.js": {
        file: "assets/sub.js",
      },
    },
    {
      "assets/index-entry.js": "console.log('entry');",
      "assets/sub.js": "console.log('sub');",
    },
  );

  try {
    assert.equal(MAX_INITIAL_JS_GZIP_BYTES, 153_600);

    const passBoundary = evaluateManifestBundleBudget(fixture, {
      measureFileGzipBytes: (absPath) =>
        absPath.endsWith("index-entry.js") ? 100_000 : 53_599,
    });
    assert.equal(passBoundary.totalGzipBytes, 153_599);
    assert.equal(passBoundary.passed, true);

    const exactFailBoundary = evaluateManifestBundleBudget(fixture, {
      measureFileGzipBytes: (absPath) =>
        absPath.endsWith("index-entry.js") ? 100_000 : 53_600,
    });
    assert.equal(exactFailBoundary.totalGzipBytes, 153_600);
    assert.equal(exactFailBoundary.passed, false);
    assert.match(exactFailBoundary.reason, /153600/);
  } finally {
    rmSync(fixture, { recursive: true, force: true });
  }
});

test("fails closed when a referenced static import chunk or disk asset is missing", () => {
  const fixture = makeFixture(
    {
      "index.html": {
        file: "assets/index-entry.js",
        isEntry: true,
        imports: ["_missing-on-disk.js"],
      },
      "_missing-on-disk.js": {
        file: "assets/does-not-exist.js",
      },
    },
    {
      "assets/index-entry.js": "console.log('entry');",
    },
  );

  try {
    const res = evaluateManifestBundleBudget(fixture);
    assert.equal(res.passed, false);
    assert.match(res.reason, /missing on disk/i);
  } finally {
    rmSync(fixture, { recursive: true, force: true });
  }
});

test("P3-3 bundle isolation: rejects static webclient/tweetnacl/@noble/fzstd imports from initial entry while allowing dynamicImports", () => {
  const cleanFixture = makeFixture(
    {
      "index.html": {
        file: "assets/index-entry.js",
        isEntry: true,
        imports: ["_core.js"],
        dynamicImports: ["src/webclient/WebClientView.tsx"],
      },
      "_core.js": { file: "assets/core.js" },
      "src/webclient/WebClientView.tsx": {
        file: "assets/WebClientView-abc.js",
        isDynamicEntry: true,
        imports: ["_tweetnacl.js"],
      },
      "_tweetnacl.js": { file: "assets/tweetnacl-xyz.js" },
    },
    {
      "assets/index-entry.js": "export const ok = 1;",
      "assets/core.js": "export const core = 1;",
      "assets/WebClientView-abc.js": "export const wc = 1;",
      "assets/tweetnacl-xyz.js": "export const nacl = 1;",
    },
  );
  const leakyFixture = makeFixture(
    {
      "index.html": {
        file: "assets/index-entry.js",
        isEntry: true,
        imports: ["_tweetnacl.js"],
      },
      "_tweetnacl.js": { file: "assets/tweetnacl-xyz.js" },
    },
    {
      "assets/index-entry.js": "export const ok = 1;",
      "assets/tweetnacl-xyz.js": "export const nacl = 1;",
    },
  );

  try {
    const cleanRes = evaluateManifestBundleBudget(cleanFixture);
    assert.equal(cleanRes.passed, true);

    const leakyRes = evaluateManifestBundleBudget(leakyFixture);
    assert.equal(leakyRes.passed, false);
    assert.match(leakyRes.reason, /tweetnacl/i);
  } finally {
    rmSync(cleanFixture, { recursive: true, force: true });
    rmSync(leakyFixture, { recursive: true, force: true });
  }
});

test("#10/#14 Rollup module graph gate: allows parent checkout dir named webclient, catches inline @noble/hashes or src/webclient, and rejects missing/empty entries", () => {
  const cleanCheckoutNamedWebclient = makeFixture(
    {
      "index.html": {
        file: "assets/index-entry.js",
        isEntry: true,
      },
    },
    {
      "assets/index-entry.js": "export const small = 1;",
      ".vite/initial-modules.json": JSON.stringify({
        "assets/index-entry.js": [
          "src/main.tsx",
          "node_modules/react/index.js",
          "/tmp/webclient/cinderdesk/web/src/App.tsx",
        ],
      }),
    },
  );
  const inlineLeakyFixture = makeFixture(
    {
      "index.html": {
        file: "assets/index-entry.js",
        isEntry: true,
      },
    },
    {
      "assets/index-entry.js": "export const small = 1;",
      ".vite/initial-modules.json": JSON.stringify({
        "assets/index-entry.js": [
          "src/main.tsx",
          "node_modules/@noble/hashes/sha2.js",
        ],
      }),
    },
  );
  const incompleteGraphFixture = makeFixture(
    {
      "index.html": {
        file: "assets/index-entry.js",
        isEntry: true,
      },
    },
    {
      "assets/index-entry.js": "export const small = 1;",
      ".vite/initial-modules.json": JSON.stringify({
        "assets/other-chunk.js": ["src/other.tsx"],
      }),
    },
  );
  const missingGraphFixture = makeFixture(
    {
      "index.html": {
        file: "assets/index-entry.js",
        isEntry: true,
      },
    },
    {
      "assets/index-entry.js": "export const small = 1;",
    },
  );

  try {
    const cleanRes = evaluateManifestBundleBudget(cleanCheckoutNamedWebclient, {
      requireModuleGraph: true,
    });
    assert.equal(cleanRes.passed, true);

    const inlineRes = evaluateManifestBundleBudget(inlineLeakyFixture, {
      requireModuleGraph: true,
    });
    assert.equal(inlineRes.passed, false);
    assert.match(inlineRes.reason, /@noble/i);

    const incompleteRes = evaluateManifestBundleBudget(incompleteGraphFixture, {
      requireModuleGraph: true,
    });
    assert.equal(incompleteRes.passed, false);
    assert.match(incompleteRes.reason, /missing valid module entries/i);

    const missingRes = evaluateManifestBundleBudget(missingGraphFixture, {
      requireModuleGraph: true,
    });
    assert.equal(missingRes.passed, false);
    assert.match(missingRes.reason, /initial-modules\.json/i);
  } finally {
    rmSync(cleanCheckoutNamedWebclient, { recursive: true, force: true });
    rmSync(inlineLeakyFixture, { recursive: true, force: true });
    rmSync(incompleteGraphFixture, { recursive: true, force: true });
    rmSync(missingGraphFixture, { recursive: true, force: true });
  }
});
