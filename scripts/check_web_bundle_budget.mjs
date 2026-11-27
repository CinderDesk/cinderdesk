#!/usr/bin/env node
/**
 * CinderDesk Web Console Initial JS Bundle Budget Gate (Vite Manifest Recursive Check).
 *
 * Parses `web/dist/.vite/manifest.json` (or `manifest.json`), starts from the entry chunk
 * (`index.html` or `isEntry: true`), recursively traverses static `imports` only
 * (deduplicating shared chunks and excluding `dynamicImports`), gzips each unique initial JS
 * asset at level 9, and enforces a strict `< 153600` bytes (150 KiB) ceiling.
 */

import { existsSync, readFileSync } from "node:fs";
import { join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { gzipSync } from "node:zlib";

export const MAX_INITIAL_JS_GZIP_BYTES = 153_600;

/**
 * Evaluates the gzipped initial JS bundle budget from a Vite build directory containing
 * `.vite/manifest.json` (or `manifest.json`).
 *
 * @param {string} distDir
 * @param {{ maxBytes?: number, entryKey?: string, measureFileGzipBytes?: (absPath: string) => number }} [options]
 */
export function evaluateManifestBundleBudget(distDir, options = {}) {
  const maxBytes = options.maxBytes ?? MAX_INITIAL_JS_GZIP_BYTES;
  const measureFileGzipBytes =
    options.measureFileGzipBytes ??
    ((absPath) => gzipSync(readFileSync(absPath), { level: 9 }).length);

  const absDist = resolve(distDir);
  const manifestCandidates = [
    join(absDist, ".vite", "manifest.json"),
    join(absDist, "manifest.json"),
  ];
  const manifestPath = manifestCandidates.find((p) => existsSync(p));
  if (!manifestPath) {
    return {
      passed: false,
      reason: `Vite manifest not found in ${absDist} (checked .vite/manifest.json and manifest.json)`,
      maxBytes,
      totalGzipBytes: 0,
      files: [],
    };
  }

  let manifest;
  try {
    manifest = JSON.parse(readFileSync(manifestPath, "utf8"));
  } catch (err) {
    return {
      passed: false,
      reason: `Failed to parse Vite manifest at ${manifestPath}: ${err instanceof Error ? err.message : String(err)}`,
      maxBytes,
      totalGzipBytes: 0,
      files: [],
    };
  }

  if (!manifest || typeof manifest !== "object" || Array.isArray(manifest)) {
    return {
      passed: false,
      reason: `Invalid Vite manifest structure at ${manifestPath}`,
      maxBytes,
      totalGzipBytes: 0,
      files: [],
    };
  }

  const entryKeys = [];
  if (options.entryKey) {
    if (!(options.entryKey in manifest)) {
      return {
        passed: false,
        reason: `Requested entry key "${options.entryKey}" not found in manifest`,
        maxBytes,
        totalGzipBytes: 0,
        files: [],
      };
    }
    entryKeys.push(options.entryKey);
  } else if ("index.html" in manifest) {
    entryKeys.push("index.html");
  } else {
    for (const [key, chunk] of Object.entries(manifest)) {
      if (chunk && typeof chunk === "object" && chunk.isEntry === true) {
        entryKeys.push(key);
      }
    }
  }

  if (entryKeys.length === 0) {
    return {
      passed: false,
      reason: `No entry chunk found in Vite manifest at ${manifestPath}`,
      maxBytes,
      totalGzipBytes: 0,
      files: [],
    };
  }

  // Recursive DFS strictly over static `imports` (never `dynamicImports`), deduplicating shared chunks.
  const visitedKeys = new Set();
  const uniqueJsFiles = new Set();
  const queue = [...entryKeys];

  while (queue.length > 0) {
    const key = queue.shift();
    if (visitedKeys.has(key)) continue;
    visitedKeys.add(key);

    const chunk = manifest[key];
    if (!chunk || typeof chunk !== "object") {
      return {
        passed: false,
        reason: `Referenced static import key "${key}" is missing from manifest`,
        maxBytes,
        totalGzipBytes: 0,
        files: [],
      };
    }

    if (typeof chunk.file === "string" && /\.(m?js)$/i.test(chunk.file)) {
      uniqueJsFiles.add(chunk.file);
    }

    if (Array.isArray(chunk.imports)) {
      for (const impKey of chunk.imports) {
        if (!visitedKeys.has(impKey)) {
          queue.push(impKey);
        }
      }
    }
  }

  if (uniqueJsFiles.size === 0) {
    return {
      passed: false,
      reason: `No initial JavaScript files resolved from entry keys [${entryKeys.join(", ")}]`,
      maxBytes,
      totalGzipBytes: 0,
      files: [],
    };
  }

  const files = [];
  let totalGzipBytes = 0;
  for (const relFile of [...uniqueJsFiles].sort()) {
    const absFile = join(absDist, relFile);
    if (!existsSync(absFile)) {
      return {
        passed: false,
        reason: `Referenced initial JS asset missing on disk: ${absFile}`,
        maxBytes,
        totalGzipBytes,
        files,
      };
    }
    const gzipBytes = measureFileGzipBytes(absFile);
    totalGzipBytes += gzipBytes;
    files.push({ file: relFile, gzipBytes });
  }

  // Strict inequality: 153600 bytes MUST fail; <= 153599 bytes passes.
  const passed = totalGzipBytes < maxBytes;
  return {
    passed,
    reason: passed
      ? null
      : `Initial JS gzipped total ${totalGzipBytes} bytes is not strictly less than ${maxBytes} bytes`,
    manifestPath,
    entryKeys,
    maxBytes,
    totalGzipBytes,
    files,
  };
}

const isMain = process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url);
if (isMain) {
  const distArg = process.argv[2] || "web/dist";
  const result = evaluateManifestBundleBudget(distArg);
  for (const item of result.files) {
    console.log(`  [initial-js] ${item.file}: ${item.gzipBytes} bytes gzipped`);
  }
  console.log(
    `[bundle-gate] Total initial JS: ${result.totalGzipBytes} bytes gzipped (budget: < ${result.maxBytes} bytes) -> ${
      result.passed ? "PASS" : "FAIL"
    }`,
  );
  if (!result.passed) {
    console.error(`[bundle-gate] ERROR: ${result.reason}`);
    process.exit(1);
  }
}
