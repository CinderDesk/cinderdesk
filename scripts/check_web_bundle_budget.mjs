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
export const FORBIDDEN_INITIAL_STATIC_PATTERNS = [
  "webclient",
  "tweetnacl",
  "@noble",
  "fzstd",
];

/**
 * Matches a Rollup module id (preferring project-relative or `node_modules/...` canonical ids)
 * against a forbidden lazy-only module pattern using project-relative source path and package
 * identity rather than naive substring matching over arbitrary parent checkout directories (#10).
 *
 * @param {string} rawModuleId
 * @param {string} pattern
 * @returns {boolean}
 */
export function moduleIdMatchesForbiddenPattern(rawModuleId, pattern) {
  if (typeof rawModuleId !== "string" || !rawModuleId) return false;
  const normalized = rawModuleId
    .split("?", 1)[0]
    .replace(/^\0/, "virtual:")
    .replace(/\\/g, "/")
    .toLowerCase();
  const pat = pattern.toLowerCase();

  // Check third-party package identity inside `node_modules/` (handles both standard and pnpm layouts)
  const lastNm = normalized.lastIndexOf("node_modules/");
  if (lastNm !== -1) {
    const pkgPath = normalized.slice(lastNm + "node_modules/".length);
    if (pat.startsWith("@")) {
      return (
        pkgPath === pat ||
        pkgPath.startsWith(`${pat}/`) ||
        pkgPath.startsWith(`.pnpm/${pat}+`) ||
        pkgPath.startsWith(`.pnpm/${pat}@`)
      );
    }
    if (
      pkgPath === pat ||
      pkgPath.startsWith(`${pat}/`) ||
      pkgPath.startsWith(`.pnpm/${pat}@`) ||
      pkgPath.startsWith(`.pnpm/${pat}+`)
    ) {
      return true;
    }
    return false;
  }

  // Project-relative source path check: strip any leading `virtual:` or `./`
  const rel = normalized.replace(/^virtual:/, "").replace(/^\.\//, "");
  if (pat === "webclient") {
    return (
      rel === "src/webclient" ||
      rel.startsWith("src/webclient/") ||
      rel === "webclient" ||
      rel.startsWith("webclient/")
    );
  }
  // Custom pattern fallback on project-relative segments (never matching parent absolute paths)
  if (rel.startsWith("/") || /^[a-z]:\//i.test(rel)) {
    const srcIdx = rel.lastIndexOf("/src/");
    if (srcIdx === -1) return false;
    const insideSrc = rel.slice(srcIdx + 1);
    return insideSrc.split("/").includes(pat);
  }
  return rel.split("/").includes(pat) || rel.startsWith(`${pat}/`);
}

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
  const forbiddenPatterns =
    options.forbiddenInitialPatterns ?? FORBIDDEN_INITIAL_STATIC_PATTERNS;
  const visitedKeys = new Set();
  const uniqueJsFiles = new Set();
  const forbiddenStaticHits = [];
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

    const inspectFields = [key, chunk.name, chunk.src, chunk.file]
      .filter((v) => typeof v === "string")
      .join(" ")
      .toLowerCase();
    for (const pat of forbiddenPatterns) {
      if (inspectFields.includes(pat.toLowerCase())) {
        forbiddenStaticHits.push(`${key} (${chunk.file ?? "unknown"}) matched "${pat}"`);
      }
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

  if (forbiddenStaticHits.length > 0) {
    return {
      passed: false,
      reason: `Forbidden lazy-only module statically reachable from initial entry: ${forbiddenStaticHits.join("; ")}`,
      manifestPath,
      entryKeys,
      maxBytes,
      totalGzipBytes: 0,
      files: [],
    };
  }

  // #10/#14: Inspect actual Rollup module graph (`.vite/initial-modules.json`) so libraries inlined
  // directly into `index-*.js` (whose names never appear in Vite's chunk manifest) are caught too,
  // and fail closed if ANY initial JS chunk is missing or empty in the module graph manifest.
  const moduleGraphPath = join(absDist, ".vite", "initial-modules.json");
  if (existsSync(moduleGraphPath)) {
    let moduleGraph;
    try {
      moduleGraph = JSON.parse(readFileSync(moduleGraphPath, "utf8"));
    } catch (err) {
      return {
        passed: false,
        reason: `Failed to parse module graph manifest at ${moduleGraphPath}: ${err instanceof Error ? err.message : String(err)}`,
        manifestPath,
        entryKeys,
        maxBytes,
        totalGzipBytes: 0,
        files: [],
      };
    }
    if (!moduleGraph || typeof moduleGraph !== "object" || Array.isArray(moduleGraph)) {
      return {
        passed: false,
        reason: `Invalid Rollup module graph manifest structure at ${moduleGraphPath}`,
        manifestPath,
        entryKeys,
        maxBytes,
        totalGzipBytes: 0,
        files: [],
      };
    }
    const missingChunks = [];
    const inlinedHits = [];
    for (const relFile of [...uniqueJsFiles].sort()) {
      const modIds = moduleGraph[relFile];
      if (
        !Array.isArray(modIds) ||
        modIds.length === 0 ||
        !modIds.every((m) => typeof m === "string" && m.length > 0)
      ) {
        missingChunks.push(relFile);
        continue;
      }
      for (const modId of modIds) {
        for (const pat of forbiddenPatterns) {
          if (moduleIdMatchesForbiddenPattern(modId, pat)) {
            inlinedHits.push(`${relFile} includes "${modId}" (matched "${pat}")`);
            break;
          }
        }
      }
    }
    if (missingChunks.length > 0) {
      return {
        passed: false,
        reason: `Rollup module graph manifest is missing valid module entries for initial JS chunk(s): ${missingChunks.join(", ")}`,
        manifestPath,
        entryKeys,
        maxBytes,
        totalGzipBytes: 0,
        files: [],
      };
    }
    if (inlinedHits.length > 0) {
      return {
        passed: false,
        reason: `Forbidden lazy-only module bundled inline into initial JS entry: ${inlinedHits.slice(0, 5).join("; ")}`,
        manifestPath,
        entryKeys,
        maxBytes,
        totalGzipBytes: 0,
        files: [],
      };
    }
  } else if (options.requireModuleGraph === true) {
    return {
      passed: false,
      reason: `Missing Rollup module graph manifest at ${moduleGraphPath}`,
      manifestPath,
      entryKeys,
      maxBytes,
      totalGzipBytes: 0,
      files: [],
    };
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
  const result = evaluateManifestBundleBudget(distArg, {
    requireModuleGraph: true,
  });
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
