import { relative } from "node:path";
import tailwindcss from "@tailwindcss/vite";
import react from "@vitejs/plugin-react";
import { defineConfig, type Plugin } from "vite";

function normalizeModuleId(rawId: string, rootDir: string): string {
  // Strip Rollup query suffixes (e.g. ?commonjs-entry) and normalize path separators
  const withoutQuery = rawId.split("?", 1)[0] ?? rawId;
  const isVirtual = withoutQuery.startsWith("\0");
  const stripped = (isVirtual ? withoutQuery.slice(1) : withoutQuery).replace(
    /\\/g,
    "/",
  );
  // Canonicalize third-party packages starting at the innermost `node_modules/` boundary
  // so parent checkout directory names can never leak into either real or virtual CJS proxy ids.
  const lastNodeModules = stripped.lastIndexOf("/node_modules/");
  let canonical: string;
  if (lastNodeModules !== -1) {
    canonical = stripped.slice(lastNodeModules + 1);
  } else if (stripped.startsWith("node_modules/")) {
    canonical = stripped;
  } else if (stripped.startsWith("/") || /^[a-z]:\//i.test(stripped)) {
    const rel = relative(rootDir, stripped).replace(/\\/g, "/");
    canonical = rel || stripped;
  } else {
    canonical = stripped;
  }
  return isVirtual ? `virtual:${canonical}` : canonical;
}

/**
 * Emits `.vite/initial-modules.json` mapping each emitted JS chunk file to its canonical
 * project-relative / package-relative Rollup `moduleIds`, allowing
 * `scripts/check_web_bundle_budget.mjs` to catch forbidden lazy-only dependencies even when
 * Rollup bundles them inline into `index-*.js` without false positives from checkout paths (#10/#14).
 */
function cinderModuleGraphManifestPlugin(): Plugin {
  let rootDir = process.cwd();
  return {
    name: "cinder-module-graph-manifest",
    apply: "build",
    configResolved(config) {
      rootDir = config.root;
    },
    generateBundle(_options, bundle) {
      const modulesByFile: Record<string, string[]> = {};
      for (const item of Object.values(bundle)) {
        if (item.type === "chunk" && item.fileName) {
          modulesByFile[item.fileName] = item.moduleIds.map((id) =>
            normalizeModuleId(id, rootDir),
          );
        }
      }
      this.emitFile({
        type: "asset",
        fileName: ".vite/initial-modules.json",
        source: JSON.stringify(modulesByFile, null, 2),
      });
    },
  };
}

export default defineConfig({
  plugins: [
    tailwindcss(),
    react({
      babel: {
        plugins: [
          [
            "babel-plugin-react-compiler",
            {
              sources: (filename: string) => filename.includes("/src/"),
            },
          ],
        ],
      },
    }),
    cinderModuleGraphManifestPlugin(),
  ],
  server: {
    port: 5173,
    proxy: {
      "/api": {
        target: "http://127.0.0.1:21114",
        changeOrigin: true,
      },
      "/admin/api": {
        target: "http://127.0.0.1:21114",
        changeOrigin: true,
      },
      "/ws": {
        target: "http://127.0.0.1:21114",
        ws: true,
        // #11: Preserve browser Host (e.g. 127.0.0.1:5173) so strict WS Origin == Host matches in dev
        changeOrigin: false,
      },
    },
  },
  build: {
    outDir: "dist",
    emptyOutDir: true,
    manifest: true,
    target: "es2022",
    sourcemap: false,
  },
});
