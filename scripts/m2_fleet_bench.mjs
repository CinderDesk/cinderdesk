#!/usr/bin/env node
/**
 * CinderDesk M2 Reproducible 5,000-Device 60 Hz Fleet Acceptance Benchmark & Verifier.
 *
 * Usage:
 *   node scripts/m2_fleet_bench.mjs [--bin target/release/cinderdesk] [--out docs/bench_result.json] [--rate 75]
 *   node scripts/m2_fleet_bench.mjs --self-test [--require-cli-isolation --bin target/debug/cinderdesk]
 *   node scripts/m2_fleet_bench.mjs --verify docs/bench_result.json
 *
 * Requirements:
 *   - Node.js >= 22 (uses built-in `node:sqlite`, zero external npm dependencies)
 *   - Pre-built binary (`cargo build --release -p cinderdesk`)
 *
 * Safety & Isolation Guarantees:
 *   - NEVER runs `rmSync` on any user-supplied directory; refuses to touch any existing non-empty `--data-dir`.
 *   - Creates an atomic unique temporary directory via `mkdtempSync` by default and cleans up ONLY self-owned
 *     resources on both normal exit and startup failure.
 *   - Scrubs ALL `CINDER_*`, `DATABASE_URL`, and `POSTGRES_*` environment variables from child processes and
 *     passes explicit `--data-dir` + `--database-url sqlite://...`.
 *   - Pre-checks all 5 loopback ports (`api`, `nat`, `signal` TCP+UDP, `relay`, `proxy`) and cryptographically
 *     verifies the live `/admin/api/setup` `public_key` matches `DATA_DIR/id_ed25519.pub` BEFORE sending any
 *     device traffic (B1).
 *   - Compiles the exact runtime-evaluated browser observer string in `--self-test` (B2).
 *
 * Acceptance gates enforced by `evaluateAcceptanceGates`:
 *   1. 60 Hz frame budget: 0 journey frames > 25 ms (no silent >=2000ms drop) AND journey p95 - idle p95 < 1 ms
 *   2. Sustained load: 50-100 evt/s overall AND across all 3 phases (pre-disconnect, disconnect->return, post-return)
 *   3. Ordered M2 journey (`journeyTimeline`, E1):
 *      `Online` filter -> click Device A (900000001) -> inject SSE drop while still on `/devices/900000001`
 *      -> return to Fleet with `Online` filter still active -> monotonic timestamps across all actions
 *   4. Real Zustand presence store bidirectional zero-diff at exact `(bootId, lastSeq)` watermark
 *      with full sorted `serverOnlinePeerIds` & `appOnlinePeerIds` archived for independent `--verify` recomputation
 *   5. Consistent recovery (SSE error -> real app live + bidirectional zero-diff) < 2,000 ms
 *   6. Exact index-based keyboard focus fallback on return (`expectedFallbackPeerId` from visible rows at capture,
 *      online and != Device A, or search input when list empty) + verified next `Tab` actually moved focus
 *   7. Real DOM verification under active `Online` filter searching `Device-B-ResyncNew`: B = 1, A = 0, total = 1
 */

import { DatabaseSync } from "node:sqlite";
import { spawn, execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import dgram from "node:dgram";
import net from "node:net";
import http from "node:http";
import os from "node:os";
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const __filename = fileURLToPath(import.meta.url);
const __dirname = dirname(__filename);
const REPO_ROOT = resolve(__dirname, "..");

export const DEVICE_A_PEER_ID = "900000001";
export const DEVICE_B_PEER_ID = "900000002";
export const EXPECTED_SEARCH_QUERY = "Device-B-ResyncNew";

/**
 * Exact JavaScript payload injected into the browser HTML by the benchmark proxy AND compiled
 * directly by `--self-test` (`new Function(OBSERVER_SCRIPT_BODY)`) so template-literal escaping
 * regressions are caught deterministically (B2).
 */
export const OBSERVER_SCRIPT_BODY = `
(() => {
  const DETAIL_RE = new RegExp("^/devices/([^/]+)$");
  function parseDetailPeerId(pathname) {
    const m = String(pathname || "").match(DETAIL_RE);
    return m ? m[1] : null;
  }

  const obs = {
    userAgent: navigator.userAgent,
    viewport: { width: window.innerWidth, height: window.innerHeight, dpr: window.devicePixelRatio },
    idleFrameDeltas: [],
    loadFrameDeltas: [],
    over25msFrames: [],
    longAnimationFrames: [],
    samplingLoad: false,
    loadWindowStartPerf: 0,
    loadWindowEndPerf: 0,
    loadWindowStartIso: null,
    loadWindowEndIso: null,
    lastAuthHeader: null,
    ssePresenceCount: 0,
    ssePresenceAtDisconnect: null,
    ssePresenceAtReturn: null,
    disconnectSeen: false,
    sseDisconnectPerf: null,
    snapshotResponseReadyPerf: null,
    storeFirstLivePerf: null,
    storeFirstConsistentPerf: null,
    midLoadConsistencyCheck: null,
    lastObservedFleetFilter: null,
    filterBeforeDetail: null,
    detailPeerIdVisited: null,
    filterImmediatelyAfterReturn: null,
    focusAfterReturn: null,
    focusCheckpoints: [],
    focusAfterTab: null,
    pendingDetailClick: null,
    journeyTimeline: {
      enterDetail: null,
      injectDisconnect: null,
      returnToFleet: null,
      tabAfterReturn: null,
    },
    reportPosted: false,
    // Real Zustand store telemetry mirror (populated strictly by presence.ts read-only sink)
    storeBootId: null,
    storeLastSeq: 0,
    storeFreshness: "disconnected",
    storeOnlineCount: 0,
    storeCommitCount: 0,
    storeReadCurrentOnlineIds: null,
    storeOnlineSet: new Set(),
    // Rolling per-seq history from real Zustand commits (supports zero-stop mid-load alignment)
    seqDeltaLog: [],
    latestBaseBootId: null,
    latestBaseSeq: 0,
    latestBaseSet: new Set(),
  };
  window.__CINDER_BENCH = obs;

  // Register strictly read-only Zustand presence commit sink BEFORE app bundle evaluates.
  window.__CINDER_PRESENCE_SINK__ = (commit) => {
    obs.storeCommitCount += 1;
    obs.storeBootId = commit.bootId;
    obs.storeLastSeq = commit.lastSeq;
    obs.storeFreshness = commit.freshness;
    obs.storeOnlineCount = commit.onlineCount;
    if (typeof commit.readCurrentOnlinePeerIds === "function") {
      obs.storeReadCurrentOnlineIds = commit.readCurrentOnlinePeerIds;
    }

    if (commit.kind === "snapshot" || commit.kind === "reset") {
      obs.storeOnlineSet = new Set(commit.onlinePeerIds || []);
      obs.latestBaseBootId = commit.bootId;
      obs.latestBaseSeq = commit.lastSeq;
      obs.latestBaseSet = new Set(commit.onlinePeerIds || []);
      obs.seqDeltaLog = [];
    } else if (Array.isArray(commit.deltas)) {
      for (const d of commit.deltas) {
        if (d.online) obs.storeOnlineSet.add(d.peer_id);
        else obs.storeOnlineSet.delete(d.peer_id);
        obs.seqDeltaLog.push({
          seq: d.seq,
          peer_id: d.peer_id,
          online: d.online,
          committedAtPerf: commit.committedAtPerf,
        });
      }
      if (obs.seqDeltaLog.length > 4000) {
        obs.seqDeltaLog.splice(0, obs.seqDeltaLog.length - 4000);
      }
    }

    if (obs.disconnectSeen && obs.storeFirstLivePerf === null && commit.freshness === "live") {
      obs.storeFirstLivePerf = commit.committedAtPerf;
      void runMidLoadConsistencyCheck(commit.committedAtPerf);
    }
  };

  function getLiveOnlineSet() {
    return typeof obs.storeReadCurrentOnlineIds === "function"
      ? new Set(obs.storeReadCurrentOnlineIds())
      : obs.storeOnlineSet;
  }

  function detectActiveConnectivityFilter() {
    const btns = Array.from(document.querySelectorAll('div[aria-label="Connectivity filter"] button'));
    for (const b of btns) {
      if (b.getAttribute("aria-pressed") === "true" || b.className.includes("bg-amber-500")) {
        return (b.getAttribute("data-online-filter") || b.textContent || "").trim().toLowerCase();
      }
    }
    return null;
  }

  function listOrderedVisibleRows(limit = 8) {
    const onlineSet = getLiveOnlineSet();
    const btns = Array.from(document.querySelectorAll("button[data-peer-id]"));
    const withTop = btns
      .map((el) => ({
        peerId: el.getAttribute("data-peer-id"),
        top: el.getBoundingClientRect().top,
      }))
      .filter((x) => Boolean(x.peerId))
      .sort((a, b) => a.top - b.top);
    return withTop.slice(0, limit).map((x) => ({
      peerId: x.peerId,
      isOnlineInStore: onlineSet.has(x.peerId),
    }));
  }

  function captureActiveEl() {
    const el = document.activeElement;
    if (!el) return null;
    const peerId = el.getAttribute("data-peer-id");
    const onlineSet = getLiveOnlineSet();
    return {
      tag: el.tagName,
      type: el.getAttribute("type"),
      peerId,
      isOnlineInStore: peerId ? onlineSet.has(peerId) : null,
      placeholder: el.getAttribute("placeholder"),
      ariaLabel: el.getAttribute("aria-label"),
      text: (el.textContent || "").trim().slice(0, 80),
    };
  }

  function reconstructStoreSetAtSeq(targetBootId, targetSeq) {
    if (!targetBootId || obs.latestBaseBootId !== targetBootId) return null;
    if (targetSeq < obs.latestBaseSeq || targetSeq > obs.storeLastSeq) return null;
    const set = new Set(obs.latestBaseSet);
    let reachedSeq = obs.latestBaseSeq;
    let committedAtPerf = obs.storeFirstLivePerf || performance.now();
    for (const d of obs.seqDeltaLog) {
      if (d.seq > targetSeq) break;
      if (d.seq > obs.latestBaseSeq) {
        if (d.online) set.add(d.peer_id);
        else set.delete(d.peer_id);
        reachedSeq = d.seq;
        committedAtPerf = d.committedAtPerf;
      }
    }
    return { set, reachedSeq, committedAtPerf };
  }

  async function runMidLoadConsistencyCheck(liveCommitPerf) {
    if (!obs.lastAuthHeader || obs.storeFirstConsistentPerf !== null) return;
    try {
      const resp = await origFetch("/admin/api/presence/snapshot", {
        headers: { Authorization: obs.lastAuthHeader },
      });
      if (!resp.ok) return;
      const snap = await resp.json();
      const targetSeq = snap.snapshot_seq || 0;
      const deadline = performance.now() + 1800;
      while (performance.now() < deadline) {
        if (obs.storeBootId === snap.boot_id && obs.storeLastSeq >= targetSeq) break;
        await new Promise((r) => setTimeout(r, 15));
      }
      const reconstructed = reconstructStoreSetAtSeq(snap.boot_id, targetSeq);
      if (!reconstructed) return;
      const serverOnline = new Set();
      for (const it of snap.items || []) {
        if (it.online) serverOnline.add(it.peer_id);
      }
      const missing = [...serverOnline].filter((id) => !reconstructed.set.has(id));
      const extra = [...reconstructed.set].filter((id) => !serverOnline.has(id));
      const hasA = reconstructed.set.has("900000001");
      const hasB = reconstructed.set.has("900000002");
      const aligned = reconstructed.reachedSeq === targetSeq || obs.latestBaseSeq === targetSeq;
      const ok =
        obs.storeBootId === snap.boot_id &&
        aligned &&
        missing.length === 0 &&
        extra.length === 0 &&
        !hasA &&
        hasB;
      obs.midLoadConsistencyCheck = {
        serverBootId: snap.boot_id,
        storeBootId: obs.storeBootId,
        serverSnapshotSeq: targetSeq,
        storeMatchedSeq: reconstructed.reachedSeq,
        serverOnlineCount: serverOnline.size,
        appOnlineCount: reconstructed.set.size,
        missingInAppCount: missing.length,
        extraInAppCount: extra.length,
        appHasDeviceA: hasA,
        appHasDeviceB: hasB,
        exactSetMatch: ok,
      };
      if (ok && obs.storeFirstConsistentPerf === null) {
        obs.storeFirstConsistentPerf = Math.max(liveCommitPerf, reconstructed.committedAtPerf);
      }
    } catch {}
  }

  try {
    if (typeof PerformanceObserver !== "undefined") {
      const loafObs = new PerformanceObserver((list) => {
        if (!obs.samplingLoad) return;
        for (const entry of list.getEntries()) {
          obs.longAnimationFrames.push({
            name: entry.name,
            startTimeMs: Number((entry.startTime - obs.loadWindowStartPerf).toFixed(1)),
            duration: Number(entry.duration.toFixed(2)),
            blockingDuration: typeof entry.blockingDuration === "number" ? Number(entry.blockingDuration.toFixed(2)) : null,
          });
        }
      });
      loafObs.observe({ type: "long-animation-frame", buffered: false });
    }
  } catch {}

  let lastRaf = performance.now();
  function tick(now) {
    const dt = now - lastRaf;
    lastRaf = now;
    // Record EVERY positive rAF delta without discarding >=2000ms stalls so long freezes always fail closed.
    if (dt > 0) {
      if (obs.samplingLoad) {
        const idx = obs.loadFrameDeltas.length;
        obs.loadFrameDeltas.push(dt);
        if (dt > 25) {
          obs.over25msFrames.push({
            frameIndex: idx,
            deltaMs: Number(dt.toFixed(3)),
            tOffsetMs: Number((now - obs.loadWindowStartPerf).toFixed(1)),
            pathname: window.location.pathname,
            sseEventsSoFar: obs.ssePresenceCount,
          });
        }
      } else if (obs.idleFrameDeltas.length < 180) {
        obs.idleFrameDeltas.push(dt);
        if (obs.idleFrameDeltas.length === 180) {
          const st = document.getElementById("cinder-bench-status");
          if (st && st.textContent === "BENCH_READY") {
            st.textContent = "IDLE_READY";
          }
        }
      }
    }
    requestAnimationFrame(tick);
  }
  requestAnimationFrame(tick);

  // E1: Capture exact pre-detail filter, clicked peer_id, and visible row index at click time
  document.addEventListener("click", (ev) => {
    if (!obs.samplingLoad) return;
    const target = ev.target && typeof ev.target.closest === "function"
      ? ev.target.closest("button[data-peer-id]")
      : null;
    if (!target) return;
    const peerId = target.getAttribute("data-peer-id");
    const activeFilter = detectActiveConnectivityFilter();
    const visibleRows = listOrderedVisibleRows(8);
    const rowIndex = visibleRows.findIndex((r) => r.peerId === peerId);
    obs.pendingDetailClick = {
      atPerfMs: Number((performance.now() - obs.loadWindowStartPerf).toFixed(2)),
      filter: activeFilter,
      peerId,
      rowIndex: rowIndex >= 0 ? rowIndex : 0,
      visibleRowsBeforeDetail: visibleRows,
    };
  }, true);

  // Track Tab after return automatically and record whether focus actually moved
  window.addEventListener("keyup", (ev) => {
    if (ev.key === "Tab" && obs.focusAfterReturn && !obs.focusAfterTab) {
      const nextActive = captureActiveEl();
      obs.focusAfterTab = nextActive;
      obs.journeyTimeline.tabAfterReturn = {
        atPerfMs: Number((performance.now() - obs.loadWindowStartPerf).toFixed(2)),
        pathname: window.location.pathname,
        fromPeerId: obs.focusAfterReturn.peerId,
        to: nextActive,
        moved: Boolean(nextActive && nextActive.tag !== "BODY" && nextActive.peerId !== obs.focusAfterReturn.peerId),
      };
    }
  }, true);

  const OrigES = window.EventSource;
  window.EventSource = function(url, init) {
    const es = new OrigES(url, init);
    es.addEventListener("presence", () => {
      obs.ssePresenceCount += 1;
    });
    es.addEventListener("error", () => {
      if (!obs.disconnectSeen && obs.samplingLoad) {
        obs.disconnectSeen = true;
        obs.sseDisconnectPerf = performance.now();
        obs.ssePresenceAtDisconnect = obs.ssePresenceCount;
        if (!obs.journeyTimeline.injectDisconnect) {
          obs.journeyTimeline.injectDisconnect = {
            atPerfMs: Number((obs.sseDisconnectPerf - obs.loadWindowStartPerf).toFixed(2)),
            pathname: window.location.pathname,
            detailPeerId: parseDetailPeerId(window.location.pathname),
          };
        }
      }
    });
    return es;
  };
  window.EventSource.prototype = OrigES.prototype;

  const origFetch = window.fetch.bind(window);
  window.fetch = async function(input, init) {
    try {
      const hdrs = init && init.headers;
      if (hdrs) {
        const auth = typeof hdrs.get === "function" ? hdrs.get("Authorization") : (hdrs.Authorization || hdrs.authorization);
        if (auth && String(auth).startsWith("Bearer ")) {
          obs.lastAuthHeader = String(auth);
        }
      }
    } catch {}
    const resp = await origFetch(input, init);
    const url = typeof input === "string" ? input : (input && input.url) || "";
    if (url.includes("/admin/api/presence/snapshot") && resp.ok) {
      if (obs.disconnectSeen && obs.snapshotResponseReadyPerf === null) {
        try {
          await resp.clone().json();
          obs.snapshotResponseReadyPerf = performance.now();
        } catch {}
      }
    }
    return resp;
  };

  obs.startLoadSampling = () => {
    obs.loadFrameDeltas = [];
    obs.over25msFrames = [];
    obs.longAnimationFrames = [];
    obs.ssePresenceCount = 0;
    obs.ssePresenceAtDisconnect = null;
    obs.ssePresenceAtReturn = null;
    obs.disconnectSeen = false;
    obs.sseDisconnectPerf = null;
    obs.snapshotResponseReadyPerf = null;
    obs.storeFirstLivePerf = null;
    obs.storeFirstConsistentPerf = null;
    obs.midLoadConsistencyCheck = null;
    const currentFilter = detectActiveConnectivityFilter();
    if (currentFilter) {
      obs.lastObservedFleetFilter = currentFilter;
    }
    obs.filterBeforeDetail = currentFilter || obs.lastObservedFleetFilter;
    obs.detailPeerIdVisited = parseDetailPeerId(window.location.pathname);
    obs.filterImmediatelyAfterReturn = null;
    obs.focusAfterReturn = null;
    obs.focusCheckpoints = [];
    obs.focusAfterTab = null;
    obs.pendingDetailClick = null;
    obs.journeyTimeline = {
      enterDetail: null,
      injectDisconnect: null,
      returnToFleet: null,
      tabAfterReturn: null,
    };
    obs.reportPosted = false;
    obs.samplingLoad = true;
    obs.loadWindowStartPerf = performance.now();
    obs.loadWindowStartIso = new Date().toISOString();
  };

  obs.stopAndReport = async () => {
    if (obs.samplingLoad) {
      obs.samplingLoad = false;
      obs.loadWindowEndPerf = performance.now();
      obs.loadWindowEndIso = new Date().toISOString();
    }
    try {
      await origFetch("/__bench/stop-load", { method: "POST" });
      await new Promise((r) => setTimeout(r, 350));
    } catch {}

    const sorted = [...obs.loadFrameDeltas].sort((a, b) => a - b);
    const pct = (arr, p) => arr.length ? Number(arr[Math.min(arr.length - 1, Math.floor(arr.length * p))].toFixed(3)) : null;
    const idleSorted = [...obs.idleFrameDeltas].sort((a, b) => a - b);
    const idleMedian = pct(idleSorted, 0.5);
    const idleP95 = pct(idleSorted, 0.95);
    const estimatedRefreshHz = idleMedian ? Math.round(1000 / idleMedian) : null;
    const droppedFramesOver25ms = sorted.filter((d) => d > 25).length;

    let appStateBidirectionalDiff = null;
    if (obs.lastAuthHeader && typeof obs.storeReadCurrentOnlineIds === "function") {
      try {
        const freshResp = await origFetch("/admin/api/presence/snapshot", {
          headers: { Authorization: obs.lastAuthHeader },
        });
        if (freshResp.ok) {
          const freshSnap = await freshResp.json();
          const targetSeq = freshSnap.snapshot_seq || 0;
          const waitDeadline = performance.now() + 3000;
          while (performance.now() < waitDeadline) {
            if (obs.storeBootId === freshSnap.boot_id && obs.storeLastSeq >= targetSeq) break;
            await new Promise((r) => setTimeout(r, 20));
          }
          await new Promise((r) => requestAnimationFrame(() => requestAnimationFrame(r)));

          const directOnlineIds = [...new Set(obs.storeReadCurrentOnlineIds())].sort();
          const directAppOnlineSet = new Set(directOnlineIds);
          const serverOnlineSet = new Set();
          for (const it of freshSnap.items || []) {
            if (it.online) serverOnlineSet.add(it.peer_id);
          }
          const serverOnlineIds = [...serverOnlineSet].sort();
          const missingInApp = serverOnlineIds.filter((id) => !directAppOnlineSet.has(id));
          const extraInApp = directOnlineIds.filter((id) => !serverOnlineSet.has(id));
          const bootIdMatch = Boolean(freshSnap.boot_id && obs.storeBootId === freshSnap.boot_id);
          const watermarkAligned = obs.storeLastSeq === targetSeq;
          const directStoreReadVerified =
            directAppOnlineSet.size === obs.storeOnlineCount &&
            obs.storeFreshness === "live";

          appStateBidirectionalDiff = {
            serverBootId: freshSnap.boot_id || null,
            appBootId: obs.storeBootId,
            bootIdMatch,
            serverSnapshotSeq: targetSeq,
            appLastSeq: obs.storeLastSeq,
            appFreshness: obs.storeFreshness,
            watermarkAligned,
            directStoreReadVerified,
            serverOnlineCount: serverOnlineSet.size,
            appOnlineCount: directAppOnlineSet.size,
            appStoreOnlineCountField: obs.storeOnlineCount,
            missingInAppCount: missingInApp.length,
            extraInAppCount: extraInApp.length,
            missingInAppSample: missingInApp.slice(0, 10),
            extraInAppSample: extraInApp.slice(0, 10),
            serverOnlinePeerIds: serverOnlineIds,
            appOnlinePeerIds: directOnlineIds,
            appHasDeviceA: directAppOnlineSet.has("900000001"),
            appHasDeviceB: directAppOnlineSet.has("900000002"),
            exactSetMatch:
              bootIdMatch &&
              watermarkAligned &&
              directStoreReadVerified &&
              missingInApp.length === 0 &&
              extraInApp.length === 0,
          };
        }
      } catch {}
    }

    const peerButtons = Array.from(document.querySelectorAll("button[data-peer-id]")).map((el) => el.getAttribute("data-peer-id"));
    const deviceBCountInDom = peerButtons.filter((id) => id === "900000002").length;
    const deviceACountInDom = peerButtons.filter((id) => id === "900000001").length;
    const searchInput = document.querySelector('input[type="search"]');
    const kpiCards = Array.from(document.querySelectorAll("div")).filter((d) => d.textContent && d.textContent.trim().startsWith("Online Now"));
    const onlineFilterActive = detectActiveConnectivityFilter() === "online";

    const recoveryMs = {
      snapshotResponseReady:
        obs.sseDisconnectPerf !== null && obs.snapshotResponseReadyPerf !== null
          ? Number((obs.snapshotResponseReadyPerf - obs.sseDisconnectPerf).toFixed(2))
          : null,
      appEnteredLive:
        obs.sseDisconnectPerf !== null && obs.storeFirstLivePerf !== null
          ? Number((obs.storeFirstLivePerf - obs.sseDisconnectPerf).toFixed(2))
          : null,
      appFirstConsistentZeroDiff:
        obs.sseDisconnectPerf !== null && obs.storeFirstConsistentPerf !== null
          ? Number((obs.storeFirstConsistentPerf - obs.sseDisconnectPerf).toFixed(2))
          : null,
    };

    const report = {
      userAgent: obs.userAgent,
      viewport: obs.viewport,
      estimatedRefreshHz,
      idleSampleCount: idleSorted.length,
      idleBaselineMs: { p50: idleMedian, p95: idleP95, max: idleSorted.length ? Number(idleSorted[idleSorted.length - 1].toFixed(3)) : null },
      samplingWindowStartIso: obs.loadWindowStartIso,
      samplingWindowEndIso: obs.loadWindowEndIso,
      samplingWindowMs: Number((obs.loadWindowEndPerf - obs.loadWindowStartPerf).toFixed(1)),
      frameSamples: sorted.length,
      droppedFramesOver25ms,
      over25msFrames: obs.over25msFrames,
      longAnimationFrameCount: obs.longAnimationFrames.length,
      longAnimationFramesSample: obs.longAnimationFrames.slice(0, 5),
      frameTimeMs: {
        p50: pct(sorted, 0.5),
        p95: pct(sorted, 0.95),
        p99: pct(sorted, 0.99),
        max: sorted.length ? Number(sorted[sorted.length - 1].toFixed(3)) : null,
      },
      p95DeltaOverIdleMs: idleP95 !== null && sorted.length ? Number((pct(sorted, 0.95) - idleP95).toFixed(3)) : null,
      sseEventsReceivedInWindow: obs.ssePresenceCount,
      ssePresenceAtDisconnect: obs.ssePresenceAtDisconnect,
      ssePresenceAtReturn: obs.ssePresenceAtReturn,
      storeCommitCount: obs.storeCommitCount,
      recoveryMs,
      midLoadConsistencyCheck: obs.midLoadConsistencyCheck,
      appStateBidirectionalDiff,
      journeyTimeline: obs.journeyTimeline,
      filterBeforeDetail: obs.journeyTimeline.enterDetail ? obs.journeyTimeline.enterDetail.filter : obs.filterBeforeDetail,
      detailPeerIdVisited: obs.journeyTimeline.enterDetail ? obs.journeyTimeline.enterDetail.peerId : obs.detailPeerIdVisited,
      filterImmediatelyAfterReturn: obs.filterImmediatelyAfterReturn,
      onlineFilterActive,
      searchValueAtReport: searchInput ? searchInput.value : null,
      focusImmediatelyAfterReturn: obs.focusAfterReturn,
      focusCheckpoints: obs.focusCheckpoints,
      focusAfterTab: obs.focusAfterTab,
      activeElementAtReport: captureActiveEl(),
      deviceACountInDom,
      deviceBCountInDom,
      renderedPeerButtonsCount: peerButtons.length,
      kpiSnippet: kpiCards.length ? kpiCards[0].textContent.trim().slice(0, 60) : null,
      rawIdleFrameDeltasMs: obs.idleFrameDeltas.map((x) => Number(x.toFixed(3))),
      rawLoadFrameDeltasMs: obs.loadFrameDeltas.map((x) => Number(x.toFixed(3))),
    };
    obs.reportPosted = true;
    const postResp = await origFetch("/__bench/telemetry", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(report),
    });
    const postResult = await postResp.json().catch(() => ({ passed: false, failures: ["telemetry_post_failed"] }));
    const statusEl = document.getElementById("cinder-bench-status");
    if (statusEl) {
      statusEl.textContent =
        (postResult.passed ? "BENCH_DONE " : "BENCH_FAILED ") +
        "over25=" + report.droppedFramesOver25ms +
        " p95=" + report.frameTimeMs.p95 + "ms" +
        " rec=" + recoveryMs.appFirstConsistentZeroDiff + "ms" +
        " appMatch=" + (appStateBidirectionalDiff ? appStateBidirectionalDiff.exactSetMatch : "n/a") +
        (postResult.passed ? "" : " fail=" + (postResult.failures || []).join(";"));
    }
    return report;
  };

  // E1: Track ordered route transitions (enter detail -> disconnect on that detail -> return to Fleet)
  let detailPeerAtDisconnect = null;
  setInterval(() => {
    const activeFilter = detectActiveConnectivityFilter();
    const hasFilter = activeFilter !== null;
    const detailPeer = parseDetailPeerId(window.location.pathname);
    const isDetail = !hasFilter && Boolean(detailPeer);

    if (hasFilter && !obs.disconnectSeen) {
      obs.lastObservedFleetFilter = activeFilter;
    }

    if (obs.samplingLoad && isDetail && detailPeer && !obs.journeyTimeline.enterDetail) {
      const clickInfo = obs.pendingDetailClick;
      obs.journeyTimeline.enterDetail = {
        atPerfMs: Number((performance.now() - obs.loadWindowStartPerf).toFixed(2)),
        pathname: window.location.pathname,
        filter: (clickInfo && clickInfo.filter) || obs.lastObservedFleetFilter,
        peerId: detailPeer,
        rowIndex: clickInfo && clickInfo.peerId === detailPeer ? clickInfo.rowIndex : 0,
        visibleRowsBeforeDetail: clickInfo ? clickInfo.visibleRowsBeforeDetail : [],
      };
      obs.filterBeforeDetail = obs.journeyTimeline.enterDetail.filter;
      obs.detailPeerIdVisited = detailPeer;
    }

    if (obs.disconnectSeen && isDetail && detailPeer && detailPeerAtDisconnect === null) {
      detailPeerAtDisconnect = detailPeer;
    }

    if (obs.disconnectSeen && detailPeerAtDisconnect !== null && hasFilter && !obs.journeyTimeline.returnToFleet) {
      const returnAtPerfMs = Number((performance.now() - obs.loadWindowStartPerf).toFixed(2));
      const priorRowIndex = obs.journeyTimeline.enterDetail ? obs.journeyTimeline.enterDetail.rowIndex : 0;
      obs.filterImmediatelyAfterReturn = activeFilter;
      obs.ssePresenceAtReturn = obs.ssePresenceCount;
      obs.journeyTimeline.returnToFleet = {
        atPerfMs: returnAtPerfMs,
        pathname: window.location.pathname,
        filter: activeFilter,
        returnedFromDetailPeerId: detailPeerAtDisconnect,
        priorRowIndex,
        visibleRowsAtFocus: null,
        expectedFallbackIndex: null,
        expectedFallbackPeerId: null,
      };
      void origFetch("/__bench/mark-return", { method: "POST" });
      setTimeout(() => {
        obs.focusCheckpoints.push({ offsetMs: 100, active: captureActiveEl() });
      }, 100);
      setTimeout(() => {
        const active = captureActiveEl();
        const visibleRows = listOrderedVisibleRows(8);
        const expectedIdx = visibleRows.length > 0
          ? Math.min(Math.max(0, priorRowIndex), visibleRows.length - 1)
          : -1;
        obs.focusAfterReturn = active;
        obs.journeyTimeline.returnToFleet.visibleRowsAtFocus = visibleRows;
        obs.journeyTimeline.returnToFleet.expectedFallbackIndex = expectedIdx;
        obs.journeyTimeline.returnToFleet.expectedFallbackPeerId =
          expectedIdx >= 0 ? visibleRows[expectedIdx].peerId : null;
        obs.focusCheckpoints.push({ offsetMs: 400, active });
      }, 400);
      setTimeout(() => {
        obs.focusCheckpoints.push({ offsetMs: 1500, active: captureActiveEl() });
      }, 1500);
    }
  }, 50);

  // Mount unobtrusive benchmark bar strictly on benchmark proxy
  window.addEventListener("DOMContentLoaded", () => {
    const bar = document.createElement("div");
    bar.id = "cinder-bench-bar";
    bar.style.cssText = "position:fixed;bottom:8px;right:8px;z-index:99999;display:flex;gap:6px;align-items:center;background:rgba(15,23,42,0.92);color:#f8fafc;padding:6px 10px;border-radius:8px;border:1px solid #f59e0b;font:11px/1.2 monospace;";
    const b1 = document.createElement("button");
    b1.type = "button";
    b1.textContent = "Bench: Start 75/s Load";
    b1.style.cssText = "background:#f59e0b;color:#0f172a;padding:4px 8px;border-radius:4px;font-weight:700;cursor:pointer;";
    b1.onclick = () => {
      obs.startLoadSampling();
      void origFetch("/__bench/start-load", { method: "POST" });
      status.textContent = "LOAD_RUNNING";
    };
    const b2 = document.createElement("button");
    b2.type = "button";
    b2.textContent = "Bench: Inject SSE Drop";
    b2.style.cssText = "background:#ef4444;color:#fff;padding:4px 8px;border-radius:4px;font-weight:700;cursor:pointer;";
    b2.onclick = () => {
      obs.journeyTimeline.injectDisconnect = {
        atPerfMs: Number((performance.now() - obs.loadWindowStartPerf).toFixed(2)),
        pathname: window.location.pathname,
        detailPeerId: parseDetailPeerId(window.location.pathname),
      };
      void origFetch("/__bench/inject-disconnect", { method: "POST" });
      status.textContent = "SSE_DROPPED_A_OFF_B_ON";
    };
    const b3 = document.createElement("button");
    b3.type = "button";
    b3.textContent = "Bench: Save Report";
    b3.style.cssText = "background:#10b981;color:#0f172a;padding:4px 8px;border-radius:4px;font-weight:700;cursor:pointer;";
    b3.onmousedown = (e) => e.preventDefault();
    b3.onclick = () => {
      void obs.stopAndReport();
    };
    const status = document.createElement("span");
    status.id = "cinder-bench-status";
    status.textContent = "BENCH_READY";
    bar.append(b1, b2, b3, status);
    document.body.appendChild(bar);
  });
})();
`;

export function computePercentile(sortedArr, p) {
  if (!Array.isArray(sortedArr) || sortedArr.length === 0) return null;
  const idx = Math.min(sortedArr.length - 1, Math.floor(sortedArr.length * p));
  return Number(sortedArr[idx].toFixed(3));
}

/**
 * Strips all `CINDER_*`, `DATABASE_URL`, and `POSTGRES_*` variables from child process env
 * so benchmark invocations can NEVER connect to or mutate an operator's configured database or keys.
 */
export function buildCleanChildEnv(baseEnv = process.env) {
  const clean = {};
  for (const [key, value] of Object.entries(baseEnv)) {
    if (value === undefined) continue;
    if (
      key.startsWith("CINDER_") ||
      key === "DATABASE_URL" ||
      key.startsWith("POSTGRES_")
    ) {
      continue;
    }
    clean[key] = value;
  }
  return clean;
}

/**
 * Allocates an isolated benchmark data directory without ever destructively deleting user directories.
 */
export function createIsolatedRunDir({ requestedDir = null, workDir = os.tmpdir() } = {}) {
  if (requestedDir) {
    const abs = resolve(requestedDir);
    if (existsSync(abs)) {
      const entries = readdirSync(abs);
      if (entries.length > 0) {
        throw new Error(
          `Refusing to use non-empty --data-dir "${abs}" (${entries.length} existing entries). Pass an empty/new directory or omit --data-dir to use an atomic temporary directory.`,
        );
      }
      return { dataDir: abs, ownsTempDir: false };
    }
    mkdirSync(abs, { recursive: true });
    return { dataDir: abs, ownsTempDir: false };
  }
  mkdirSync(workDir, { recursive: true });
  const dataDir = mkdtempSync(join(workDir, "cinderdesk-m2-bench-"));
  return { dataDir, ownsTempDir: true };
}

/**
 * Verifies a loopback TCP or UDP port is genuinely free before spawning the benchmark instance (B1).
 */
export async function assertPortFree(port, protocol = "tcp") {
  if (protocol === "udp") {
    await new Promise((resolveBind, rejectBind) => {
      const sock = dgram.createSocket("udp4");
      sock.once("error", (err) => {
        try { sock.close(); } catch {}
        rejectBind(new Error(`UDP port 127.0.0.1:${port} is already in use or unavailable: ${err.message}`));
      });
      sock.bind(port, "127.0.0.1", () => {
        sock.close(() => resolveBind());
      });
    });
    return;
  }
  await new Promise((resolveListen, rejectListen) => {
    const srv = net.createServer();
    srv.unref();
    srv.once("error", (err) => {
      rejectListen(new Error(`TCP port 127.0.0.1:${port} is already in use or unavailable: ${err.message}`));
    });
    srv.listen(port, "127.0.0.1", () => {
      srv.close(() => resolveListen());
    });
  });
}

export function recomputeSetDiff(serverOnlinePeerIds, appOnlinePeerIds) {
  const serverSet = new Set(serverOnlinePeerIds);
  const appSet = new Set(appOnlinePeerIds);
  const missingInApp = [...serverSet].filter((id) => !appSet.has(id)).sort();
  const extraInApp = [...appSet].filter((id) => !serverSet.has(id)).sort();
  return {
    serverOnlineCount: serverSet.size,
    appOnlineCount: appSet.size,
    missingInApp,
    extraInApp,
    missingInAppCount: missingInApp.length,
    extraInAppCount: extraInApp.length,
    appHasDeviceA: appSet.has(DEVICE_A_PEER_ID),
    appHasDeviceB: appSet.has(DEVICE_B_PEER_ID),
  };
}

export function evaluateAcceptanceGates(fullReport) {
  const failures = [];
  const ct = fullReport?.clientTelemetry;
  if (!ct) {
    return { passed: false, failures: ["missing_client_telemetry"] };
  }

  // 1. 60 Hz frame budget (ARCHITECTURE.md §8 M2 exit criteria)
  if (typeof ct.frameSamples !== "number" || ct.frameSamples < 180) {
    failures.push(`insufficient_frame_samples:${ct.frameSamples ?? "null"}`);
  }
  if (typeof ct.droppedFramesOver25ms !== "number" || ct.droppedFramesOver25ms !== 0) {
    failures.push(`over_25ms_frames_nonzero:${ct.droppedFramesOver25ms ?? "null"}`);
  }
  if (typeof ct.p95DeltaOverIdleMs !== "number" || ct.p95DeltaOverIdleMs >= 1.0) {
    failures.push(`p95_delta_exceeds_1ms:${ct.p95DeltaOverIdleMs ?? "null"}`);
  }

  // 2. Sustained load strictly within 50-100 evt/s overall AND across all 3 journey phases
  const load = fullReport?.loadCoverage;
  const rate = fullReport?.achievedUdpEventsPerSec;
  if (typeof rate !== "number" || rate < 50 || rate > 100) {
    failures.push(`udp_rate_out_of_range_50_100:${rate ?? "null"}`);
  }
  if (
    !load ||
    !load.loadActiveAtDisconnect ||
    !load.loadActiveAtABSwitch ||
    !load.loadActiveAtReturn ||
    !(load.udpSentAfterDisconnect > 0) ||
    !(load.udpSentAfterReturn > 0)
  ) {
    failures.push("sustained_load_did_not_span_disconnect_ab_and_return");
  } else {
    for (const [phaseName, phaseRate] of [
      ["preDisconnect", load.preDisconnectRatePerSec],
      ["disconnectToReturn", load.disconnectToReturnRatePerSec],
      ["postReturn", load.postReturnRatePerSec],
    ]) {
      if (typeof phaseRate !== "number" || phaseRate < 50 || phaseRate > 100) {
        failures.push(`phase_rate_out_of_range_50_100:${phaseName}=${phaseRate ?? "null"}`);
      }
    }
  }

  // 3. E1: Ordered M2 journey timeline (Online -> Device A -> Disconnect on A -> Return Online -> Tab)
  const tl = ct.journeyTimeline;
  if (!tl || !tl.enterDetail || !tl.injectDisconnect || !tl.returnToFleet || !tl.tabAfterReturn) {
    failures.push("incomplete_journey_timeline");
  } else {
    if (tl.enterDetail.filter !== "online") {
      failures.push(`enter_detail_filter_not_online:${tl.enterDetail.filter ?? "null"}`);
    }
    if (tl.enterDetail.peerId !== DEVICE_A_PEER_ID || tl.enterDetail.pathname !== `/devices/${DEVICE_A_PEER_ID}`) {
      failures.push(`enter_detail_not_device_a:${tl.enterDetail.peerId ?? "null"}`);
    }
    if (typeof tl.enterDetail.rowIndex !== "number" || tl.enterDetail.rowIndex < 0) {
      failures.push(`enter_detail_missing_row_index:${tl.enterDetail.rowIndex ?? "null"}`);
    }
    if (
      tl.injectDisconnect.detailPeerId !== DEVICE_A_PEER_ID ||
      tl.injectDisconnect.pathname !== `/devices/${DEVICE_A_PEER_ID}`
    ) {
      failures.push(
        `disconnect_not_on_device_a_detail:${tl.injectDisconnect.pathname ?? "null"}`,
      );
    }
    if (
      tl.returnToFleet.filter !== "online" ||
      tl.returnToFleet.returnedFromDetailPeerId !== DEVICE_A_PEER_ID
    ) {
      failures.push(
        `return_timeline_invalid:filter=${tl.returnToFleet.filter ?? "null"},from=${tl.returnToFleet.returnedFromDetailPeerId ?? "null"}`,
      );
    }
    const tEnter = tl.enterDetail.atPerfMs;
    const tDisc = tl.injectDisconnect.atPerfMs;
    const tRet = tl.returnToFleet.atPerfMs;
    const tTab = tl.tabAfterReturn.atPerfMs;
    if (
      !(typeof tEnter === "number" &&
        typeof tDisc === "number" &&
        typeof tRet === "number" &&
        typeof tTab === "number" &&
        tEnter < tDisc &&
        tDisc < tRet &&
        tRet < tTab)
    ) {
      failures.push(`journey_timeline_out_of_order:${tEnter},${tDisc},${tRet},${tTab}`);
    }
  }

  // 4. Real Zustand presence store full-set bidirectional zero-diff + A offline + B online
  const diff = ct.appStateBidirectionalDiff;
  if (!diff || !diff.exactSetMatch) {
    failures.push(
      `app_state_set_mismatch:missing=${diff?.missingInAppCount ?? "null"},extra=${diff?.extraInAppCount ?? "null"},aligned=${diff?.watermarkAligned ?? "null"}`,
    );
  }
  if (!diff?.directStoreReadVerified) {
    failures.push("direct_zustand_store_read_not_verified");
  }
  if (
    !Array.isArray(diff?.serverOnlinePeerIds) ||
    !Array.isArray(diff?.appOnlinePeerIds) ||
    diff.serverOnlinePeerIds.length === 0
  ) {
    failures.push("missing_archived_online_peer_id_sets");
  }
  if (diff?.appHasDeviceA !== false || diff?.appHasDeviceB !== true) {
    failures.push(`ab_membership_invalid:hasA=${diff?.appHasDeviceA},hasB=${diff?.appHasDeviceB}`);
  }

  // 5. Recovery latency measured to real app live + consistent zero-diff (< 2,000 ms)
  const rec = ct.recoveryMs;
  if (
    !rec ||
    typeof rec.snapshotResponseReady !== "number" ||
    typeof rec.appEnteredLive !== "number" ||
    typeof rec.appFirstConsistentZeroDiff !== "number" ||
    rec.appFirstConsistentZeroDiff >= 2000
  ) {
    failures.push(
      `consistent_recovery_not_under_2000ms:snap=${rec?.snapshotResponseReady ?? "null"},live=${rec?.appEnteredLive ?? "null"},consistent=${rec?.appFirstConsistentZeroDiff ?? "null"}`,
    );
  }

  // 6. E1: Exact index-based fallback adjacency + verified next Tab movement
  const f = ct.focusImmediatelyAfterReturn;
  const expectedPeerId = tl?.returnToFleet?.expectedFallbackPeerId ?? null;
  const visibleRowsAtFocus = tl?.returnToFleet?.visibleRowsAtFocus;
  const focusedExpectedOnlineAdjacent =
    Boolean(f) &&
    f.tag === "BUTTON" &&
    Boolean(f.peerId) &&
    f.peerId !== DEVICE_A_PEER_ID &&
    f.isOnlineInStore === true &&
    Array.isArray(visibleRowsAtFocus) &&
    visibleRowsAtFocus.length >= 2 &&
    expectedPeerId !== null &&
    f.peerId === expectedPeerId;
  const focusedAllowedSearchWhenEmpty =
    Boolean(f) &&
    f.tag === "INPUT" &&
    f.type === "search" &&
    Array.isArray(visibleRowsAtFocus) &&
    visibleRowsAtFocus.length === 0;
  if (!focusedExpectedOnlineAdjacent && !focusedAllowedSearchWhenEmpty) {
    failures.push(
      `return_focus_adjacency_invalid:actual=${f?.peerId ?? f?.tag ?? "null"},expected=${expectedPeerId ?? "null"},online=${f?.isOnlineInStore ?? "null"}`,
    );
  }

  const fTab = ct.focusAfterTab;
  const tabActuallyMoved =
    Boolean(fTab) &&
    Boolean(fTab.tag) &&
    fTab.tag !== "BODY" &&
    fTab.tag !== "HTML" &&
    (!f?.peerId || fTab.peerId !== f.peerId) &&
    tl?.tabAfterReturn?.moved === true;
  if (!tabActuallyMoved) {
    failures.push(
      `focus_after_tab_did_not_move:from=${f?.peerId ?? "null"},to=${fTab?.peerId ?? fTab?.tag ?? "null"}`,
    );
  }

  // 7. E1: Real DOM verification under active Online filter searching exact Device B alias
  if (ct.searchValueAtReport !== EXPECTED_SEARCH_QUERY) {
    failures.push(`search_value_mismatch:${ct.searchValueAtReport ?? "null"}`);
  }
  if (
    ct.onlineFilterActive !== true ||
    ct.deviceBCountInDom !== 1 ||
    ct.deviceACountInDom !== 0 ||
    ct.renderedPeerButtonsCount !== 1
  ) {
    failures.push(
      `online_filter_dom_invalid:active=${ct.onlineFilterActive},B=${ct.deviceBCountInDom},A=${ct.deviceACountInDom},rows=${ct.renderedPeerButtonsCount}`,
    );
  }

  return { passed: failures.length === 0, failures };
}

async function runSelfTest(opts) {
  const onlineIds = [DEVICE_B_PEER_ID, "900000003", "900000004"];
  const validSample = {
    achievedUdpEventsPerSec: 74.2,
    loadCoverage: {
      loadActiveAtDisconnect: true,
      loadActiveAtABSwitch: true,
      loadActiveAtReturn: true,
      udpSentAfterDisconnect: 450,
      udpSentAfterReturn: 120,
      preDisconnectRatePerSec: 73.5,
      disconnectToReturnRatePerSec: 75.1,
      postReturnRatePerSec: 72.8,
    },
    clientTelemetry: {
      frameSamples: 1400,
      droppedFramesOver25ms: 0,
      p95DeltaOverIdleMs: -0.1,
      filterBeforeDetail: "online",
      detailPeerIdVisited: DEVICE_A_PEER_ID,
      filterImmediatelyAfterReturn: "online",
      searchValueAtReport: EXPECTED_SEARCH_QUERY,
      journeyTimeline: {
        enterDetail: {
          atPerfMs: 1200,
          pathname: `/devices/${DEVICE_A_PEER_ID}`,
          filter: "online",
          peerId: DEVICE_A_PEER_ID,
          rowIndex: 0,
        },
        injectDisconnect: {
          atPerfMs: 2400,
          pathname: `/devices/${DEVICE_A_PEER_ID}`,
          detailPeerId: DEVICE_A_PEER_ID,
        },
        returnToFleet: {
          atPerfMs: 5400,
          pathname: "/devices",
          filter: "online",
          returnedFromDetailPeerId: DEVICE_A_PEER_ID,
          priorRowIndex: 0,
          visibleRowsAtFocus: [
            { peerId: DEVICE_B_PEER_ID, isOnlineInStore: true },
            { peerId: "900000003", isOnlineInStore: true },
          ],
          expectedFallbackIndex: 0,
          expectedFallbackPeerId: DEVICE_B_PEER_ID,
        },
        tabAfterReturn: {
          atPerfMs: 7200,
          pathname: "/devices",
          fromPeerId: DEVICE_B_PEER_ID,
          to: { tag: "BUTTON", peerId: "900000003", isOnlineInStore: true },
          moved: true,
        },
      },
      appStateBidirectionalDiff: {
        exactSetMatch: true,
        directStoreReadVerified: true,
        missingInAppCount: 0,
        extraInAppCount: 0,
        watermarkAligned: true,
        appHasDeviceA: false,
        appHasDeviceB: true,
        serverOnlinePeerIds: onlineIds,
        appOnlinePeerIds: onlineIds,
      },
      recoveryMs: {
        snapshotResponseReady: 1120,
        appEnteredLive: 1128,
        appFirstConsistentZeroDiff: 1185,
      },
      focusImmediatelyAfterReturn: {
        tag: "BUTTON",
        peerId: DEVICE_B_PEER_ID,
        isOnlineInStore: true,
      },
      focusAfterTab: {
        tag: "BUTTON",
        peerId: "900000003",
        isOnlineInStore: true,
      },
      onlineFilterActive: true,
      deviceBCountInDom: 1,
      deviceACountInDom: 0,
      renderedPeerButtonsCount: 1,
    },
  };

  const passRes = evaluateAcceptanceGates(validSample);
  if (!passRes.passed) {
    console.error("[self-test] FAIL: valid sample rejected:", passRes.failures);
    process.exit(1);
  }

  // E1 + M2 negative gates: every regression MUST fail closed
  const badCases = [
    ["non-zero app diff", (s) => { s.clientTelemetry.appStateBidirectionalDiff.exactSetMatch = false; }],
    [">25ms frame", (s) => { s.clientTelemetry.droppedFramesOver25ms = 1; }],
    ["rate > 100", (s) => { s.achievedUdpEventsPerSec = 102.5; }],
    ["phase rate out of range", (s) => { s.loadCoverage.postReturnRatePerSec = 32.0; }],
    ["enter detail filter was All", (s) => { s.clientTelemetry.journeyTimeline.enterDetail.filter = "all"; }],
    ["switched to other detail before disconnect", (s) => {
      s.clientTelemetry.journeyTimeline.injectDisconnect.pathname = "/devices/900000999";
      s.clientTelemetry.journeyTimeline.injectDisconnect.detailPeerId = "900000999";
    }],
    ["timeline out of order", (s) => { s.clientTelemetry.journeyTimeline.returnToFleet.atPerfMs = 2000; }],
    ["wrong fallback row (not expected adjacent)", (s) => {
      s.clientTelemetry.focusImmediatelyAfterReturn.peerId = "900000003";
    }],
    ["focus landed on offline row", (s) => { s.clientTelemetry.focusImmediatelyAfterReturn.isOnlineInStore = false; }],
    ["Tab stayed on same row", (s) => {
      s.clientTelemetry.focusAfterTab.peerId = DEVICE_B_PEER_ID;
      s.clientTelemetry.journeyTimeline.tabAfterReturn.moved = false;
    }],
    ["empty search value", (s) => { s.clientTelemetry.searchValueAtReport = ""; }],
    ["Device A visible in DOM", (s) => { s.clientTelemetry.deviceACountInDom = 1; }],
    ["missing archived peer sets", (s) => { s.clientTelemetry.appStateBidirectionalDiff.serverOnlinePeerIds = []; }],
  ];
  for (const [label, mutate] of badCases) {
    const sample = structuredClone(validSample);
    mutate(sample);
    if (evaluateAcceptanceGates(sample).passed) {
      console.error(`[self-test] FAIL: "${label}" must fail closed`);
      process.exit(1);
    }
  }

  // B2: Compile the EXACT runtime-evaluated observer string injected into browser HTML
  try {
    new Function(OBSERVER_SCRIPT_BODY);
  } catch (err) {
    console.error("[self-test] FAIL: evaluated OBSERVER_SCRIPT_BODY has invalid JS syntax:", err);
    process.exit(1);
  }
  // Prove the same compiler check catches the ade9229 template-literal regex-unescaping regression
  let caughtBrokenRegex = false;
  try {
    const brokenEvaluated = `const m = window.location.pathname.match(/\/devices\/([^/]+)/);`;
    new Function(brokenEvaluated);
  } catch {
    caughtBrokenRegex = true;
  }
  if (!caughtBrokenRegex) {
    console.error("[self-test] FAIL: observer syntax check failed to catch broken template regex");
    process.exit(1);
  }

  // B1: Verify assertPortFree rejects an occupied loopback port (skipping only if sandbox blocks bind)
  let occupiedPortChecked = false;
  const blocker = net.createServer();
  try {
    await new Promise((res, rej) => {
      blocker.once("error", rej);
      blocker.listen(0, "127.0.0.1", res);
    });
    const busyPort = blocker.address().port;
    let busyRejected = false;
    try {
      await assertPortFree(busyPort, "tcp");
    } catch {
      busyRejected = true;
    }
    if (!busyRejected) {
      console.error("[self-test] FAIL: assertPortFree accepted an occupied TCP port");
      process.exit(1);
    }
    occupiedPortChecked = true;
  } catch (err) {
    if (err?.code !== "EPERM" && err?.code !== "EACCES") {
      console.error("[self-test] FAIL: unexpected error during port-conflict self-test:", err);
      process.exit(1);
    }
  } finally {
    try { blocker.close(); } catch {}
  }

  // P1 + Section 6: Data-safety, env-isolation & real 3-subcommand CLI isolation self-test
  const sandboxRoot = mkdtempSync(join(os.tmpdir(), "cinderdesk-bench-isolation-test-"));
  let cliIsolationVerified = false;
  try {
    const sentinelDir = join(sandboxRoot, "existing-prod-dir");
    mkdirSync(sentinelDir, { recursive: true });
    const sentinelFile = join(sentinelDir, "sentinel.txt");
    writeFileSync(sentinelFile, "DO_NOT_DELETE");

    const externalDbPath = join(sandboxRoot, "external-prod.sqlite3");
    const extDb = new DatabaseSync(externalDbPath);
    extDb.exec("CREATE TABLE prod_sentinel (val TEXT NOT NULL); INSERT INTO prod_sentinel VALUES ('UNTOUCHED');");
    extDb.close();

    // 1. Existing non-empty --data-dir MUST throw without deleting sentinel.txt
    let refused = false;
    try {
      createIsolatedRunDir({ requestedDir: sentinelDir });
    } catch {
      refused = true;
    }
    if (!refused || readFileSync(sentinelFile, "utf8") !== "DO_NOT_DELETE") {
      console.error("[self-test] FAIL: non-empty --data-dir was not refused safely");
      process.exit(1);
    }

    // 2. Default allocation creates an atomic unique temp dir under workDir without touching sentinelDir
    const { dataDir: autoDir, ownsTempDir } = createIsolatedRunDir({ workDir: sandboxRoot });
    if (!ownsTempDir || !existsSync(autoDir) || autoDir === sentinelDir) {
      console.error("[self-test] FAIL: atomic temp dir creation failed");
      process.exit(1);
    }

    // 3. Clean child env strips all CINDER_* / DATABASE_URL / POSTGRES_* overrides
    const poisonedEnv = {
      ...process.env,
      CINDER_DATABASE_URL: `sqlite://${externalDbPath}`,
      CINDER_DB_PATH: externalDbPath,
      CINDER_DATA_DIR: sentinelDir,
      CINDER_MASTER_KEY: "11".repeat(32),
      DATABASE_URL: "postgres://prod:secret@127.0.0.1/prod",
      POSTGRES_PASSWORD: "secret",
    };
    const cleanEnv = buildCleanChildEnv(poisonedEnv);
    for (const forbidden of [
      "CINDER_DATABASE_URL",
      "CINDER_DB_PATH",
      "CINDER_DATA_DIR",
      "CINDER_MASTER_KEY",
      "DATABASE_URL",
      "POSTGRES_PASSWORD",
    ]) {
      if (forbidden in cleanEnv) {
        console.error("[self-test] FAIL: buildCleanChildEnv leaked:", forbidden);
        process.exit(1);
      }
    }

    // 4. Real 3-subcommand CLI isolation (migrate + user create + doctor) under poisoned parent env
    const binExists = existsSync(opts.bin);
    if (opts.requireCliIsolation && !binExists) {
      console.error(`[self-test] FAIL: --require-cli-isolation set but binary missing at ${opts.bin}`);
      process.exit(1);
    }
    if (binExists) {
      const isoDbPath = join(autoDir, "cinderdesk.sqlite3");
      const isoDbUrl = `sqlite://${isoDbPath}`;
      execFileSync(opts.bin, ["migrate", "--data-dir", autoDir, "--database-url", isoDbUrl], {
        stdio: "pipe",
        env: cleanEnv,
      });
      execFileSync(
        opts.bin,
        [
          "user",
          "create",
          "--data-dir",
          autoDir,
          "--database-url",
          isoDbUrl,
          "--username",
          "bench_iso_admin",
          "--password",
          "BenchPass!2026",
          "--role",
          "admin",
        ],
        { stdio: "pipe", env: cleanEnv },
      );
      execFileSync(
        opts.bin,
        ["doctor", "--data-dir", autoDir, "--database-url", isoDbUrl, "--skip-port-checks"],
        { stdio: "pipe", env: cleanEnv },
      );

      // Verify bench_iso_admin exists ONLY in isolated DB
      const isoDb = new DatabaseSync(isoDbPath, { readOnly: true });
      const createdUser = isoDb
        .prepare("SELECT username, role FROM users WHERE username = 'bench_iso_admin'")
        .get();
      isoDb.close();
      if (createdUser?.username !== "bench_iso_admin" || createdUser?.role !== "admin") {
        console.error("[self-test] FAIL: isolated CLI subcommands did not create expected user");
        process.exit(1);
      }

      // Verify sentinel directory contents & external SQLite schema/rows are 100% untouched
      if (
        JSON.stringify(readdirSync(sentinelDir)) !== JSON.stringify(["sentinel.txt"]) ||
        readFileSync(sentinelFile, "utf8") !== "DO_NOT_DELETE"
      ) {
        console.error("[self-test] FAIL: sentinel directory was mutated by CLI subcommands");
        process.exit(1);
      }
      const extCheck = new DatabaseSync(externalDbPath, { readOnly: true });
      const tables = extCheck
        .prepare("SELECT name FROM sqlite_master WHERE type='table' ORDER BY name")
        .all()
        .map((r) => r.name);
      const sentinelRow = extCheck.prepare("SELECT val FROM prod_sentinel").get();
      extCheck.close();
      if (
        JSON.stringify(tables) !== JSON.stringify(["prod_sentinel"]) ||
        sentinelRow?.val !== "UNTOUCHED"
      ) {
        console.error("[self-test] FAIL: external sentinel SQLite DB was mutated:", tables, sentinelRow);
        process.exit(1);
      }
      cliIsolationVerified = true;
    }
  } finally {
    rmSync(sandboxRoot, { recursive: true, force: true });
  }

  console.log(
    `[self-test] PASS: E1 ordered timeline/adjacency/Tab/search gates, B2 evaluated observer compile, B1 port-conflict check (${occupiedPortChecked}), and P1 data/env/CLI-3-subcommand isolation (cliVerified=${cliIsolationVerified}) passed.`,
  );
  process.exit(0);
}

function parseArgs(argv) {
  const opts = {
    bin: join(REPO_ROOT, "target/release/cinderdesk"),
    dataDir: null,
    workDir: os.tmpdir(),
    out: join(REPO_ROOT, "docs/bench_result_latest.json"),
    rate: 75,
    maxLoadSecs: 65,
    apiPort: 22114,
    natPort: 22115,
    signalPort: 22116,
    relayPort: 22117,
    proxyPort: 22180,
    selfTest: false,
    requireCliIsolation: false,
    verifyPath: null,
    keepData: false,
  };
  for (let i = 2; i < argv.length; i += 1) {
    const a = argv[i];
    if (a === "--self-test") opts.selfTest = true;
    else if (a === "--require-cli-isolation") opts.requireCliIsolation = true;
    else if (a === "--verify") opts.verifyPath = resolve(argv[++i]);
    else if (a === "--bin") opts.bin = resolve(argv[++i]);
    else if (a === "--data-dir") opts.dataDir = resolve(argv[++i]);
    else if (a === "--work-dir") opts.workDir = resolve(argv[++i]);
    else if (a === "--out") opts.out = resolve(argv[++i]);
    else if (a === "--rate") opts.rate = Number(argv[++i]);
    else if (a === "--max-load-secs") opts.maxLoadSecs = Number(argv[++i]);
    else if (a === "--proxy-port") opts.proxyPort = Number(argv[++i]);
    else if (a === "--keep-data") opts.keepData = true;
  }
  return opts;
}

function runVerifyFile(jsonPath) {
  const raw = JSON.parse(readFileSync(jsonPath, "utf8"));
  const ct = raw?.clientTelemetry;
  if (!ct || !Array.isArray(ct.rawLoadFrameDeltasMs) || !Array.isArray(ct.rawIdleFrameDeltasMs)) {
    console.error("[verify] FAIL: missing raw frame delta arrays in", jsonPath);
    process.exit(1);
  }
  const diff = ct.appStateBidirectionalDiff;
  if (!diff || !Array.isArray(diff.serverOnlinePeerIds) || !Array.isArray(diff.appOnlinePeerIds)) {
    console.error("[verify] FAIL: missing archived serverOnlinePeerIds / appOnlinePeerIds arrays in", jsonPath);
    process.exit(1);
  }

  const idleSorted = [...ct.rawIdleFrameDeltasMs].sort((a, b) => a - b);
  const loadSorted = [...ct.rawLoadFrameDeltasMs].sort((a, b) => a - b);
  const recomputedIdleP95 = computePercentile(idleSorted, 0.95);
  const recomputedLoadP95 = computePercentile(loadSorted, 0.95);
  const recomputedOver25 = loadSorted.filter((d) => d > 25).length;
  const recomputedDelta = Number((recomputedLoadP95 - recomputedIdleP95).toFixed(3));

  const setDiff = recomputeSetDiff(diff.serverOnlinePeerIds, diff.appOnlinePeerIds);
  const bootIdMatch = Boolean(diff.serverBootId && diff.appBootId === diff.serverBootId);
  const watermarkAligned =
    typeof diff.serverSnapshotSeq === "number" && diff.appLastSeq === diff.serverSnapshotSeq;
  const directStoreReadVerified =
    diff.directStoreReadVerified === true &&
    setDiff.appOnlineCount === diff.appStoreOnlineCountField &&
    diff.appFreshness === "live";
  const exactSetMatch =
    bootIdMatch &&
    watermarkAligned &&
    directStoreReadVerified &&
    setDiff.missingInAppCount === 0 &&
    setDiff.extraInAppCount === 0;

  const patched = structuredClone(raw);
  patched.clientTelemetry.frameSamples = loadSorted.length;
  patched.clientTelemetry.droppedFramesOver25ms = recomputedOver25;
  patched.clientTelemetry.p95DeltaOverIdleMs = recomputedDelta;
  patched.clientTelemetry.appStateBidirectionalDiff = {
    ...diff,
    bootIdMatch,
    watermarkAligned,
    directStoreReadVerified,
    serverOnlineCount: setDiff.serverOnlineCount,
    appOnlineCount: setDiff.appOnlineCount,
    missingInAppCount: setDiff.missingInAppCount,
    extraInAppCount: setDiff.extraInAppCount,
    appHasDeviceA: setDiff.appHasDeviceA,
    appHasDeviceB: setDiff.appHasDeviceB,
    exactSetMatch,
  };

  const gate = evaluateAcceptanceGates(patched);
  console.log(
    JSON.stringify(
      {
        file: jsonPath,
        recomputed: {
          idleSamples: idleSorted.length,
          idleP95Ms: recomputedIdleP95,
          loadSamples: loadSorted.length,
          loadP95Ms: recomputedLoadP95,
          p95DeltaOverIdleMs: recomputedDelta,
          over25msFrames: recomputedOver25,
          serverOnlineCount: setDiff.serverOnlineCount,
          appOnlineCount: setDiff.appOnlineCount,
          missingInAppCount: setDiff.missingInAppCount,
          extraInAppCount: setDiff.extraInAppCount,
          appHasDeviceA: setDiff.appHasDeviceA,
          appHasDeviceB: setDiff.appHasDeviceB,
          exactSetMatch,
        },
        ...gate,
      },
      null,
      2,
    ),
  );
  process.exit(gate.passed ? 0 : 1);
}

const OPTS = parseArgs(process.argv);
if (OPTS.selfTest) {
  await runSelfTest(OPTS);
}
if (OPTS.verifyPath) {
  runVerifyFile(OPTS.verifyPath);
}

const BIN = OPTS.bin;
const API_PORT = OPTS.apiPort;
const NAT_PORT = OPTS.natPort;
const SIGNAL_PORT = OPTS.signalPort;
const RELAY_PORT = OPTS.relayPort;
const PROXY_PORT = OPTS.proxyPort;
const SUMMARY_PATH = OPTS.out;
const CHILD_ENV = buildCleanChildEnv(process.env);

let DATA_DIR = null;
let OWNS_TEMP_DIR = false;
let srv = null;
let udpSock = null;
let deviceASocket = null;
let deviceAHeartbeatTimer = null;
let baselineKeepaliveTimer = null;
let loadTimer = null;
let proxy = null;
let shuttingDown = false;
const benchState = {
  hardwareProfile: null,
  targetUdpEventsPerSec: OPTS.rate,
  phaseLog: null,
  clientTelemetry: null,
  acceptanceGates: null,
};

function cleanupAndExit(exitCode, reason) {
  if (shuttingDown) return;
  shuttingDown = true;
  if (reason) console.error(`[bench] Exiting (${exitCode}): ${reason}`);
  if (baselineKeepaliveTimer) clearInterval(baselineKeepaliveTimer);
  if (deviceAHeartbeatTimer) clearInterval(deviceAHeartbeatTimer);
  if (loadTimer) clearInterval(loadTimer);
  if (deviceASocket) {
    try { deviceASocket.destroy(); } catch {}
  }
  if (udpSock) {
    try { udpSock.close(); } catch {}
  }
  if (proxy) {
    try { proxy.close(); } catch {}
  }
  if (srv && srv.exitCode === null && !srv.killed) {
    try { srv.kill("SIGTERM"); } catch {}
  }
  setTimeout(() => {
    if (OWNS_TEMP_DIR && DATA_DIR && !OPTS.keepData) {
      try {
        rmSync(DATA_DIR, { recursive: true, force: true });
      } catch {}
    }
    process.exit(exitCode);
  }, 350);
}

process.on("SIGTERM", () => cleanupAndExit(benchState.acceptanceGates?.passed === true ? 0 : 1));
process.on("SIGINT", () => cleanupAndExit(benchState.acceptanceGates?.passed === true ? 0 : 1));

// --- Protobuf wire encoders (matches crates/cinder-proto/protos/rendezvous.proto) ---
function encodeVarint(n) {
  const out = [];
  let v = n >>> 0;
  while (v >= 0x80) {
    out.push((v & 0x7f) | 0x80);
    v >>>= 7;
  }
  out.push(v);
  return Buffer.from(out);
}
function pbBytes(fieldNum, buf) {
  const b = Buffer.isBuffer(buf) ? buf : Buffer.from(buf, "utf8");
  return Buffer.concat([encodeVarint((fieldNum << 3) | 2), encodeVarint(b.length), b]);
}
function encodeRegisterPeer(peerId) {
  return pbBytes(6, pbBytes(1, peerId));
}
function encodeRegisterPk(peerId, uuidBuf, pkBuf) {
  const inner = Buffer.concat([pbBytes(1, peerId), pbBytes(2, uuidBuf), pbBytes(3, pkBuf)]);
  return pbBytes(15, inner);
}
function encodeRustDeskTcpFrame(payload) {
  const len = payload.length;
  let hdr;
  if (len <= 0x3f) {
    hdr = Buffer.from([len << 2]);
  } else if (len <= 0x3fff) {
    hdr = Buffer.alloc(2);
    hdr.writeUInt16LE((len << 2) | 1, 0);
  } else {
    throw new Error("payload too large");
  }
  return Buffer.concat([hdr, payload]);
}

try {
  // B1: Verify all 5 loopback ports are free BEFORE allocating DB or sending any traffic
  await assertPortFree(API_PORT, "tcp");
  await assertPortFree(NAT_PORT, "tcp");
  await assertPortFree(SIGNAL_PORT, "tcp");
  await assertPortFree(SIGNAL_PORT, "udp");
  await assertPortFree(RELAY_PORT, "tcp");
  await assertPortFree(PROXY_PORT, "tcp");

  const isolated = createIsolatedRunDir({
    requestedDir: OPTS.dataDir,
    workDir: OPTS.workDir,
  });
  DATA_DIR = isolated.dataDir;
  OWNS_TEMP_DIR = isolated.ownsTempDir;
  const DB_PATH = join(DATA_DIR, "cinderdesk.sqlite3");
  const DB_URL = `sqlite://${DB_PATH}`;

  const binSha256 = createHash("sha256").update(readFileSync(BIN)).digest("hex");
  const scriptSha256 = createHash("sha256").update(readFileSync(__filename)).digest("hex");
  benchState.hardwareProfile = {
    platform: process.platform,
    arch: process.arch,
    nodeVersion: process.version,
    cpuModel: os.cpus()[0]?.model ?? "unknown",
    cpuCores: os.cpus().length,
    totalMemBytes: os.totalmem(),
    scriptPath: "scripts/m2_fleet_bench.mjs",
    scriptSha256,
    binarySha256: binSha256,
  };

  // --- 1. Fresh isolated DB + 5,000 seeded devices ---
  mkdirSync(dirname(SUMMARY_PATH), { recursive: true });
  console.log("[bench] Isolated benchmark run directory:", DATA_DIR);

  execFileSync(BIN, ["migrate", "--data-dir", DATA_DIR, "--database-url", DB_URL], {
    stdio: "inherit",
    env: CHILD_ENV,
  });
  execFileSync(
    BIN,
    [
      "user",
      "create",
      "--data-dir",
      DATA_DIR,
      "--database-url",
      DB_URL,
      "--username",
      "admin",
      "--password",
      "BenchPass!2026",
      "--role",
      "admin",
    ],
    { stdio: "inherit", env: CHILD_ENV },
  );

  const db = new DatabaseSync(DB_PATH);
  db.exec("BEGIN IMMEDIATE");
  const insertStmt = db.prepare(`
    INSERT INTO devices (
      id, peer_id, peer_id_binding_version, hw_uuid, pk,
      alias, hostname, os_username, platform, os, cpu, memory,
      client_version, last_ip, status, last_seen_at, created_at, updated_at
    ) VALUES (?, ?, 1, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'approved', ?, ?, ?)
  `);
  const nowMs = Date.now();
  const platforms = [
    ["macOS", "macOS 15.2", "Apple M4", "32 GB"],
    ["Linux", "Debian Bookworm", "AMD EPYC 9654", "64 GB"],
    ["Windows", "Windows 11 Pro", "Intel Core i9", "32 GB"],
    ["Linux", "Ubuntu 24.04 LTS", "Intel Xeon", "16 GB"],
  ];
  for (let i = 1; i <= 5000; i += 1) {
    const peerId = String(900000000 + i);
    const devId = `01999999-0000-7000-8000-${String(i).padStart(12, "0")}`;
    const hwUuid = Buffer.from(`bench-hw-${peerId}`);
    const pk = Buffer.alloc(32, (i % 250) + 1);
    const [plat, osName, cpu, mem] = platforms[i % platforms.length];
    const alias = i === 1 ? "Device-A-FocusTarget" : i === 2 ? EXPECTED_SEARCH_QUERY : `Fleet-Node-${i}`;
    const seenMs = i === 1 ? nowMs + 10_000 : nowMs - 5000 - i;
    insertStmt.run(
      devId,
      peerId,
      hwUuid,
      pk,
      alias,
      `host-${i}.cinder.local`,
      "ops",
      plat,
      osName,
      cpu,
      mem,
      "1.5.3",
      "127.0.0.1",
      seenMs,
      nowMs - 60000,
      seenMs,
    );
  }
  db.exec("COMMIT");
  db.close();
  console.log("[bench] Seeded 5,000 devices in isolated SQLite:", DB_PATH);

  // --- 2. Start real release cinderdesk serve (scrubbed env + explicit --database-url) ---
  srv = spawn(
    BIN,
    [
      "serve",
      "--data-dir",
      DATA_DIR,
      "--database-url",
      DB_URL,
      "--bind-ip",
      "127.0.0.1",
      "--api-bind-ip",
      "127.0.0.1",
      "--api-port",
      String(API_PORT),
      "--nat-port",
      String(NAT_PORT),
      "--rendezvous-port",
      String(SIGNAL_PORT),
      "--relay-port",
      String(RELAY_PORT),
      "--disable-metrics",
    ],
    { stdio: ["ignore", "pipe", "pipe"], env: CHILD_ENV },
  );
  srv.stdout.on("data", (d) => process.stdout.write(`[cinderdesk] ${d}`));
  srv.stderr.on("data", (d) => process.stderr.write(`[cinderdesk] ${d}`));

  // B1: Verify child liveness AND cryptographically confirm `/admin/api/setup` public_key matches our DATA_DIR!
  let readyOk = false;
  for (let i = 0; i < 60; i += 1) {
    if (srv.exitCode !== null || srv.killed) {
      throw new Error(`cinderdesk child process exited prematurely with code ${srv.exitCode}`);
    }
    try {
      const r = await fetch(`http://127.0.0.1:${API_PORT}/readyz`);
      if (r.ok && existsSync(join(DATA_DIR, "id_ed25519.pub"))) {
        readyOk = true;
        break;
      }
    } catch {}
    await new Promise((r) => setTimeout(r, 200));
  }
  if (!readyOk) {
    throw new Error("cinderdesk child did not become ready within timeout");
  }
  const expectedPubKey = readFileSync(join(DATA_DIR, "id_ed25519.pub"), "utf8").trim();
  const loginResp = await fetch(`http://127.0.0.1:${API_PORT}/admin/api/auth/login`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ username: "admin", password: "BenchPass!2026" }),
  });
  if (!loginResp.ok) {
    throw new Error(`instance ownership check failed: login returned HTTP ${loginResp.status}`);
  }
  const loginJson = await loginResp.json();
  const setupResp = await fetch(`http://127.0.0.1:${API_PORT}/admin/api/setup`, {
    headers: { Authorization: `Bearer ${loginJson.access_token}` },
  });
  if (!setupResp.ok) {
    throw new Error(`instance ownership check failed: /admin/api/setup returned HTTP ${setupResp.status}`);
  }
  const setupJson = await setupResp.json();
  if (
    setupJson.public_key !== expectedPubKey ||
    setupJson.api_port !== API_PORT ||
    setupJson.rendezvous_port !== SIGNAL_PORT
  ) {
    throw new Error(
      `B1 instance ownership mismatch: expected pub_key=${expectedPubKey}, got ${setupJson.public_key}`,
    );
  }
  console.log(`[bench] cinderdesk serve verified READY & owned (pub_key=${expectedPubKey}) on ${API_PORT}`);

  // --- 3. Bind benchmark HTTP proxy BEFORE sending any device traffic (B1) ---
  const activeSseResponses = new Set();
  const phaseLog = {
    loadStartEpochMs: null,
    loadEndEpochMs: null,
    disconnectEpochMs: null,
    udpSentAtDisconnect: null,
    loadActiveAtDisconnect: false,
    deviceAOfflineEpochMs: null,
    deviceBOnlineEpochMs: null,
    loadActiveAtABSwitch: false,
    returnedToFleetEpochMs: null,
    udpSentAtReturn: null,
    loadActiveAtReturn: false,
  };
  benchState.phaseLog = phaseLog;

  let loadSent = 0;
  let loadStartEpochMs = 0;
  let loadEndEpochMs = 0;
  let nextLoadIndex = 100;

  udpSock = dgram.createSocket("udp4");
  const registeredUdpPeers = new Set();
  function sendUdpRegisterPkForIndex(i) {
    const peerId = String(900000000 + i);
    const hwUuid = Buffer.from(`bench-hw-${peerId}`);
    const pk = Buffer.alloc(32, (i % 250) + 1);
    udpSock.send(encodeRegisterPk(peerId, hwUuid, pk), SIGNAL_PORT, "127.0.0.1");
    registeredUdpPeers.add(i);
  }
  function sendUdpHeartbeatForIndex(i) {
    if (!registeredUdpPeers.has(i)) {
      sendUdpRegisterPkForIndex(i);
      return;
    }
    udpSock.send(encodeRegisterPeer(String(900000000 + i)), SIGNAL_PORT, "127.0.0.1");
  }

  function startSustainedLoad(targetRatePerSec = OPTS.rate, maxDurationMs = OPTS.maxLoadSecs * 1000) {
    if (loadTimer) clearInterval(loadTimer);
    loadSent = 0;
    loadStartEpochMs = Date.now();
    loadEndEpochMs = 0;
    phaseLog.loadStartEpochMs = loadStartEpochMs;
    const batchSize = 3;
    const intervalMs = Math.round((1000 * batchSize) / targetRatePerSec);
    loadTimer = setInterval(() => {
      const elapsed = Date.now() - loadStartEpochMs;
      if (elapsed >= maxDurationMs || nextLoadIndex > 5000) {
        clearInterval(loadTimer);
        loadTimer = null;
        loadEndEpochMs = Date.now();
        phaseLog.loadEndEpochMs = loadEndEpochMs;
        console.log(
          `[bench] Sustained UDP load finished: ${loadSent} PeerOnline packets in ${loadEndEpochMs - loadStartEpochMs}ms (${(
            (loadSent * 1000) /
            Math.max(1, loadEndEpochMs - loadStartEpochMs)
          ).toFixed(1)} evt/s)`,
        );
        return;
      }
      for (let k = 0; k < batchSize && nextLoadIndex <= 5000; k += 1) {
        sendUdpRegisterPkForIndex(nextLoadIndex);
        nextLoadIndex += 1;
        loadSent += 1;
      }
    }, intervalMs);
  }

  const OBSERVER_SCRIPT_TAG = `<script>\n${OBSERVER_SCRIPT_BODY}\n</script>\n`;

  proxy = http.createServer((req, res) => {
    const url = req.url || "/";

    if (req.method === "POST" && url === "/__bench/start-load") {
      startSustainedLoad(OPTS.rate, OPTS.maxLoadSecs * 1000);
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ ok: true, targetRatePerSec: OPTS.rate, maxDurationMs: OPTS.maxLoadSecs * 1000 }));
      return;
    }

    if (req.method === "POST" && url === "/__bench/stop-load") {
      if (loadTimer) {
        clearInterval(loadTimer);
        loadTimer = null;
        loadEndEpochMs = Date.now();
        phaseLog.loadEndEpochMs = loadEndEpochMs;
      }
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ ok: true, loadSent }));
      return;
    }

    if (req.method === "POST" && url === "/__bench/mark-return") {
      phaseLog.returnedToFleetEpochMs = Date.now();
      phaseLog.udpSentAtReturn = loadSent;
      phaseLog.loadActiveAtReturn = Boolean(loadTimer);
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ ok: true, loadActiveAtReturn: phaseLog.loadActiveAtReturn, loadSent }));
      return;
    }

    if (req.method === "POST" && url === "/__bench/inject-disconnect") {
      phaseLog.disconnectEpochMs = Date.now();
      phaseLog.udpSentAtDisconnect = loadSent;
      phaseLog.loadActiveAtDisconnect = Boolean(loadTimer);

      for (const sseRes of activeSseResponses) {
        try { sseRes.destroy(); } catch {}
      }
      activeSseResponses.clear();

      setTimeout(() => {
        phaseLog.loadActiveAtABSwitch = Boolean(loadTimer);
        if (deviceAHeartbeatTimer) {
          clearInterval(deviceAHeartbeatTimer);
          deviceAHeartbeatTimer = null;
        }
        if (deviceASocket) {
          deviceASocket.destroy();
          deviceASocket = null;
          phaseLog.deviceAOfflineEpochMs = Date.now();
        }
        sendUdpRegisterPkForIndex(2);
        phaseLog.deviceBOnlineEpochMs = Date.now();
        console.log("[bench] During SSE disconnect (load active=" + phaseLog.loadActiveAtABSwitch + "): Device A closed + Device B RegisterPk sent");
      }, 100);

      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ ok: true, loadActiveAtDisconnect: phaseLog.loadActiveAtDisconnect }));
      return;
    }

    if (req.method === "POST" && url === "/__bench/telemetry") {
      let body = "";
      req.on("data", (c) => (body += c));
      req.on("end", () => {
        let gateResult = { passed: false, failures: ["telemetry_parse_error"] };
        try {
          benchState.clientTelemetry = JSON.parse(body);
          const endMs = loadEndEpochMs || Date.now();
          const durMs = Math.max(1, endMs - loadStartEpochMs);
          const achievedUdpEventsPerSec = Number(((loadSent * 1000) / durMs).toFixed(2));
          const loadCoverage = {
            loadActiveAtDisconnect: phaseLog.loadActiveAtDisconnect,
            loadActiveAtABSwitch: phaseLog.loadActiveAtABSwitch,
            loadActiveAtReturn: phaseLog.loadActiveAtReturn,
            udpSentBeforeDisconnect: phaseLog.udpSentAtDisconnect ?? 0,
            udpSentAfterDisconnect: Math.max(0, loadSent - (phaseLog.udpSentAtDisconnect ?? loadSent)),
            udpSentAfterReturn: Math.max(0, loadSent - (phaseLog.udpSentAtReturn ?? loadSent)),
            preDisconnectRatePerSec:
              phaseLog.disconnectEpochMs && phaseLog.loadStartEpochMs
                ? Number(
                    (((phaseLog.udpSentAtDisconnect ?? 0) * 1000) /
                      Math.max(1, phaseLog.disconnectEpochMs - phaseLog.loadStartEpochMs)).toFixed(2),
                  )
                : null,
            disconnectToReturnRatePerSec:
              phaseLog.returnedToFleetEpochMs && phaseLog.disconnectEpochMs
                ? Number(
                    ((((phaseLog.udpSentAtReturn ?? 0) - (phaseLog.udpSentAtDisconnect ?? 0)) * 1000) /
                      Math.max(1, phaseLog.returnedToFleetEpochMs - phaseLog.disconnectEpochMs)).toFixed(2),
                  )
                : null,
            postReturnRatePerSec:
              endMs && phaseLog.returnedToFleetEpochMs
                ? Number(
                    (((loadSent - (phaseLog.udpSentAtReturn ?? loadSent)) * 1000) /
                      Math.max(1, endMs - phaseLog.returnedToFleetEpochMs)).toFixed(2),
                  )
                : null,
          };
          const full = {
            capturedAt: new Date().toISOString(),
            udpLoadSent: loadSent,
            udpLoadDurationMs: durMs,
            achievedUdpEventsPerSec,
            loadCoverage,
            ...benchState,
          };
          gateResult = evaluateAcceptanceGates(full);
          full.acceptanceGates = gateResult;
          benchState.acceptanceGates = gateResult;
          writeFileSync(SUMMARY_PATH, JSON.stringify(full, null, 2));
          console.log(
            `[bench] Saved telemetry summary to ${SUMMARY_PATH} | passed=${gateResult.passed} failures=${JSON.stringify(gateResult.failures)}`,
          );
        } catch (e) {
          console.error("[bench] telemetry parse error", e);
        }
        res.writeHead(gateResult.passed ? 200 : 422, { "Content-Type": "application/json" });
        res.end(JSON.stringify(gateResult));
      });
      return;
    }

    if (req.method === "GET" && url === "/__bench/summary") {
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ udpLoadSent: loadSent, ...benchState }));
      return;
    }

    const isSse = url.startsWith("/admin/api/events");
    const upstreamReq = http.request(
      {
        hostname: "127.0.0.1",
        port: API_PORT,
        path: url,
        method: req.method,
        headers: { ...req.headers, host: `127.0.0.1:${API_PORT}` },
      },
      (upstreamRes) => {
        const ct = String(upstreamRes.headers["content-type"] || "");
        if (ct.includes("text/html")) {
          const chunks = [];
          upstreamRes.on("data", (c) => chunks.push(c));
          upstreamRes.on("end", () => {
            const html = Buffer.concat(chunks).toString("utf8");
            const injected = html.replace("</head>", `${OBSERVER_SCRIPT_TAG}</head>`);
            const hdrs = { ...upstreamRes.headers };
            delete hdrs["content-length"];
            res.writeHead(upstreamRes.statusCode || 200, hdrs);
            res.end(injected);
          });
          return;
        }
        if (isSse) {
          activeSseResponses.add(res);
          res.on("close", () => activeSseResponses.delete(res));
        }
        res.writeHead(upstreamRes.statusCode || 200, upstreamRes.headers);
        upstreamRes.pipe(res);
      },
    );
    upstreamReq.on("error", (err) => {
      if (!res.headersSent) {
        res.writeHead(502);
        res.end(String(err));
      }
    });
    req.pipe(upstreamReq);
  });

  await new Promise((resolveListen, rejectListen) => {
    proxy.once("error", rejectListen);
    proxy.listen(PROXY_PORT, "127.0.0.1", resolveListen);
  });

  // --- 4. Connect baseline peers + Device A TCP AFTER proxy & server ownership are verified ---
  async function connectDeviceATcp() {
    return new Promise((resolveConn, rejectConn) => {
      const sock = net.createConnection({ host: "127.0.0.1", port: SIGNAL_PORT }, () => {
        const regPk = encodeRegisterPk(
          DEVICE_A_PEER_ID,
          Buffer.from("bench-hw-900000001"),
          Buffer.alloc(32, 2),
        );
        sock.write(encodeRustDeskTcpFrame(regPk));
        deviceASocket = sock;
        deviceAHeartbeatTimer = setInterval(() => {
          if (deviceASocket && !deviceASocket.destroyed) {
            deviceASocket.write(Buffer.from([0x00]));
          }
        }, 10_000);
        setTimeout(resolveConn, 150);
      });
      sock.on("error", rejectConn);
    });
  }

  function heartbeatBaselinePeers() {
    for (let i = 3; i <= 27; i += 1) {
      sendUdpHeartbeatForIndex(i);
    }
  }
  heartbeatBaselinePeers();
  baselineKeepaliveTimer = setInterval(heartbeatBaselinePeers, 25_000);
  await new Promise((r) => setTimeout(r, 200));
  await connectDeviceATcp();
  await new Promise((r) => setTimeout(r, 200));
  console.log("[bench] Device A (900000001 TCP, top row) + 25 baseline peers online; Device B offline");
  console.log(`[bench] M2 acceptance proxy READY at http://127.0.0.1:${PROXY_PORT}`);
} catch (err) {
  cleanupAndExit(1, err instanceof Error ? err.message : String(err));
}
