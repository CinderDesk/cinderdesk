#!/usr/bin/env node
/**
 * CinderDesk M2 Reproducible 5,000-Device 60 Hz Fleet Acceptance Benchmark & Verifier.
 *
 * Usage:
 *   node scripts/m2_fleet_bench.mjs [--bin target/release/cinderdesk] [--out docs/bench_result.json] [--rate 75]
 *   node scripts/m2_fleet_bench.mjs --self-test
 *
 * Requirements:
 *   - Node.js >= 22 (uses built-in `node:sqlite`, zero external npm dependencies)
 *   - Pre-built release binary (`cargo build --release -p cinderdesk`)
 *
 * Acceptance gates enforced by `evaluateAcceptanceGates`:
 *   1. 60 Hz frame budget: 0 journey frames > 25 ms AND journey p95 - idle p95 < 1 ms
 *   2. Sustained load: 50-100 evt/s status transitions actively spanning disconnect, A/B flip, and return
 *   3. Real Zustand presence store bidirectional zero-diff at exact `(bootId, lastSeq)` watermark
 *      (including direct read of live `usePresenceStore.getState().byPeerId`), Device A offline, Device B online
 *   4. Consistent recovery (SSE error -> real app live + bidirectional zero-diff) < 2,000 ms
 *   5. Uninterrupted keyboard focus restoration on return from Device Detail + next Tab progression
 *   6. Real DOM verification under active `Online` filter searching `Device-B-ResyncNew`: B = 1, A = 0, total = 1
 */

import { DatabaseSync } from "node:sqlite";
import { spawn, execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import dgram from "node:dgram";
import net from "node:net";
import http from "node:http";
import os from "node:os";
import { mkdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const __filename = fileURLToPath(import.meta.url);
const __dirname = dirname(__filename);
const REPO_ROOT = resolve(__dirname, "..");

export function computePercentile(sortedArr, p) {
  if (!Array.isArray(sortedArr) || sortedArr.length === 0) return null;
  const idx = Math.min(sortedArr.length - 1, Math.floor(sortedArr.length * p));
  return Number(sortedArr[idx].toFixed(3));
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

  // 2. Sustained load spanning disconnect, A/B switch, and return
  const load = fullReport?.loadCoverage;
  const rate = fullReport?.achievedUdpEventsPerSec;
  if (typeof rate !== "number" || rate < 50 || rate > 105) {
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
  }

  // 3. Real Zustand presence store full-set bidirectional zero-diff + A offline + B online
  const diff = ct.appStateBidirectionalDiff;
  if (!diff || !diff.exactSetMatch) {
    failures.push(
      `app_state_set_mismatch:missing=${diff?.missingInAppCount ?? "null"},extra=${diff?.extraInAppCount ?? "null"},aligned=${diff?.watermarkAligned ?? "null"}`,
    );
  }
  if (!diff?.directStoreReadVerified) {
    failures.push("direct_zustand_store_read_not_verified");
  }
  if (diff?.appHasDeviceA !== false || diff?.appHasDeviceB !== true) {
    failures.push(`ab_membership_invalid:hasA=${diff?.appHasDeviceA},hasB=${diff?.appHasDeviceB}`);
  }

  // 4. Recovery latency measured to real app live + consistent zero-diff (< 2,000 ms)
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

  // 5. Keyboard focus restoration on detail return + Tab progression
  const f = ct.focusImmediatelyAfterReturn;
  if (!f || f.tag !== "BUTTON" || !f.peerId) {
    failures.push("return_focus_not_restored_to_peer_button");
  }

  // 6. Real DOM verification under active Online filter searching Device B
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

function runSelfTest() {
  const validSample = {
    achievedUdpEventsPerSec: 74.2,
    loadCoverage: {
      loadActiveAtDisconnect: true,
      loadActiveAtABSwitch: true,
      loadActiveAtReturn: true,
      udpSentAfterDisconnect: 450,
      udpSentAfterReturn: 120,
    },
    clientTelemetry: {
      frameSamples: 1400,
      droppedFramesOver25ms: 0,
      p95DeltaOverIdleMs: -0.1,
      appStateBidirectionalDiff: {
        exactSetMatch: true,
        directStoreReadVerified: true,
        missingInAppCount: 0,
        extraInAppCount: 0,
        watermarkAligned: true,
        appHasDeviceA: false,
        appHasDeviceB: true,
      },
      recoveryMs: {
        snapshotResponseReady: 1120,
        appEnteredLive: 1128,
        appFirstConsistentZeroDiff: 1185,
      },
      focusImmediatelyAfterReturn: { tag: "BUTTON", peerId: "900001147" },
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

  const badDiff = structuredClone(validSample);
  badDiff.clientTelemetry.appStateBidirectionalDiff.exactSetMatch = false;
  badDiff.clientTelemetry.appStateBidirectionalDiff.extraInAppCount = 1;
  if (evaluateAcceptanceGates(badDiff).passed) {
    console.error("[self-test] FAIL: non-zero app diff must fail");
    process.exit(1);
  }

  const badFrame = structuredClone(validSample);
  badFrame.clientTelemetry.droppedFramesOver25ms = 1;
  if (evaluateAcceptanceGates(badFrame).passed) {
    console.error("[self-test] FAIL: >25ms frame must fail");
    process.exit(1);
  }

  const badLoad = structuredClone(validSample);
  badLoad.loadCoverage.loadActiveAtDisconnect = false;
  if (evaluateAcceptanceGates(badLoad).passed) {
    console.error("[self-test] FAIL: missing load coverage at disconnect must fail");
    process.exit(1);
  }

  const badDom = structuredClone(validSample);
  badDom.clientTelemetry.deviceACountInDom = 1;
  if (evaluateAcceptanceGates(badDom).passed) {
    console.error("[self-test] FAIL: Device A visible in DOM must fail");
    process.exit(1);
  }

  console.log("[self-test] PASS: valid sample passes; non-zero diff, >25ms frame, load gap, and DOM leak all fail closed.");
  process.exit(0);
}

function parseArgs(argv) {
  const opts = {
    bin: join(REPO_ROOT, "target/release/cinderdesk"),
    dataDir: join(os.tmpdir(), `cinderdesk-m2-bench-${process.pid}`),
    out: join(REPO_ROOT, "docs/bench_result_latest.json"),
    rate: 75,
    maxLoadSecs: 65,
    apiPort: 22114,
    natPort: 22115,
    signalPort: 22116,
    relayPort: 22117,
    proxyPort: 22180,
    selfTest: false,
    verifyPath: null,
  };
  for (let i = 2; i < argv.length; i += 1) {
    const a = argv[i];
    if (a === "--self-test") opts.selfTest = true;
    else if (a === "--verify") opts.verifyPath = resolve(argv[++i]);
    else if (a === "--bin") opts.bin = resolve(argv[++i]);
    else if (a === "--data-dir") opts.dataDir = resolve(argv[++i]);
    else if (a === "--out") opts.out = resolve(argv[++i]);
    else if (a === "--rate") opts.rate = Number(argv[++i]);
    else if (a === "--max-load-secs") opts.maxLoadSecs = Number(argv[++i]);
    else if (a === "--proxy-port") opts.proxyPort = Number(argv[++i]);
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
  const idleSorted = [...ct.rawIdleFrameDeltasMs].sort((a, b) => a - b);
  const loadSorted = [...ct.rawLoadFrameDeltasMs].sort((a, b) => a - b);
  const recomputedIdleP95 = computePercentile(idleSorted, 0.95);
  const recomputedLoadP95 = computePercentile(loadSorted, 0.95);
  const recomputedOver25 = loadSorted.filter((d) => d > 25).length;
  const recomputedDelta = Number((recomputedLoadP95 - recomputedIdleP95).toFixed(3));
  const patched = structuredClone(raw);
  patched.clientTelemetry.frameSamples = loadSorted.length;
  patched.clientTelemetry.droppedFramesOver25ms = recomputedOver25;
  patched.clientTelemetry.p95DeltaOverIdleMs = recomputedDelta;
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
  runSelfTest();
}
if (OPTS.verifyPath) {
  runVerifyFile(OPTS.verifyPath);
}

const BIN = OPTS.bin;
const DATA_DIR = OPTS.dataDir;
const DB_PATH = join(DATA_DIR, "cinderdesk.sqlite3");
const SUMMARY_PATH = OPTS.out;
const API_PORT = OPTS.apiPort;
const NAT_PORT = OPTS.natPort;
const SIGNAL_PORT = OPTS.signalPort;
const RELAY_PORT = OPTS.relayPort;
const PROXY_PORT = OPTS.proxyPort;

const binSha256 = createHash("sha256").update(readFileSync(BIN)).digest("hex");
const scriptSha256 = createHash("sha256").update(readFileSync(__filename)).digest("hex");
const hardwareProfile = {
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

// --- 1. Fresh DB + 5,000 seeded devices ---
rmSync(DATA_DIR, { recursive: true, force: true });
mkdirSync(DATA_DIR, { recursive: true });
mkdirSync(dirname(SUMMARY_PATH), { recursive: true });

execFileSync(BIN, ["migrate", "--data-dir", DATA_DIR], { stdio: "inherit" });
execFileSync(
  BIN,
  [
    "user",
    "create",
    "--data-dir",
    DATA_DIR,
    "--username",
    "admin",
    "--password",
    "BenchPass!2026",
    "--role",
    "admin",
  ],
  { stdio: "inherit" },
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
  const alias = i === 1 ? "Device-A-FocusTarget" : i === 2 ? "Device-B-ResyncNew" : `Fleet-Node-${i}`;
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
    nowMs - 5000,
    nowMs - 60000,
    nowMs - 5000,
  );
}
db.exec("COMMIT");
db.close();
console.log("[bench] Seeded 5,000 devices in SQLite:", DB_PATH);

// --- 2. Start real release cinderdesk serve ---
const srv = spawn(
  BIN,
  [
    "serve",
    "--data-dir",
    DATA_DIR,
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
  { stdio: ["ignore", "pipe", "pipe"] },
);
srv.stdout.on("data", (d) => process.stdout.write(`[cinderdesk] ${d}`));
srv.stderr.on("data", (d) => process.stderr.write(`[cinderdesk] ${d}`));

async function waitForReady() {
  for (let i = 0; i < 60; i += 1) {
    try {
      const r = await fetch(`http://127.0.0.1:${API_PORT}/readyz`);
      if (r.ok) return;
    } catch {}
    await new Promise((r) => setTimeout(r, 200));
  }
  throw new Error("cinderdesk did not become ready");
}
await waitForReady();
console.log("[bench] cinderdesk serve is READY on", API_PORT);

// --- 3. Real TCP peer for Device A (900000001) + 25 baseline peers + continuous 75 evt/s UDP driver ---
const udpSock = dgram.createSocket("udp4");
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

let deviceASocket = null;
let deviceAHeartbeatTimer = null;
async function connectDeviceATcp() {
  return new Promise((resolveConn, rejectConn) => {
    const sock = net.createConnection({ host: "127.0.0.1", port: SIGNAL_PORT }, () => {
      const regPk = encodeRegisterPk(
        "900000001",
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
await connectDeviceATcp();

function heartbeatBaselinePeers() {
  for (let i = 3; i <= 27; i += 1) {
    sendUdpHeartbeatForIndex(i);
  }
}
heartbeatBaselinePeers();
const baselineKeepaliveTimer = setInterval(heartbeatBaselinePeers, 25_000);
await new Promise((r) => setTimeout(r, 300));
console.log("[bench] Device A (900000001 TCP) + 25 baseline peers online; Device B offline");

// Sustained UDP load generator: spans the ENTIRE journey from Start until Report stop!
let loadTimer = null;
let loadSent = 0;
let loadStartEpochMs = 0;
let loadEndEpochMs = 0;
let nextLoadIndex = 100;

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

// --- 4. Thin transparent HTTP proxy with read-only Zustand store sink & strict pass/fail gates ---
const activeSseResponses = new Set();
const benchState = {
  hardwareProfile,
  targetUdpEventsPerSec: OPTS.rate,
  phaseLog,
  clientTelemetry: null,
  acceptanceGates: null,
};

const OBSERVER_SCRIPT = `
<script>
(() => {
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
    focusAfterReturn: null,
    focusCheckpoints: [],
    focusAfterTab: null,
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
      // Trigger immediate mid-load zero-diff consistency check WITHOUT stopping the 75 evt/s stream!
      void runMidLoadConsistencyCheck(commit.committedAtPerf);
    }
  };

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
    if (dt > 0 && dt < 2000) {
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
      }
    }
    requestAnimationFrame(tick);
  }
  requestAnimationFrame(tick);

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

  function captureActiveEl() {
    const el = document.activeElement;
    if (!el) return null;
    return {
      tag: el.tagName,
      type: el.getAttribute("type"),
      peerId: el.getAttribute("data-peer-id"),
      placeholder: el.getAttribute("placeholder"),
      ariaLabel: el.getAttribute("aria-label"),
      text: (el.textContent || "").trim().slice(0, 80),
    };
  }

  // Track Tab after return automatically
  window.addEventListener("keyup", (ev) => {
    if (ev.key === "Tab" && obs.focusAfterReturn && !obs.focusAfterTab) {
      obs.focusAfterTab = captureActiveEl();
    }
  }, true);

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
    obs.focusAfterReturn = null;
    obs.focusCheckpoints = [];
    obs.focusAfterTab = null;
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

    // Fetch authoritative server snapshot AFTER load stops and compare directly against the LIVE
    // Zustand store (usePresenceStore.getState().byPeerId) at the exact same (bootId, lastSeq).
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

          const directOnlineIds = obs.storeReadCurrentOnlineIds();
          const directAppOnlineSet = new Set(directOnlineIds);
          const serverOnlineSet = new Set();
          for (const it of freshSnap.items || []) {
            if (it.online) serverOnlineSet.add(it.peer_id);
          }
          const missingInApp = [...serverOnlineSet].filter((id) => !directAppOnlineSet.has(id));
          const extraInApp = [...directAppOnlineSet].filter((id) => !serverOnlineSet.has(id));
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
    const onlineFilterBtn = Array.from(document.querySelectorAll('div[aria-label="Connectivity filter"] button')).find((b) => b.textContent && b.textContent.trim().toLowerCase() === "online");
    const onlineFilterActive = onlineFilterBtn ? onlineFilterBtn.className.includes("bg-amber-500") : null;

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

  // Detect return from Device Detail back to Fleet list and mark return phase on server (without stopping load!)
  let sawDetailAfterDisconnect = false;
  setInterval(() => {
    const hasFilter = !!document.querySelector('div[aria-label="Connectivity filter"]');
    const isDetail = !hasFilter && window.location.pathname.includes("/devices/");
    if (obs.disconnectSeen && isDetail) {
      sawDetailAfterDisconnect = true;
    }
    if (sawDetailAfterDisconnect && hasFilter && !obs.focusAfterReturn) {
      sawDetailAfterDisconnect = false;
      obs.ssePresenceAtReturn = obs.ssePresenceCount;
      void origFetch("/__bench/mark-return", { method: "POST" });
      setTimeout(() => {
        obs.focusCheckpoints.push({ offsetMs: 100, active: captureActiveEl() });
      }, 100);
      setTimeout(() => {
        obs.focusAfterReturn = captureActiveEl();
        obs.focusCheckpoints.push({ offsetMs: 400, active: obs.focusAfterReturn });
      }, 400);
      setTimeout(() => {
        obs.focusCheckpoints.push({ offsetMs: 1500, active: captureActiveEl() });
      }, 1500);
    }
  }, 100);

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
</script>
`;

const proxy = http.createServer((req, res) => {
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
      try {
        sseRes.destroy();
      } catch {}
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
          const injected = html.replace("</head>", `${OBSERVER_SCRIPT}</head>`);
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

proxy.listen(PROXY_PORT, "127.0.0.1", () => {
  console.log(`[bench] M2 acceptance proxy READY at http://127.0.0.1:${PROXY_PORT}`);
});

function shutdown() {
  clearInterval(baselineKeepaliveTimer);
  if (deviceAHeartbeatTimer) clearInterval(deviceAHeartbeatTimer);
  if (loadTimer) clearInterval(loadTimer);
  if (deviceASocket) deviceASocket.destroy();
  try {
    udpSock.close();
  } catch {}
  proxy.close();
  srv.kill("SIGTERM");
  const exitCode = benchState.acceptanceGates?.passed === true ? 0 : 1;
  setTimeout(() => process.exit(exitCode), 400);
}

process.on("SIGTERM", shutdown);
process.on("SIGINT", shutdown);
