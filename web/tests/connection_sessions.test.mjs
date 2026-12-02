import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import vm from "node:vm";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const WEB_DIR = path.resolve(__dirname, "..");

// Verify the session-centric aggregation logic directly using TypeScript's transpileModule
// (zero extra dependencies, consistent with existing web unit tests).
const ts = await import("typescript");

function loadConnectionSessionsModule() {
  const srcPath = path.join(WEB_DIR, "src", "lib", "connectionSessions.ts");
  const source = fs.readFileSync(srcPath, "utf8");
  const transpiled = ts.default.transpileModule(source, {
    compilerOptions: {
      module: ts.default.ModuleKind.CommonJS,
      target: ts.default.ScriptTarget.ES2022,
    },
  });
  const mod = { exports: {} };
  const sandbox = {
    module: mod,
    exports: mod.exports,
    Date,
    Math,
    Map,
    Set,
    Number,
    String,
    Array,
    Object,
  };
  vm.runInNewContext(transpiled.outputText, sandbox, { filename: srcPath });
  return mod.exports;
}

const { aggregateConnAuditsToSessions, computeSessionStats } =
  loadConnectionSessionsModule();

test("merges client_report lifecycle rows and folds sub-1KB race-probe relays into 1 WebRTC session", () => {
  const raw = [
    {
      id: "rel-probe-1",
      conn_id: null,
      session_id: "rel-s1",
      source: "server_relay",
      conn_type: null,
      action: "close",
      source_peer_id: null,
      source_name: null,
      source_ip: "198.51.100.42",
      target_peer_id: "185669937",
      target_hostname: "workstation-alpha",
      target_platform: "macOS",
      actor_display: "Anonymous",
      relay_mode: "relay",
      bytes_tx: 197,
      bytes_rx: 90,
      opened_at: "2026-11-26T00:25:37.636Z",
      closed_at: "2026-11-26T00:25:38.400Z",
      duration_ms: 764,
    },
    {
      id: "rel-probe-2",
      conn_id: null,
      session_id: "rel-s2",
      source: "server_relay",
      conn_type: null,
      action: "close",
      source_peer_id: null,
      source_name: null,
      source_ip: "198.51.100.42",
      target_peer_id: "185669937",
      target_hostname: "workstation-alpha",
      target_platform: "macOS",
      actor_display: "Anonymous",
      relay_mode: "relay",
      bytes_tx: 117,
      bytes_rx: 0,
      opened_at: "2026-11-26T00:25:37.731Z",
      closed_at: "2026-11-26T00:25:38.324Z",
      duration_ms: 593,
    },
    {
      id: "c-ephemeral-new",
      conn_id: "1350",
      session_id: "0",
      source: "client_report",
      conn_type: null,
      action: "new",
      source_peer_id: null,
      source_name: null,
      source_ip: "198.51.100.42",
      target_peer_id: "185669937",
      actor_display: "Anonymous",
      relay_mode: "unknown",
      bytes_tx: null,
      bytes_rx: null,
      opened_at: "2026-11-26T00:25:38.802Z",
      closed_at: "2026-11-26T00:25:39.657Z",
      duration_ms: 855,
    },
    {
      id: "c-real-new",
      conn_id: "1352",
      session_id: "0",
      source: "client_report",
      conn_type: null,
      action: "new",
      source_peer_id: null,
      source_name: null,
      source_ip: "198.51.100.42",
      target_peer_id: "185669937",
      target_hostname: "workstation-alpha",
      target_platform: "macOS",
      actor_display: "Anonymous",
      relay_mode: "webrtc",
      bytes_tx: null,
      bytes_rx: null,
      opened_at: "2026-11-26T00:25:39.380Z",
      closed_at: null,
      duration_ms: null,
    },
    {
      id: "c-real-auth",
      conn_id: "1352",
      session_id: "6462937742406174952",
      source: "client_report",
      conn_type: 0,
      action: null,
      source_peer_id: "271429826",
      source_hostname: "laptop-beta",
      source_name: "Administrator",
      source_ip: null,
      target_peer_id: "185669937",
      target_hostname: "workstation-alpha",
      target_platform: "macOS",
      actor_display: "admin",
      relay_mode: "webrtc",
      bytes_tx: null,
      bytes_rx: null,
      opened_at: "2026-11-26T00:25:40.268Z",
      closed_at: "2026-11-26T00:35:55.358Z",
      duration_ms: 615090,
    },
    {
      id: "c-real-close",
      conn_id: "1352",
      session_id: "6462937742406174952",
      source: "client_report",
      conn_type: null,
      action: "close",
      source_peer_id: null,
      source_name: null,
      source_ip: null,
      target_peer_id: "185669937",
      actor_display: "Anonymous",
      relay_mode: "unknown",
      bytes_tx: null,
      bytes_rx: null,
      opened_at: "2026-11-26T00:25:40.268Z",
      closed_at: "2026-11-26T00:35:55.358Z",
      duration_ms: 615090,
    },
  ];

  const sessions = aggregateConnAuditsToSessions(raw);
  assert.equal(sessions.length, 1);
  const s = sessions[0];
  assert.equal(s.status, "closed");
  assert.equal(s.transportMode, "webrtc");
  assert.equal(s.sourcePeerId, "271429826");
  assert.equal(s.sourceHostname, "laptop-beta");
  assert.equal(s.sourceIp, "198.51.100.42");
  assert.equal(s.targetPeerId, "185669937");
  assert.equal(s.targetHostname, "workstation-alpha");
  assert.equal(s.targetPlatform, "macOS");
  assert.equal(s.durationMs, 615090);
  assert.equal(s.bytesTx, null);
  assert.equal(s.probeRelays.length, 2);

  const stats = computeSessionStats(sessions);
  assert.equal(stats.total, 1);
  assert.equal(stats.directRatePct, 100);
  assert.equal(stats.totalRelayBytes, 0);
});

test("classifies substantive relay traffic as relay and preserves byte counts", () => {
  const raw = [
    {
      id: "rel-main",
      conn_id: null,
      session_id: "rel-main-sess",
      source: "server_relay",
      conn_type: null,
      action: "close",
      source_peer_id: null,
      source_name: null,
      source_ip: "198.51.100.42",
      target_peer_id: "185669937",
      target_hostname: "workstation-alpha",
      target_platform: "macOS",
      actor_display: "Anonymous",
      relay_mode: "relay",
      bytes_tx: 56921801,
      bytes_rx: 62893,
      opened_at: "2026-11-26T08:17:16.743Z",
      closed_at: "2026-11-26T08:22:09.253Z",
      duration_ms: 292510,
    },
    {
      id: "c-main",
      conn_id: "1359",
      session_id: "8844123991234011",
      source: "client_report",
      conn_type: 0,
      action: "close",
      source_peer_id: "271429826",
      source_hostname: "laptop-beta",
      source_name: "Administrator",
      source_ip: "198.51.100.42",
      target_peer_id: "185669937",
      target_hostname: "workstation-alpha",
      target_platform: "macOS",
      actor_display: "admin",
      relay_mode: "unknown",
      bytes_tx: null,
      bytes_rx: null,
      opened_at: "2026-11-26T08:17:17.485Z",
      closed_at: "2026-11-26T08:22:09.579Z",
      duration_ms: 292094,
    },
  ];

  const sessions = aggregateConnAuditsToSessions(raw);
  assert.equal(sessions.length, 1);
  assert.equal(sessions[0].transportMode, "relay");
  assert.equal(sessions[0].bytesTx, 56921801);
  assert.equal(sessions[0].bytesRx, 62893);

  const stats = computeSessionStats(sessions);
  assert.equal(stats.directRatePct, 0);
  assert.equal(stats.relayCount, 1);
  assert.equal(stats.totalRelayBytes, 56921801 + 62893);
});

test("R11: distinct session_ids reusing the same conn_id never merge, and relay correlation is order-independent", () => {
  const sessX = {
    id: "c-x",
    conn_id: "100",
    session_id: "sess-X",
    source: "client_report",
    conn_type: 0,
    action: "close",
    source_peer_id: "111",
    source_name: "Alice",
    source_ip: "198.51.100.10",
    target_peer_id: "999",
    actor_display: "alice",
    relay_mode: "unknown",
    bytes_tx: null,
    bytes_rx: null,
    opened_at: "2026-11-26T02:00:00.000Z",
    closed_at: "2026-11-26T02:01:00.000Z",
    duration_ms: 60_000,
  };
  const sessY = {
    id: "c-y",
    conn_id: "100",
    session_id: "sess-Y",
    source: "client_report",
    conn_type: 0,
    action: "close",
    source_peer_id: "222",
    source_name: "Bob",
    source_ip: "198.51.100.20",
    target_peer_id: "999",
    actor_display: "bob",
    relay_mode: "unknown",
    bytes_tx: null,
    bytes_rx: null,
    opened_at: "2026-11-26T02:00:03.000Z",
    closed_at: "2026-11-26T02:01:03.000Z",
    duration_ms: 60_000,
  };
  const ambiguousRelay = {
    id: "rel-ambig",
    conn_id: null,
    session_id: "rel-uuid-ambig",
    source: "server_relay",
    conn_type: null,
    action: "close",
    source_peer_id: null,
    source_name: null,
    source_ip: null,
    target_peer_id: "999",
    actor_display: "Anonymous",
    relay_mode: "relay",
    bytes_tx: 500_000,
    bytes_rx: 250_000,
    opened_at: "2026-11-26T02:00:02.000Z",
    closed_at: "2026-11-26T02:01:02.000Z",
    duration_ms: 60_000,
  };

  const outAB = aggregateConnAuditsToSessions([sessX, sessY, ambiguousRelay]);
  const outBA = aggregateConnAuditsToSessions([sessY, sessX, ambiguousRelay]);

  assert.equal(outAB.length, 3);
  assert.deepEqual(
    outAB.map((s) => ({
      id: s.id,
      sessionId: s.sessionId,
      transportMode: s.transportMode,
      bytesTx: s.bytesTx,
    })),
    outBA.map((s) => ({
      id: s.id,
      sessionId: s.sessionId,
      transportMode: s.transportMode,
      bytesTx: s.bytesTx,
    })),
  );
  const rx = outAB.find((s) => s.sessionId === "sess-X");
  const ry = outAB.find((s) => s.sessionId === "sess-Y");
  const rr = outAB.find((s) => s.id === "rel-ambig");
  assert.equal(rx?.bytesTx, null);
  assert.equal(ry?.bytesTx, null);
  assert.equal(rr?.transportMode, "relay");
  assert.equal(rr?.bytesTx, 500_000);
});

test("R12: short <=1KB relay probe with unknown client relay_mode stays unknown and never inflates directRatePct", () => {
  const raw = [
    {
      id: "c-unknown-mode",
      conn_id: "400",
      session_id: "sess-unknown-1",
      source: "client_report",
      conn_type: 0,
      action: "close",
      source_peer_id: "271429826",
      source_name: "nie",
      source_ip: "203.0.113.85",
      target_peer_id: "185669937",
      actor_display: "admin",
      relay_mode: "unknown",
      bytes_tx: null,
      bytes_rx: null,
      opened_at: "2026-11-26T03:00:00.000Z",
      closed_at: "2026-11-26T03:02:00.000Z",
      duration_ms: 120_000,
    },
    {
      id: "rel-short-probe",
      conn_id: null,
      session_id: "rel-short-1",
      source: "server_relay",
      conn_type: null,
      action: "close",
      source_peer_id: null,
      source_name: null,
      source_ip: "203.0.113.85",
      target_peer_id: "185669937",
      actor_display: "Anonymous",
      relay_mode: "relay",
      bytes_tx: 197,
      bytes_rx: 90,
      opened_at: "2026-11-26T03:00:00.400Z",
      closed_at: "2026-11-26T03:00:01.000Z",
      duration_ms: 600,
    },
  ];

  const sessions = aggregateConnAuditsToSessions(raw);
  assert.equal(sessions.length, 1);
  assert.equal(sessions[0].transportMode, "unknown");
  assert.equal(sessions[0].probeRelays.length, 1);

  const stats = computeSessionStats(sessions);
  assert.equal(stats.unknownCount, 1);
  assert.equal(stats.webrtcCount, 0);
  assert.equal(stats.directCount, 0);
  assert.equal(stats.directRatePct, null);
});

test("A07: authenticated sessions with observed_* signaling and no substantive relay resolve to direct transport, while unauthenticated or ambiguous-relay rows stay unknown", () => {
  const raw = [
    {
      id: "c-obs-1",
      conn_id: "501",
      session_id: "sess-obs-webrtc",
      source: "client_report",
      conn_type: 0,
      action: "close",
      source_peer_id: "271429826",
      source_name: "nie",
      source_ip: "203.0.113.85",
      target_peer_id: "185669937",
      actor_display: "admin",
      relay_mode: "observed_webrtc",
      bytes_tx: null,
      bytes_rx: null,
      opened_at: "2026-11-26T04:00:00.000Z",
      closed_at: "2026-11-26T04:05:00.000Z",
      duration_ms: 300_000,
    },
    {
      id: "c-obs-2",
      conn_id: "502",
      session_id: "sess-obs-udp",
      source: "client_report",
      conn_type: 0,
      action: "close",
      source_peer_id: "271429826",
      source_name: "nie",
      source_ip: "203.0.113.85",
      target_peer_id: "185669937",
      actor_display: "admin",
      relay_mode: "observed_udp",
      bytes_tx: null,
      bytes_rx: null,
      opened_at: "2026-11-26T04:10:00.000Z",
      closed_at: "2026-11-26T04:12:00.000Z",
      duration_ms: 120_000,
    },
    // Unauthenticated pre-auth row (>2.5s) with observed_webrtc must remain unknown
    {
      id: "c-obs-unauth",
      conn_id: "503",
      session_id: "0",
      source: "client_report",
      conn_type: null,
      action: "close",
      source_peer_id: null,
      source_name: null,
      source_ip: "203.0.113.85",
      target_peer_id: "185669937",
      actor_display: "Anonymous",
      relay_mode: "unknown",
      observed_signaling: "observed_webrtc",
      bytes_tx: null,
      bytes_rx: null,
      opened_at: "2026-11-26T04:20:00.000Z",
      closed_at: "2026-11-26T04:20:10.000Z",
      duration_ms: 10_000,
    },
  ];

  const sessions = aggregateConnAuditsToSessions(raw);
  assert.equal(sessions.length, 3);
  const s1 = sessions.find((s) => s.sessionId === "sess-obs-webrtc");
  const s2 = sessions.find((s) => s.sessionId === "sess-obs-udp");
  const s3 = sessions.find((s) => s.id === "c-obs-unauth");
  assert.equal(s1?.transportMode, "webrtc");
  assert.equal(s1?.observedSignaling, "webrtc");
  assert.equal(s2?.transportMode, "udp_direct");
  assert.equal(s2?.observedSignaling, "udp");
  assert.equal(s3?.transportMode, "unknown");
  assert.equal(s3?.observedSignaling, "webrtc");

  const stats = computeSessionStats(sessions);
  assert.equal(stats.total, 3);
  assert.equal(stats.webrtcCount, 1);
  assert.equal(stats.udpCount, 1);
  assert.equal(stats.directCount, 2);
  assert.equal(stats.unknownCount, 1);
  assert.equal(stats.observedSignalingCount, 1);
  assert.equal(stats.confirmedTransportCount, 2);
  assert.equal(stats.directRatePct, 100);
});

test("A08: session-id-less rows reusing conn_id never merge across conflicting sources or disjoint lifecycles", () => {
  const raw = [
    // Session 1 (no session_id): Alice opens and closes conn_id=77
    {
      id: "sless-1-new",
      conn_id: "77",
      session_id: null,
      source: "client_report",
      conn_type: 0,
      action: "new",
      source_peer_id: "111",
      source_name: "Alice",
      source_ip: "198.51.100.11",
      target_peer_id: "999",
      actor_display: "alice",
      relay_mode: "unknown",
      bytes_tx: null,
      bytes_rx: null,
      opened_at: "2026-11-26T05:00:00.000Z",
      closed_at: "2026-11-26T05:00:30.000Z",
      duration_ms: 30_000,
    },
    {
      id: "sless-1-close",
      conn_id: "77",
      session_id: null,
      source: "client_report",
      conn_type: null,
      action: "close",
      source_peer_id: null,
      source_name: null,
      source_ip: null,
      target_peer_id: "999",
      actor_display: "Anonymous",
      relay_mode: "unknown",
      bytes_tx: null,
      bytes_rx: null,
      opened_at: "2026-11-26T05:00:00.000Z",
      closed_at: "2026-11-26T05:00:30.000Z",
      duration_ms: 30_000,
    },
    // Session 2 (no session_id): Bob concurrently uses same conn_id=77 with different IP/peer
    {
      id: "sless-2-new",
      conn_id: "77",
      session_id: null,
      source: "client_report",
      conn_type: 0,
      action: "new",
      source_peer_id: "222",
      source_name: "Bob",
      source_ip: "198.51.100.22",
      target_peer_id: "999",
      actor_display: "bob",
      relay_mode: "unknown",
      bytes_tx: null,
      bytes_rx: null,
      opened_at: "2026-11-26T05:00:05.000Z",
      closed_at: "2026-11-26T05:00:40.000Z",
      duration_ms: 35_000,
    },
    // Session 3 (no session_id): Alice reconnects 2 minutes later reusing conn_id=77
    {
      id: "sless-3-new",
      conn_id: "77",
      session_id: null,
      source: "client_report",
      conn_type: 0,
      action: "new",
      source_peer_id: "111",
      source_name: "Alice",
      source_ip: "198.51.100.11",
      target_peer_id: "999",
      actor_display: "alice",
      relay_mode: "unknown",
      bytes_tx: null,
      bytes_rx: null,
      opened_at: "2026-11-26T05:02:30.000Z",
      closed_at: "2026-11-26T05:03:00.000Z",
      duration_ms: 30_000,
    },
  ];

  const sessions = aggregateConnAuditsToSessions(raw);
  assert.equal(
    sessions.length,
    3,
    "A08: must produce 3 separate sessions (1 merged new+close, 1 conflicting source, 1 later reconnect)",
  );
  const s1 = sessions.find((s) => s.id === "sless-1-new");
  assert.equal(s1?.rawEvents.length, 2);
});

test("A09: unattributed/ambiguous server_relay rows stay visible with bytes but do not inflate session totals or directRatePct", () => {
  const raw = [
    // One confirmed direct session
    {
      id: "c-direct-ok",
      conn_id: "801",
      session_id: "sess-direct-ok",
      source: "client_report",
      conn_type: 0,
      action: "close",
      source_peer_id: "271429826",
      source_name: "nie",
      source_ip: "198.51.100.80",
      target_peer_id: "185669937",
      actor_display: "admin",
      relay_mode: "lan_direct",
      bytes_tx: null,
      bytes_rx: null,
      opened_at: "2026-11-26T06:00:00.000Z",
      closed_at: "2026-11-26T06:05:00.000Z",
      duration_ms: 300_000,
    },
    // Unmatched short probe relay (e.g. client row fell off page boundary)
    {
      id: "rel-orphan-short",
      conn_id: null,
      session_id: "rel-orphan-uuid-1",
      source: "server_relay",
      conn_type: null,
      action: "close",
      source_peer_id: null,
      source_name: null,
      source_ip: "198.51.100.99",
      target_peer_id: "185669937",
      actor_display: "Anonymous",
      relay_mode: "relay",
      bytes_tx: 200,
      bytes_rx: 100,
      opened_at: "2026-11-26T06:10:00.000Z",
      closed_at: "2026-11-26T06:10:00.500Z",
      duration_ms: 500,
    },
    // Unmatched substantive relay
    {
      id: "rel-orphan-big",
      conn_id: null,
      session_id: "rel-orphan-uuid-2",
      source: "server_relay",
      conn_type: null,
      action: "close",
      source_peer_id: null,
      source_name: null,
      source_ip: "198.51.100.98",
      target_peer_id: "185669937",
      actor_display: "Anonymous",
      relay_mode: "relay",
      bytes_tx: 10_000,
      bytes_rx: 5_000,
      opened_at: "2026-11-26T06:15:00.000Z",
      closed_at: "2026-11-26T06:16:00.000Z",
      duration_ms: 60_000,
    },
  ];

  const sessions = aggregateConnAuditsToSessions(raw);
  assert.equal(sessions.length, 3);
  const orphanShort = sessions.find((s) => s.id === "rel-orphan-short");
  const orphanBig = sessions.find((s) => s.id === "rel-orphan-big");
  assert.equal(orphanShort?.recordOrigin, "unattributed_relay");
  assert.equal(orphanShort?.sessionKind, "other");
  assert.equal(orphanShort?.isShortProbe, true);
  assert.equal(orphanBig?.recordOrigin, "unattributed_relay");
  assert.equal(orphanBig?.sessionKind, "other");

  const stats = computeSessionStats(sessions);
  assert.equal(stats.total, 1, "A09: only confirmed client sessions count in stats.total");
  assert.equal(stats.directCount, 1);
  assert.equal(stats.relayCount, 0);
  assert.equal(stats.directRatePct, 100, "A09: unattributed relays must not dilute directRatePct");
  assert.equal(stats.unattributedRelayCount, 2);
  assert.equal(
    stats.totalRelayBytes,
    15_300,
    "A09: unattributed relay bytes must still be counted in totalRelayBytes",
  );
});

test("A07 CHECK-safe schema: relay_mode=unknown + observed_signaling field keeps transportMode unknown and populates observedSignaling", () => {
  const raw = [
    {
      id: "c-split-1",
      conn_id: "701",
      session_id: "sess-split-webrtc",
      source: "client_report",
      conn_type: 0,
      action: "close",
      source_peer_id: "271429826",
      source_name: "nie",
      source_ip: "203.0.113.85",
      target_peer_id: "185669937",
      actor_display: "admin",
      relay_mode: "unknown",
      observed_signaling: "observed_webrtc",
      bytes_tx: null,
      bytes_rx: null,
      opened_at: "2026-11-27T01:00:00.000Z",
      closed_at: "2026-11-27T01:05:00.000Z",
      duration_ms: 300_000,
    },
    {
      id: "c-split-2",
      conn_id: "702",
      session_id: "sess-split-udp",
      source: "client_report",
      conn_type: 0,
      action: "close",
      source_peer_id: "271429826",
      source_name: "nie",
      source_ip: "203.0.113.85",
      target_peer_id: "185669937",
      actor_display: "admin",
      relay_mode: "unknown",
      observed_signaling: "observed_udp",
      bytes_tx: null,
      bytes_rx: null,
      opened_at: "2026-11-27T01:10:00.000Z",
      closed_at: "2026-11-27T01:12:00.000Z",
      duration_ms: 120_000,
    },
  ];

  const sessions = aggregateConnAuditsToSessions(raw);
  assert.equal(sessions.length, 2);
  const s1 = sessions.find((s) => s.sessionId === "sess-split-webrtc");
  const s2 = sessions.find((s) => s.sessionId === "sess-split-udp");
  assert.equal(s1?.transportMode, "webrtc");
  assert.equal(s1?.observedSignaling, "webrtc");
  assert.equal(s2?.transportMode, "udp_direct");
  assert.equal(s2?.observedSignaling, "udp");

  const stats = computeSessionStats(sessions);
  assert.equal(stats.total, 2);
  assert.equal(stats.unknownCount, 0);
  assert.equal(stats.webrtcCount, 1);
  assert.equal(stats.udpCount, 1);
  assert.equal(stats.directCount, 2);
  assert.equal(stats.confirmedTransportCount, 2);
  assert.equal(stats.directRatePct, 100);
});

test("N04: DB-shaped rows map p2p/webrtc/relay/unknown cleanly and exclude unknown from directRatePct", () => {
  const raw = [
    {
      id: "db-p2p-1",
      conn_id: "901",
      session_id: "sess-db-p2p",
      source: "client_report",
      conn_type: 0,
      action: "close",
      source_peer_id: "111",
      source_name: "Alice",
      source_ip: "198.51.100.1",
      target_peer_id: "900",
      actor_display: "alice",
      relay_mode: "p2p",
      observed_signaling: null,
      bytes_tx: null,
      bytes_rx: null,
      opened_at: "2026-11-27T01:00:00.000Z",
      closed_at: "2026-11-27T01:05:00.000Z",
      duration_ms: 300_000,
    },
    {
      id: "db-relay-1",
      conn_id: "902",
      session_id: "sess-db-relay",
      source: "client_report",
      conn_type: 0,
      action: "close",
      source_peer_id: "222",
      source_name: "Bob",
      source_ip: "198.51.100.2",
      target_peer_id: "900",
      actor_display: "bob",
      relay_mode: "relay",
      observed_signaling: null,
      bytes_tx: 8000,
      bytes_rx: 4000,
      opened_at: "2026-11-27T01:10:00.000Z",
      closed_at: "2026-11-27T01:15:00.000Z",
      duration_ms: 300_000,
    },
    {
      id: "db-unk-1",
      conn_id: "903",
      session_id: "sess-db-unk-1",
      source: "client_report",
      conn_type: 0,
      action: "close",
      source_peer_id: "333",
      source_name: "Carol",
      source_ip: "198.51.100.3",
      target_peer_id: "900",
      actor_display: "carol",
      relay_mode: "unknown",
      observed_signaling: "observed_udp",
      bytes_tx: null,
      bytes_rx: null,
      opened_at: "2026-11-27T01:20:00.000Z",
      closed_at: "2026-11-27T01:25:00.000Z",
      duration_ms: 300_000,
    },
    {
      id: "db-unk-2",
      conn_id: "904",
      session_id: "sess-db-unk-2",
      source: "client_report",
      conn_type: 0,
      action: "close",
      source_peer_id: "444",
      source_name: "Dave",
      source_ip: "198.51.100.4",
      target_peer_id: "900",
      actor_display: "dave",
      relay_mode: "unknown",
      observed_signaling: null,
      bytes_tx: null,
      bytes_rx: null,
      opened_at: "2026-11-27T01:30:00.000Z",
      closed_at: "2026-11-27T01:35:00.000Z",
      duration_ms: 300_000,
    },
  ];

  const sessions = aggregateConnAuditsToSessions(raw);
  assert.equal(sessions.length, 4);
  const p2pSess = sessions.find((s) => s.sessionId === "sess-db-p2p");
  assert.equal(p2pSess?.transportMode, "p2p");
  const udpSess = sessions.find((s) => s.sessionId === "sess-db-unk-1");
  assert.equal(udpSess?.transportMode, "udp_direct");

  const stats = computeSessionStats(sessions);
  assert.equal(stats.total, 4);
  assert.equal(stats.p2pCount, 1);
  assert.equal(stats.udpCount, 1);
  assert.equal(stats.directCount, 2);
  assert.equal(stats.relayCount, 1);
  assert.equal(stats.unknownCount, 1);
  assert.equal(stats.observedSignalingCount, 0);
  assert.equal(stats.confirmedTransportCount, 3);
  assert.equal(stats.directRatePct, 67);

  const auditsSrc = fs.readFileSync(
    path.join(WEB_DIR, "src/views/AuditsView.tsx"),
    "utf8",
  );
  assert.match(auditsSrc, /stats\.directRatePct == null/);
  assert.match(auditsSrc, /stats\.p2pCount/);
  assert.match(auditsSrc, /stats\.tcpCount/);
  assert.match(auditsSrc, /value="p2p"/);
});

test("Audit #13: WebClient server_relay row with webclient_correlation_id never merges into concurrent native client_report behind same NAT", () => {
  const raw = [
    {
      id: "native-a-1",
      conn_id: "901",
      session_id: "sess-native-user-a",
      source: "client_report",
      conn_type: 0,
      action: "close",
      source_peer_id: "111222333",
      source_name: "Alice Native",
      source_ip: "203.0.113.50",
      target_peer_id: "999888777",
      actor_user_id: "user-a",
      actor_display: "alice",
      relay_mode: "p2p",
      observed_signaling: null,
      bytes_tx: null,
      bytes_rx: null,
      opened_at: "2026-11-29T01:00:00.000Z",
      closed_at: "2026-11-29T01:02:00.000Z",
      duration_ms: 120_000,
    },
    {
      id: "webclient-b-1",
      conn_id: null,
      session_id: "relay-uuid-web-b",
      source: "server_relay",
      conn_type: null,
      action: "close",
      source_peer_id: null,
      source_name: null,
      source_ip: "203.0.113.50",
      target_peer_id: "999888777",
      actor_user_id: "user-b",
      actor_display: "bob",
      webclient_correlation_id: "01950000-0000-7000-8000-00000000000b",
      relay_mode: "relay",
      bytes_tx: 25_000,
      bytes_rx: 15_000,
      opened_at: "2026-11-29T01:00:02.000Z",
      closed_at: "2026-11-29T01:02:05.000Z",
      duration_ms: 123_000,
    },
    // Also verify conflicting actor_user_id on a non-webclient server_relay never merges into Alice
    {
      id: "native-c-relay",
      conn_id: null,
      session_id: "relay-uuid-native-c",
      source: "server_relay",
      conn_type: null,
      action: "close",
      source_peer_id: null,
      source_name: null,
      source_ip: "203.0.113.50",
      target_peer_id: "999888777",
      actor_user_id: "user-c",
      actor_display: "charlie",
      relay_mode: "relay",
      bytes_tx: 8_000,
      bytes_rx: 4_000,
      opened_at: "2026-11-29T01:00:03.000Z",
      closed_at: "2026-11-29T01:01:00.000Z",
      duration_ms: 57_000,
    },
  ];

  const sessions = aggregateConnAuditsToSessions(raw);
  assert.equal(sessions.length, 3, "Alice native, Bob webclient, and Charlie relay must remain 3 separate sessions");

  const alice = sessions.find((s) => s.id === "native-a-1");
  assert.equal(alice?.actorDisplay, "alice");
  assert.equal(alice?.transportMode, "p2p");
  assert.equal(alice?.bytesTx, null, "Alice must NOT absorb Bob's or Charlie's relay bytes");
  assert.equal(alice?.bytesRx, null);

  const bob = sessions.find((s) => s.id === "webclient-b-1");
  assert.equal(bob?.actorDisplay, "bob");
  assert.equal(bob?.recordOrigin, "webclient_session");
  assert.equal(bob?.sessionKind, "desktop");
  assert.equal(bob?.transportMode, "relay");
  assert.equal(bob?.webclientCorrelationId, "01950000-0000-7000-8000-00000000000b");
  assert.equal(bob?.bytesTx, 25_000);
  assert.equal(bob?.bytesRx, 15_000);

  const charlie = sessions.find((s) => s.id === "native-c-relay");
  assert.equal(charlie?.actorDisplay, "charlie");
  assert.equal(charlie?.recordOrigin, "unattributed_relay");
  assert.equal(charlie?.bytesTx, 8_000);

  const stats = computeSessionStats(sessions);
  assert.equal(stats.total, 2, "Alice native + Bob webclient count as 2 confirmed sessions (Charlie unattributed relay excluded)");
  assert.equal(stats.webclientCount, 1);
  assert.equal(stats.relayCount, 1);
  assert.equal(stats.directCount, 1);
  assert.equal(stats.unattributedRelayCount, 1);
  assert.equal(stats.totalRelayBytes, 25_000 + 15_000 + 8_000 + 4_000);
});

test("WebClient host client_report (cinderdesk-web + pre-auth) merges with server_relay into ONE Relay session and strips stale observed_webrtc", () => {
  // Exact real-machine shape: WebClient session with 8s password-entry delay + stale observed_webrtc
  const raw = [
    {
      id: "wc-srv-1",
      conn_id: null,
      session_id: "relay-sess-wc-1",
      source: "server_relay",
      conn_type: null,
      action: "close",
      source_peer_id: null,
      source_name: null,
      source_ip: "198.51.100.77",
      target_peer_id: "185669937",
      actor_user_id: "user-admin",
      actor_display: "admin",
      webclient_correlation_id: "01a23421-c1d9-70fa-8602-f323b2787f8f",
      relay_mode: "relay",
      bytes_tx: 42_475,
      bytes_rx: 7_153_524,
      opened_at: "2026-12-02T00:22:38.404Z",
      closed_at: "2026-12-02T00:24:12.644Z",
      duration_ms: 94_240,
    },
    {
      id: "wc-host-new",
      conn_id: "1302",
      session_id: "0",
      source: "client_report",
      conn_type: null,
      action: "new",
      source_peer_id: null,
      source_name: null,
      source_ip: "198.51.100.77",
      target_peer_id: "185669937",
      actor_user_id: null,
      actor_display: "Anonymous",
      relay_mode: "unknown",
      observed_signaling: "observed_webrtc",
      bytes_tx: null,
      bytes_rx: null,
      opened_at: "2026-12-02T00:22:38.847Z",
      closed_at: null,
      duration_ms: null,
    },
    {
      id: "wc-host-auth",
      conn_id: "1302",
      session_id: "1796170966178397",
      source: "client_report",
      conn_type: 0,
      action: null,
      source_peer_id: "cinderdesk-web",
      source_name: "Administrator",
      source_ip: null,
      target_peer_id: "185669937",
      actor_user_id: null,
      actor_display: "Anonymous",
      relay_mode: "unknown",
      observed_signaling: "observed_webrtc",
      bytes_tx: null,
      bytes_rx: null,
      opened_at: "2026-12-02T00:22:46.711Z",
      closed_at: "2026-12-02T00:24:12.877Z",
      duration_ms: 86_166,
    },
    {
      id: "wc-host-close",
      conn_id: "1302",
      session_id: "1796170966178397",
      source: "client_report",
      conn_type: null,
      action: "close",
      source_peer_id: null,
      source_name: null,
      source_ip: null,
      target_peer_id: "185669937",
      actor_user_id: null,
      actor_display: "Anonymous",
      relay_mode: "unknown",
      observed_signaling: null,
      bytes_tx: null,
      bytes_rx: null,
      opened_at: "2026-12-02T00:22:46.711Z",
      closed_at: "2026-12-02T00:24:12.877Z",
      duration_ms: 86_166,
    },
    // Second case: cancelled pre-auth WebClient session (<1 KB relay) also merges cleanly into 1 row
    {
      id: "wc-cancel-srv",
      conn_id: null,
      session_id: "relay-sess-wc-cancel",
      source: "server_relay",
      conn_type: null,
      action: "close",
      source_peer_id: null,
      source_name: null,
      source_ip: "198.51.100.77",
      target_peer_id: "185669937",
      actor_user_id: "user-admin",
      actor_display: "admin",
      webclient_correlation_id: "01a23421-10e9-71d5-820b-7e04923ea263",
      relay_mode: "relay",
      bytes_tx: 356,
      bytes_rx: 483,
      opened_at: "2026-12-02T00:21:54.435Z",
      closed_at: "2026-12-02T00:22:09.200Z",
      duration_ms: 14_765,
    },
    {
      id: "wc-cancel-new",
      conn_id: "1298",
      session_id: "0",
      source: "client_report",
      conn_type: null,
      action: "new",
      source_peer_id: null,
      source_name: null,
      source_ip: "198.51.100.77",
      target_peer_id: "185669937",
      actor_user_id: null,
      actor_display: "Anonymous",
      relay_mode: "unknown",
      observed_signaling: null,
      bytes_tx: null,
      bytes_rx: null,
      opened_at: "2026-12-02T00:21:55.269Z",
      closed_at: "2026-12-02T00:22:09.818Z",
      duration_ms: 14_549,
    },
    {
      id: "wc-cancel-close",
      conn_id: "1298",
      session_id: "0",
      source: "client_report",
      conn_type: null,
      action: "close",
      source_peer_id: null,
      source_name: null,
      source_ip: null,
      target_peer_id: "185669937",
      actor_user_id: null,
      actor_display: "Anonymous",
      relay_mode: "unknown",
      observed_signaling: null,
      bytes_tx: null,
      bytes_rx: null,
      opened_at: "2026-12-02T00:21:55.269Z",
      closed_at: "2026-12-02T00:22:09.818Z",
      duration_ms: 14_549,
    },
  ];

  const sessions = aggregateConnAuditsToSessions(raw);
  assert.equal(sessions.length, 2, "Each WebClient session must appear as exactly 1 merged Relay record");

  const fullWc = sessions.find((s) => s.connId === "1302");
  assert.equal(fullWc?.recordOrigin, "webclient_session");
  assert.equal(fullWc?.transportMode, "relay");
  assert.equal(fullWc?.observedSignaling, null, "Stale observed_webrtc must be stripped from WebClient sessions");
  assert.equal(fullWc?.actorDisplay, "admin");
  assert.equal(fullWc?.bytesTx, 42_475);
  assert.equal(fullWc?.bytesRx, 7_153_524);
  assert.equal(fullWc?.webclientCorrelationId, "01a23421-c1d9-70fa-8602-f323b2787f8f");
  assert.equal(fullWc?.rawEvents.length, 4);

  const cancelledWc = sessions.find((s) => s.connId === "1298");
  assert.equal(cancelledWc?.recordOrigin, "webclient_session");
  assert.equal(cancelledWc?.transportMode, "relay");
  assert.equal(cancelledWc?.bytesTx, 356);
  assert.equal(cancelledWc?.bytesRx, 483);
  assert.equal(cancelledWc?.rawEvents.length, 3);

  const stats = computeSessionStats(sessions);
  assert.equal(stats.total, 2);
  assert.equal(stats.webclientCount, 2);
  assert.equal(stats.relayCount, 2);
  assert.equal(stats.unknownCount, 0);
  assert.equal(stats.totalRelayBytes, 42_475 + 7_153_524 + 356 + 483);
});
