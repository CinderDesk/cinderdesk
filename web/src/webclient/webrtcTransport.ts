/**
 * Browser WebRTC P2P DataChannel transport (`v1.1.0`) — wire-compatible with official RustDesk 1.5.x.
 *
 * Protocol invariants verified directly against `rustdesk/hbb_common/src/webrtc.rs`:
 * - SDP envelope: `"webrtc://" + base64(JSON({ type, sdp, ice_policy }))`
 * - Trickle ICE `session_key`: offerer's SDP `a=fingerprint:` value (e.g. `"sha-256 B5:78:..."`)
 * - DataChannel label: `"bootstrap"`, ordered (`ordered: true`), fully reliable (no `maxRetransmits`)
 * - Binary framing: NO `BytesCodec` varint prefix! Each SCTP binary packet starts with a 1-byte
 *   fragment marker: `0x01` (`FRAG_MORE`, chunk <= 60,000 B) or `0x00` (`FRAG_END`).
 * - Encryption: DTLS encrypts the DataChannel; `IdPk.dtls_fingerprint` is pinned fail-closed
 *   against the remote SDP answer's `a=fingerprint:`.
 */

import { decodeBase64, encodeBase64 } from "./crypto";

export const WEBRTC_ENDPOINT_PREFIX = "webrtc://";
export const WEBRTC_DATACHANNEL_LABEL = "bootstrap";
export const WEBRTC_FRAG_END = 0x00;
export const WEBRTC_FRAG_MORE = 0x01;
export const WEBRTC_MAX_CHUNK_BYTES = 60_000;
export const WEBRTC_MAX_MESSAGE_BYTES = 16 * 1024 * 1024;

const utf8Encoder = new TextEncoder();
const utf8Decoder = new TextDecoder("utf-8", { fatal: false });

export type IceCandidateKind = "host" | "srflx" | "prflx" | "relay";

export interface WebRtcEnvelope {
  type: "offer" | "answer";
  sdp: string;
  icePolicy?: "all" | "relay";
}

export interface WebRtcLiveStats {
  candidateType: IceCandidateKind | null;
  rttMs: number | null;
}

export interface IceCandidateSummary {
  host: number;
  mdnsHost: number;
  srflx: number;
  prflx: number;
  relay: number;
}

export function createEmptyIceSummary(): IceCandidateSummary {
  return { host: 0, mdnsHost: 0, srflx: 0, prflx: 0, relay: 0 };
}

/**
 * Extracts raw `candidate:...` attribute strings embedded in an SDP payload.
 */
export function extractSdpCandidates(sdp: string): string[] {
  const out: string[] = [];
  for (const line of sdp.split(/\r?\n/)) {
    const trimmed = line.trim();
    if (trimmed.toLowerCase().startsWith("a=candidate:")) {
      const value = trimmed.slice("a=".length).trim();
      if (value.length > 0) {
        out.push(value);
      }
    }
  }
  return out;
}

/**
 * Classifies an ICE candidate string (either raw SDP `candidate:...` or JSON-encoded
 * `RTCIceCandidateInit`) into candidate kind and whether it uses browser mDNS `.local` obfuscation.
 */
export function classifyIceCandidate(raw: string): {
  kind: IceCandidateKind | null;
  isMdns: boolean;
} {
  let candLine = raw.trim();
  if (candLine.startsWith("{")) {
    try {
      const parsed = JSON.parse(candLine) as { candidate?: unknown };
      if (typeof parsed.candidate === "string") {
        candLine = parsed.candidate.trim();
      } else {
        return { kind: null, isMdns: false };
      }
    } catch {
      return { kind: null, isMdns: false };
    }
  }
  if (!candLine) {
    return { kind: null, isMdns: false };
  }
  const typMatch = /\btyp\s+(host|srflx|prflx|relay)\b/i.exec(candLine);
  const kind = typMatch ? (typMatch[1]!.toLowerCase() as IceCandidateKind) : null;
  // RFC 8839 candidate format: candidate:<foundation> <component> <protocol> <priority> <address> <port> typ <type> ...
  const tokens = candLine.split(/\s+/);
  const address = tokens.length >= 5 ? tokens[4]!.toLowerCase() : "";
  const isMdns = kind === "host" && address.endsWith(".local");
  return { kind, isMdns };
}

export function recordIceCandidateInSummary(summary: IceCandidateSummary, raw: string): void {
  const { kind, isMdns } = classifyIceCandidate(raw);
  if (!kind) return;
  if (kind === "host") {
    if (isMdns) {
      summary.mdnsHost += 1;
    } else {
      summary.host += 1;
    }
  } else if (kind === "srflx") {
    summary.srflx += 1;
  } else if (kind === "prflx") {
    summary.prflx += 1;
  } else if (kind === "relay") {
    summary.relay += 1;
  }
}

/**
 * Lower rank = flushed first after `PunchHoleResponse` so highest-value public/LAN candidates
 * reach the remote host before mDNS-obfuscated local candidates.
 */
export function iceCandidatePriorityRank(raw: string): number {
  const { kind, isMdns } = classifyIceCandidate(raw);
  if (kind === "srflx") return 0;
  if (kind === "host" && !isMdns) return 1;
  if (kind === "prflx") return 2;
  if (kind === "relay") return 3;
  if (kind === "host" && isMdns) return 4;
  return 5;
}

/**
 * Normalizes a remote trickle `IceCandidate.candidate` payload (JSON `RTCIceCandidateInit` or
 * raw `candidate:...` line) for `RTCPeerConnection.addIceCandidate()`.
 * Returns `"end"` for an explicit end-of-candidates marker (`""`) and defaults missing
 * `sdpMid`/`sdpMLineIndex` to `sdpMLineIndex: 0` (single DataChannel m-line) so browsers do not
 * reject minimal candidate payloads with `TypeError`.
 */
export function normalizeRemoteIceCandidate(
  candidateJson: string,
): RTCIceCandidateInit | "end" | null {
  const trimmed = candidateJson.trim();
  if (!trimmed) {
    return "end";
  }
  if (trimmed.startsWith("candidate:") || trimmed.startsWith("a=candidate:")) {
    const line = trimmed.startsWith("a=") ? trimmed.slice(2) : trimmed;
    return { candidate: line, sdpMLineIndex: 0 };
  }
  try {
    const parsed = JSON.parse(trimmed) as RTCIceCandidateInit | null;
    if (!parsed || typeof parsed !== "object") {
      return null;
    }
    if (typeof parsed.candidate !== "string") {
      return null;
    }
    if (parsed.candidate.trim().length === 0) {
      return "end";
    }
    const normalized: RTCIceCandidateInit = {
      candidate: parsed.candidate,
    };
    if (parsed.sdpMid !== undefined && parsed.sdpMid !== null) {
      normalized.sdpMid = parsed.sdpMid;
    }
    if (typeof parsed.sdpMLineIndex === "number" && Number.isFinite(parsed.sdpMLineIndex)) {
      normalized.sdpMLineIndex = parsed.sdpMLineIndex;
    }
    if (typeof parsed.usernameFragment === "string") {
      normalized.usernameFragment = parsed.usernameFragment;
    }
    if (normalized.sdpMid === undefined && normalized.sdpMLineIndex === undefined) {
      normalized.sdpMLineIndex = 0;
    }
    return normalized;
  } catch {
    return null;
  }
}

export function formatIceSummaryCompact(summary: IceCandidateSummary): string {
  const parts: string[] = [];
  const totalHost = summary.host + summary.mdnsHost;
  if (totalHost > 0) {
    if (summary.mdnsHost > 0 && summary.host === 0) {
      parts.push(`${summary.mdnsHost} host(mDNS)`);
    } else if (summary.mdnsHost > 0) {
      parts.push(`${summary.host} host + ${summary.mdnsHost} mDNS`);
    } else {
      parts.push(`${summary.host} host`);
    }
  }
  if (summary.srflx > 0) parts.push(`${summary.srflx} srflx`);
  if (summary.prflx > 0) parts.push(`${summary.prflx} prflx`);
  if (summary.relay > 0) parts.push(`${summary.relay} relay`);
  return parts.length > 0 ? parts.join(", ") : "none";
}

export function encodeWebRtcEndpoint(desc: WebRtcEnvelope): string {
  const payload: Record<string, string> = {
    type: desc.type,
    sdp: desc.sdp,
  };
  if (desc.icePolicy) {
    payload.ice_policy = desc.icePolicy;
  }
  const bytes = utf8Encoder.encode(JSON.stringify(payload));
  return `${WEBRTC_ENDPOINT_PREFIX}${encodeBase64(bytes)}`;
}

export function decodeWebRtcEndpoint(endpoint: string): WebRtcEnvelope {
  if (!endpoint.startsWith(WEBRTC_ENDPOINT_PREFIX)) {
    throw new Error("Invalid WebRTC SDP endpoint prefix");
  }
  const b64 = endpoint.slice(WEBRTC_ENDPOINT_PREFIX.length);
  const raw = decodeBase64(b64);
  const parsed = JSON.parse(utf8Decoder.decode(raw)) as {
    type?: unknown;
    sdp?: unknown;
    ice_policy?: unknown;
  };
  if (
    (parsed.type !== "offer" && parsed.type !== "answer") ||
    typeof parsed.sdp !== "string" ||
    parsed.sdp.trim().length === 0
  ) {
    throw new Error("Malformed WebRTC SDP JSON envelope");
  }
  const icePolicy =
    parsed.ice_policy === "relay" || parsed.ice_policy === "all"
      ? parsed.ice_policy
      : undefined;
  return {
    type: parsed.type,
    sdp: parsed.sdp,
    icePolicy,
  };
}

/**
 * Extracts the first `a=fingerprint:<alg> <hex>` attribute value from an SDP string
 * (matching `rustdesk/hbb_common/src/webrtc.rs` `extract_dtls_fingerprint`).
 */
export function extractSdpDtlsFingerprint(sdp: string): string | null {
  const lines = sdp.split(/\r?\n/);
  for (const line of lines) {
    const trimmed = line.trim();
    if (trimmed.toLowerCase().startsWith("a=fingerprint:")) {
      const value = trimmed.slice("a=fingerprint:".length).trim();
      if (value.length > 0) {
        return value;
      }
    }
  }
  return null;
}

/**
 * Splits a logical protobuf `PeerMessage` payload into RustDesk DataChannel SCTP packets
 * prefixed with `0x01` (`FRAG_MORE`) and `0x00` (`FRAG_END`).
 */
export function fragmentWebRtcMessage(
  payload: Uint8Array,
  maxChunkBytes = WEBRTC_MAX_CHUNK_BYTES,
): Uint8Array[] {
  if (payload.byteLength <= maxChunkBytes) {
    const out = new Uint8Array(1 + payload.byteLength);
    out[0] = WEBRTC_FRAG_END;
    out.set(payload, 1);
    return [out];
  }
  const packets: Uint8Array[] = [];
  let offset = 0;
  while (offset < payload.byteLength) {
    const remaining = payload.byteLength - offset;
    const isLast = remaining <= maxChunkBytes;
    const chunkLen = isLast ? remaining : maxChunkBytes;
    const pkt = new Uint8Array(1 + chunkLen);
    pkt[0] = isLast ? WEBRTC_FRAG_END : WEBRTC_FRAG_MORE;
    pkt.set(payload.subarray(offset, offset + chunkLen), 1);
    packets.push(pkt);
    offset += chunkLen;
  }
  return packets;
}

/**
 * Stateful reassembler for RustDesk WebRTC DataChannel fragmented binary messages.
 */
export class WebRtcFrameReassembler {
  private chunks: Uint8Array[] = [];
  private totalBytes = 0;
  private readonly maxBytes: number;

  constructor(maxBytes = WEBRTC_MAX_MESSAGE_BYTES) {
    this.maxBytes = maxBytes;
  }

  push(packet: Uint8Array): Uint8Array | null {
    if (packet.byteLength === 0) {
      throw new Error("Empty WebRTC DataChannel packet");
    }
    const marker = packet[0]!;
    if (marker !== WEBRTC_FRAG_END && marker !== WEBRTC_FRAG_MORE) {
      this.reset();
      throw new Error(`Invalid WebRTC fragment marker: 0x${marker.toString(16)}`);
    }
    const body = packet.subarray(1);
    if (this.totalBytes + body.byteLength > this.maxBytes) {
      this.reset();
      throw new Error("WebRTC message exceeded maximum allowed size");
    }

    if (marker === WEBRTC_FRAG_END && this.chunks.length === 0) {
      // Fast path: unfragmented single-packet message
      return body.slice();
    }

    this.chunks.push(body.slice());
    this.totalBytes += body.byteLength;

    if (marker === WEBRTC_FRAG_MORE) {
      return null;
    }

    const merged = new Uint8Array(this.totalBytes);
    let offset = 0;
    for (const chunk of this.chunks) {
      merged.set(chunk, offset);
      offset += chunk.byteLength;
    }
    this.reset();
    return merged;
  }

  reset(): void {
    this.chunks = [];
    this.totalBytes = 0;
  }
}

export interface WebRtcTransportHostCallbacks {
  iceServers: RTCIceServer[];
  onLocalIceCandidate: (candidateJson: string, sessionKey: string) => void;
  onOpen: (remoteDtlsFingerprint: string) => void;
  onMessage: (frame: Uint8Array) => void;
  onStats: (stats: WebRtcLiveStats) => void;
  onFailed: (reason: string) => void;
  onClose: (reason: string) => void;
}

function normalizeCandidateType(raw: unknown): IceCandidateKind | null {
  if (raw === "host" || raw === "srflx" || raw === "prflx" || raw === "relay") {
    return raw;
  }
  return null;
}

/**
 * Main-thread WebRTC `RTCPeerConnection` + `"bootstrap"` `RTCDataChannel` controller.
 * Bridges binary frames to/from `session.worker.ts` (since browsers expose `RTCPeerConnection`
 * only on `Window`, not inside `DedicatedWorkerGlobalScope`).
 */
export class WebRtcTransportHost {
  private readonly cb: WebRtcTransportHostCallbacks;
  private pc: RTCPeerConnection | null = null;
  private dc: RTCDataChannel | null = null;
  private reassembler = new WebRtcFrameReassembler();
  private sessionKey = "";
  private remoteDtlsFingerprint = "";
  private remoteDescSet = false;
  private pendingRemoteIce: string[] = [];
  private opened = false;
  private closed = false;
  private statsTimer: ReturnType<typeof setInterval> | null = null;

  constructor(cb: WebRtcTransportHostCallbacks) {
    this.cb = cb;
  }

  async createOffer(): Promise<{ offerEndpoint: string; sessionKey: string }> {
    if (this.closed) {
      throw new Error("WebRTC transport already closed");
    }
    if (typeof RTCPeerConnection !== "function") {
      throw new Error("Browser does not support WebRTC RTCPeerConnection");
    }

    const pc = new RTCPeerConnection({
      iceServers: this.cb.iceServers,
      iceTransportPolicy: "all",
    });
    this.pc = pc;

    // RustDesk requires ordered, fully reliable `"bootstrap"` DataChannel
    const dc = pc.createDataChannel(WEBRTC_DATACHANNEL_LABEL, { ordered: true });
    dc.binaryType = "arraybuffer";
    this.dc = dc;

    pc.onicecandidate = (ev) => {
      if (this.closed || !ev.candidate || !ev.candidate.candidate) return;
      if (!this.sessionKey) return;
      try {
        const json = JSON.stringify(ev.candidate.toJSON());
        this.cb.onLocalIceCandidate(json, this.sessionKey);
      } catch {
        // ignore serialization error
      }
    };

    const handleFailureState = (label: string) => {
      if (this.closed) return;
      if (!this.opened) {
        this.closed = true;
        this.cleanupHandles();
        this.cb.onFailed(label);
      } else {
        this.closed = true;
        this.cleanupHandles();
        this.cb.onClose(label);
      }
    };

    pc.oniceconnectionstatechange = () => {
      if (this.closed) return;
      if (pc.iceConnectionState === "failed" || pc.iceConnectionState === "closed") {
        handleFailureState(`WebRTC ICE ${pc.iceConnectionState}`);
      }
    };

    pc.onconnectionstatechange = () => {
      if (this.closed) return;
      if (pc.connectionState === "failed" || pc.connectionState === "closed") {
        handleFailureState(`WebRTC connection ${pc.connectionState}`);
      }
    };

    dc.onopen = () => {
      if (this.closed || this.opened) return;
      if (!this.remoteDtlsFingerprint) {
        handleFailureState("WebRTC opened without remote DTLS fingerprint");
        return;
      }
      this.opened = true;
      this.startStatsPolling();
      this.cb.onOpen(this.remoteDtlsFingerprint);
    };

    dc.onmessage = (ev) => {
      if (this.closed) return;
      const data = ev.data;
      let bytes: Uint8Array | null = null;
      if (data instanceof ArrayBuffer) {
        bytes = new Uint8Array(data);
      } else if (ArrayBuffer.isView(data)) {
        bytes = new Uint8Array(data.buffer, data.byteOffset, data.byteLength);
      }
      if (!bytes) return;
      try {
        const frame = this.reassembler.push(bytes);
        if (frame) {
          this.cb.onMessage(frame);
        }
      } catch (err) {
        handleFailureState(err instanceof Error ? err.message : String(err));
      }
    };

    dc.onerror = () => {
      handleFailureState("WebRTC DataChannel error");
    };

    dc.onclose = () => {
      handleFailureState("WebRTC DataChannel closed");
    };

    const offer = await pc.createOffer();
    if (!offer.sdp) {
      throw new Error("RTCPeerConnection produced empty SDP offer");
    }
    const localFp = extractSdpDtlsFingerprint(offer.sdp);
    if (!localFp) {
      throw new Error("Local SDP offer missing DTLS a=fingerprint");
    }
    this.sessionKey = localFp;
    await pc.setLocalDescription(offer);

    const offerEndpoint = encodeWebRtcEndpoint({
      type: "offer",
      sdp: offer.sdp,
      icePolicy: "all",
    });
    return { offerEndpoint, sessionKey: localFp };
  }

  async applyAnswer(answerEndpoint: string): Promise<string> {
    if (this.closed || !this.pc) {
      throw new Error("WebRTC transport not active");
    }
    const answer = decodeWebRtcEndpoint(answerEndpoint);
    if (answer.type !== "answer") {
      throw new Error(`Expected WebRTC SDP answer, got '${answer.type}'`);
    }
    const remoteFp = extractSdpDtlsFingerprint(answer.sdp);
    if (!remoteFp) {
      throw new Error("Remote SDP answer missing DTLS a=fingerprint");
    }
    this.remoteDtlsFingerprint = remoteFp;
    await this.pc.setRemoteDescription({ type: "answer", sdp: answer.sdp });
    this.remoteDescSet = true;

    const queued = this.pendingRemoteIce;
    this.pendingRemoteIce = [];
    for (const cand of queued) {
      await this.addRemoteIceCandidate(cand);
    }
    return remoteFp;
  }

  async addRemoteIceCandidate(candidateJson: string): Promise<void> {
    if (this.closed || !this.pc) return;
    if (!this.remoteDescSet) {
      if (this.pendingRemoteIce.length < 64) {
        this.pendingRemoteIce.push(candidateJson);
      }
      return;
    }
    try {
      const normalized = normalizeRemoteIceCandidate(candidateJson);
      if (normalized === "end") {
        await this.pc.addIceCandidate(null);
      } else if (normalized) {
        await this.pc.addIceCandidate(normalized);
      }
    } catch {
      // Ignore benign late/end-of-candidate errors during ICE trickle
    }
  }

  sendFrame(payload: Uint8Array): void {
    if (this.closed || !this.dc || this.dc.readyState !== "open") return;
    const packets = fragmentWebRtcMessage(payload);
    for (const pkt of packets) {
      const buf = pkt.buffer.slice(pkt.byteOffset, pkt.byteOffset + pkt.byteLength) as ArrayBuffer;
      this.dc.send(buf);
    }
  }

  close(): void {
    if (this.closed) return;
    this.closed = true;
    this.cleanupHandles();
  }

  private startStatsPolling(): void {
    if (this.statsTimer !== null) return;
    const poll = async () => {
      if (this.closed || !this.pc) return;
      try {
        const report = await this.pc.getStats();
        let activePair: Record<string, unknown> | null = null;
        const candidates = new Map<string, Record<string, unknown>>();
        report.forEach((stat: Record<string, unknown>) => {
          if (stat.type === "local-candidate" || stat.type === "remote-candidate") {
            if (typeof stat.id === "string") {
              candidates.set(stat.id, stat);
            }
          } else if (
            stat.type === "candidate-pair" &&
            (stat.nominated === true || stat.state === "succeeded")
          ) {
            if (!activePair || stat.nominated === true) {
              activePair = stat;
            }
          }
        });
        if (activePair) {
          const pair = activePair as Record<string, unknown>;
          const localCand =
            typeof pair.localCandidateId === "string"
              ? candidates.get(pair.localCandidateId)
              : undefined;
          const remoteCand =
            typeof pair.remoteCandidateId === "string"
              ? candidates.get(pair.remoteCandidateId)
              : undefined;
          const localType = normalizeCandidateType(localCand?.candidateType);
          const remoteType = normalizeCandidateType(remoteCand?.candidateType);
          // Report the more informative candidate type (relay > srflx/prflx > host)
          let candidateType: IceCandidateKind | null = localType ?? remoteType;
          if (localType === "relay" || remoteType === "relay") {
            candidateType = "relay";
          } else if (localType === "srflx" || remoteType === "srflx") {
            candidateType = "srflx";
          } else if (localType === "prflx" || remoteType === "prflx") {
            candidateType = "prflx";
          }
          const rttMs =
            typeof pair.currentRoundTripTime === "number" &&
            Number.isFinite(pair.currentRoundTripTime)
              ? Math.round(pair.currentRoundTripTime * 1000)
              : null;
          this.cb.onStats({ candidateType, rttMs });
        }
      } catch {
        // Ignore transient getStats() errors
      }
    };
    void poll();
    this.statsTimer = setInterval(() => {
      void poll();
    }, 2000);
  }

  private cleanupHandles(): void {
    if (this.statsTimer !== null) {
      clearInterval(this.statsTimer);
      this.statsTimer = null;
    }
    this.reassembler.reset();
    this.pendingRemoteIce = [];
    if (this.dc) {
      this.dc.onopen = null;
      this.dc.onmessage = null;
      this.dc.onerror = null;
      this.dc.onclose = null;
      try {
        this.dc.close();
      } catch {
        // ignore
      }
      this.dc = null;
    }
    if (this.pc) {
      this.pc.onicecandidate = null;
      this.pc.oniceconnectionstatechange = null;
      this.pc.onconnectionstatechange = null;
      try {
        this.pc.close();
      } catch {
        // ignore
      }
      this.pc = null;
    }
  }
}
