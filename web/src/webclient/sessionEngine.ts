/**
 * Deterministic Web Client session state machine (runs inside `session.worker.ts` and is directly
 * unit-testable with mock WebSockets & WebCodecs in Node/Vitest).
 */

import { deriveWebClientSessionId } from "../lib/webclientSessionId";
import {
  KX_VERSION_LATEST,
  type StreamCipher,
  computeLoginPasswordHash,
  decodeBase64,
  respondPeerSignedId,
  respondWebRtcPeerSignedId,
  zeroize,
} from "./crypto";
import {
  type IsConfigSupportedFn,
  type OffscreenCanvasLike,
  type VideoDecoderFactory,
  type EncodedVideoChunkFactory,
  WebCodecsRenderer,
  probeSupportedDecoding,
} from "./decoder";
import {
  DEFAULT_WEBCLIENT_PREFERENCES,
  type CodecPreference,
  type WebClientRemoteOptions,
  codecPreferenceToProto,
  imageQualityPresetToProto,
  toInitialRemoteOptions,
} from "./options";
import {
  BlockInputState,
  BoolOption,
  ClipboardFormat,
  Permission,
  PreferCodec,
  PrivacyModeState,
  type BackNotification,
  type KeyEventMsg,
  type MouseEventMsg,
  type OptionMessage,
  type PeerHash,
  type PeerMessage,
  type SupportedDecoding,
  type SupportedEncoding,
  type VideoCodecKind,
  decodePeerMessage,
  encodePeerMessage,
  encodeRendezvousMessage,
} from "./proto";
import type {
  RemotePermissions,
  RemotePeerSummary,
  SessionPhase,
  TransportKind,
  WebClientBootstrapParams,
  WorkerToMainMessage,
} from "./protocol";
import {
  type BinaryWebSocketLike,
  type WebRtcSignalingBridge,
  type WebSocketFactory,
  buildWsUrl,
  normalizeBinaryData,
  performWebClientSignalingWithWebRtc,
} from "./signaling";
import type { IceCandidateKind } from "./webrtcTransport";
import { MAX_CLIPBOARD_DECOMPRESSED_BYTES, decompressZstdBounded } from "./zstd";

const utf8Decoder = new TextDecoder("utf-8", { fatal: false });
const utf8Encoder = new TextEncoder();

const TEST_DELAY_INTERVAL_MS = 2000;
const TELEMETRY_INTERVAL_MS = 1000;
const PRE_AUTH_KEEPALIVE_INTERVAL_MS = 15_000;
const RELAY_HANDSHAKE_TIMEOUT_MS = 20_000;

export interface SessionEngineDeps {
  postMessage: (msg: WorkerToMainMessage, transfer?: Transferable[]) => void;
  createWebSocket?: WebSocketFactory;
  isConfigSupported?: IsConfigSupportedFn;
  createDecoder?: VideoDecoderFactory;
  createChunk?: EncodedVideoChunkFactory;
  generateUuid?: () => string;
  nowMs?: () => number;
}

function defaultWebSocketFactory(url: string): BinaryWebSocketLike {
  return new WebSocket(url) as unknown as BinaryWebSocketLike;
}

function isUnsupportedAdditionalAuthError(errText: string): boolean {
  const lower = errText.toLowerCase();
  return (
    lower.includes("2fa") ||
    lower.includes("totp") ||
    lower.includes("os password") ||
    lower.includes("os login") ||
    lower.includes("trusted device")
  );
}

function isRetryablePasswordError(errText: string): boolean {
  const lower = errText.toLowerCase();
  return (
    lower.includes("wrong password") ||
    lower.includes("invalid password") ||
    lower.includes("password")
  );
}

const MAX_CURSOR_DIMENSION = 256;

function hasZstdMagic(bytes: Uint8Array): boolean {
  return (
    bytes.byteLength >= 4 &&
    bytes[0] === 0x28 &&
    bytes[1] === 0xb5 &&
    bytes[2] === 0x2f &&
    bytes[3] === 0xfd
  );
}

/**
 * Decodes `CursorData.colors` into exact `width * height * 4` RGBA bytes.
 * Official RustDesk 1.4.1 / 1.5.0 compresses `colors` via `hbb_common::compress` (Zstd);
 * uncompressed RGBA payloads of exact length are also accepted.
 */
export function decodeCursorColors(
  width: number,
  height: number,
  colors: Uint8Array,
): Uint8Array | null {
  if (
    !Number.isInteger(width) ||
    !Number.isInteger(height) ||
    width <= 0 ||
    height <= 0 ||
    width > MAX_CURSOR_DIMENSION ||
    height > MAX_CURSOR_DIMENSION
  ) {
    return null;
  }
  const expectedBytes = width * height * 4;
  if (hasZstdMagic(colors)) {
    try {
      const decoded = decompressZstdBounded(colors, expectedBytes);
      return decoded.byteLength === expectedBytes ? decoded : null;
    } catch {
      return null;
    }
  }
  return colors.byteLength === expectedBytes ? colors : null;
}

/**
 * Official RustDesk 1.4.1 / 1.5.0 sends `LoginResponse.error = "No Password Access"` when the
 * host opens the manual accept dialog and continues waiting for user approval (#01).
 */
function isManualApprovalWaitNotification(errText: string): boolean {
  return errText.trim().toLowerCase() === "no password access";
}

/**
 * Truncates a string cleanly on UTF-8 code-point boundaries so WebSocket `close(code, reason)`
 * never exceeds RFC 6455's 123-byte close reason ceiling (#15).
 */
export function truncateUtf8Bytes(input: string, maxBytes = 120): string {
  const bytes = utf8Encoder.encode(input);
  if (bytes.byteLength <= maxBytes) return input;
  let end = maxBytes;
  // Back off past UTF-8 continuation bytes (`10xxxxxx`) to avoid splitting a code point
  while (end > 0 && (bytes[end]! & 0xc0) === 0x80) {
    end -= 1;
  }
  return utf8Decoder.decode(bytes.subarray(0, end));
}

export function hasCommonCodec(
  browserCodecs: readonly VideoCodecKind[],
  hostEncoding: SupportedEncoding | undefined,
): boolean {
  if (browserCodecs.length === 0) return false;
  // Official RustDesk hosts always support software VP9 baseline even when optional hardware
  // codecs are disabled in `PeerInfo.encoding`.
  if (browserCodecs.includes("vp9")) return true;
  if (!hostEncoding) return true;
  if (browserCodecs.includes("h264") && hostEncoding.h264) return true;
  if (browserCodecs.includes("h265") && hostEncoding.h265) return true;
  if (browserCodecs.includes("vp8") && hostEncoding.vp8) return true;
  if (browserCodecs.includes("av1") && hostEncoding.av1) return true;
  return false;
}

export class WebClientSessionEngine {
  private readonly deps: SessionEngineDeps;
  private readonly nowMs: () => number;

  private phase: SessionPhase = "idle";
  private params: WebClientBootstrapParams | null = null;
  private targetPkBytes: Uint8Array | null = null;
  private relayWs: BinaryWebSocketLike | null = null;
  private peerCipher: StreamCipher | null = null;
  private renderer: WebCodecsRenderer | null = null;
  private supportedDecoding: SupportedDecoding | null = null;
  private defaultPreferCodec: number = PreferCodec.Auto;
  private supportedCodecs: VideoCodecKind[] = [];
  private remoteOptions: WebClientRemoteOptions = toInitialRemoteOptions(
    DEFAULT_WEBCLIENT_PREFERENCES,
  );
  private lastHash: PeerHash | null = null;
  private abortController: AbortController | null = null;

  private permissions: RemotePermissions = {
    keyboard: true,
    clipboard: true,
    blockInput: true,
    privacyMode: true,
  };
  private viewOnly = false;
  private signalingKxVersion: number | null = null;
  private peerKxVersion: number | null = null;
  private hostVersion: string | null = null;
  private lastRttMs: number | null = null;
  private bytesReceivedThisSec = 0;

  // v1.1.0 WebRTC P2P transport & saved password state
  private activeTransport: TransportKind = "relay";
  private iceCandidateType: IceCandidateKind | null = null;
  private webrtcRemoteDtlsFingerprint: string | null = null;
  private webrtcHandshakeComplete = false;
  private webrtcActive = false;
  private pendingOfferResolve:
    | ((v: { offerEndpoint: string; sessionKey: string }) => void)
    | null = null;
  private pendingOfferReject: ((err: Error) => void) | null = null;
  private pendingWebRtcOpenResolve: ((remoteFp: string) => void) | null = null;
  private pendingWebRtcOpenReject: ((err: Error) => void) | null = null;
  private pendingWebRtcOpenTimer: ReturnType<typeof setTimeout> | null = null;
  private webrtcLocalIceListener: ((candidate: string, sessionKey: string) => void) | null = null;
  private triedSavedPassword = false;
  private submittingSavedPassword = false;

  private handshakeTimer: ReturnType<typeof setTimeout> | null = null;
  private preAuthKeepaliveTimer: ReturnType<typeof setInterval> | null = null;
  private delayTimer: ReturnType<typeof setInterval> | null = null;
  private telemetryTimer: ReturnType<typeof setInterval> | null = null;
  private destroyed = false;

  constructor(deps: SessionEngineDeps) {
    this.deps = deps;
    this.nowMs = deps.nowMs ?? (() => Date.now());
  }

  getPhase(): SessionPhase {
    return this.phase;
  }

  async start(
    params: WebClientBootstrapParams,
    canvas: OffscreenCanvasLike,
  ): Promise<void> {
    if (this.destroyed) return;
    try {
      this.params = params;
      this.remoteOptions = {
        ...toInitialRemoteOptions(DEFAULT_WEBCLIENT_PREFERENCES),
        ...(params.initialOptions ?? {}),
        // Never silently activate destructive host modes on session start
        blockInput: false,
        privacyMode: false,
      };
      this.targetPkBytes = decodeBase64(params.targetPublicKey);
      this.abortController = new AbortController();

      this.setPhase("connecting_signal", "Checking browser video decoder capabilities...");
      const probe = await probeSupportedDecoding(this.deps.isConfigSupported);
      if (this.destroyed) return;
      if (probe.supportedCodecs.length === 0) {
        this.failAndClose(
          "No supported WebCodecs video decoder (VP9/H.264/AV1/VP8/H.265) is available in this browser.",
        );
        return;
      }
      this.supportedCodecs = probe.supportedCodecs;
      this.defaultPreferCodec = probe.supportedDecoding.prefer ?? PreferCodec.Auto;
      this.supportedDecoding = {
        ...probe.supportedDecoding,
        prefer: this.resolvePreferCodec(this.remoteOptions.preferCodec),
      };
      this.deps.postMessage({
        type: "capabilities",
        supportedCodecs: [...probe.supportedCodecs],
      });

      this.renderer = new WebCodecsRenderer({
        canvas,
        initialDisplay: 0,
        preferredCodecStrings: probe.preferredCodecStrings,
        onRequestRefreshVideo: () => this.sendRefreshVideo(),
        onError: () => {
          // Recoverable single-frame decode error already requests a fresh keyframe
        },
        onFatalError: (err) => {
          if (!this.destroyed) {
            this.failAndClose(err.message);
          }
        },
        createDecoder: this.deps.createDecoder,
        createChunk: this.deps.createChunk,
        nowMs: this.nowMs,
      });

      // Leg A: Encrypted signaling over /ws/id (WebRTC-first when enabled + auto mode, with seamless fallback to Relay)
      this.setPhase("connecting_signal", "Establishing encrypted signaling...");
      const tryWebRtc =
        Boolean(params.webrtcEnabled) && params.transportMode !== "relay";
      const webrtcBridge: WebRtcSignalingBridge | undefined = tryWebRtc
        ? this.createWebRtcSignalingBridge(params.iceServers ?? [])
        : undefined;

      const sigRes = await performWebClientSignalingWithWebRtc(
        {
          wsBaseUrl: params.wsBaseUrl,
          wsSignalPath: params.wsSignalPath,
          wsSignalTicket: params.wsSignalTicket,
          relayAuthToken: params.relayAuthToken,
          serverPublicKey: params.serverPublicKey,
          targetPeerId: params.targetPeerId,
          targetPublicKey: params.targetPublicKey,
          tryWebRtc,
          iceServerCount: (params.iceServers ?? []).length,
          createWebSocket: this.deps.createWebSocket,
          generateUuid: this.deps.generateUuid,
        },
        webrtcBridge,
        this.abortController.signal,
      );

      if (this.destroyed) return;
      this.signalingKxVersion = sigRes.signalingKxVersion;
      this.hostVersion = sigRes.hostVersion;

      if (sigRes.mode === "webrtc") {
        // Direct WebRTC DataChannel is already open! Await SignedId over WebRTC.
        this.activeTransport = "webrtc";
        this.webrtcActive = true;
        this.webrtcRemoteDtlsFingerprint = sigRes.remoteDtlsFingerprint;
        this.webrtcHandshakeComplete = false;
        this.deps.postMessage({
          type: "transport",
          transport: "webrtc",
          iceCandidateType: this.iceCandidateType,
        });
        this.setPhase("handshaking_peer", "Verifying remote host identity (WebRTC DTLS)...");
        this.handshakeTimer = setTimeout(() => {
          if (this.phase === "handshaking_peer") {
            this.failAndClose("Timed out waiting for remote host WebRTC handshake");
          }
        }, RELAY_HANDSHAKE_TIMEOUT_MS);
        return;
      }

      // Leg B: Connect /ws/relay and send relay pairing RequestRelay handshake
      this.activeTransport = "relay";
      this.deps.postMessage({
        type: "transport",
        transport: "relay",
        iceCandidateType: null,
        fallbackReason: sigRes.fallbackReason,
      });
      this.setPhase("connecting_relay", "Pairing relay tunnel...");
      const createWs = this.deps.createWebSocket ?? defaultWebSocketFactory;
      const relayUrl = buildWsUrl(params.wsBaseUrl, params.wsRelayPath, params.wsRelayTicket);
      const ws = createWs(relayUrl);
      ws.binaryType = "arraybuffer";
      this.relayWs = ws;

      this.handshakeTimer = setTimeout(() => {
        if (this.phase === "connecting_relay" || this.phase === "handshaking_peer") {
          this.failAndClose("Timed out waiting for remote host handshake");
        }
      }, RELAY_HANDSHAKE_TIMEOUT_MS);

      ws.onopen = () => {
        if (this.destroyed || this.relayWs !== ws) return;
        const hs = encodeRendezvousMessage({
          type: "request_relay",
          value: {
            id: "",
            uuid: sigRes.relayUuid,
            licenceKey: params.serverPublicKey,
          },
        });
        ws.send(hs);
        this.setPhase("handshaking_peer", "Verifying remote host identity...");
      };

      ws.onmessage = (ev) => {
        if (this.destroyed || this.relayWs !== ws) return;
        const raw = normalizeBinaryData(ev.data);
        if (!raw) {
          this.failAndClose("Unexpected non-binary WebSocket frame on /ws/relay");
          return;
        }
        this.bytesReceivedThisSec += raw.byteLength;
        this.handleRelayFrame(raw);
      };

      ws.onerror = () => {
        if (!this.destroyed && this.relayWs === ws) {
          this.failAndClose("Relay WebSocket connection failed");
        }
      };

      ws.onclose = (ev) => {
        if (this.destroyed || this.relayWs !== ws) return;
        if (this.phase !== "error" && this.phase !== "disconnected") {
          const reason = ev.reason || "Remote session closed";
          this.cleanupSession("disconnected", reason);
        }
      };
    } catch (err) {
      // #05: Catch ALL startup errors (OffscreenCanvas 2D failure, WebSocket constructor throw, etc.)
      if (!this.destroyed) {
        this.failAndClose(err instanceof Error ? err.message : String(err));
      }
    }
  }

  submitPassword(password: string, manualApproval: boolean): void {
    if (this.destroyed || !this.params || !this.isTransportReady() || !this.lastHash) {
      return;
    }
    if (this.phase !== "awaiting_password" && this.phase !== "awaiting_approval") {
      return;
    }

    // Official RustDesk manual approval sends a ZERO-LENGTH password (0 bytes), never SHA256("")!
    const passwordBytes = manualApproval
      ? new Uint8Array(0)
      : computeLoginPasswordHash(password, this.lastHash.salt, this.lastHash.challenge);

    try {
      // R4-P1-03: Derive deterministic non-zero `LoginRequest.sessionId` from the server-issued
      // `session_correlation_id` UUID so host audit reports (`wc-host-auth` / `wc-host-close`)
      // correlate 1:1 with `server_relay` rows even under same-NAT concurrency.
      const corrId = this.params.sessionCorrelationId?.trim();
      const sessionId = corrId
        ? BigInt(deriveWebClientSessionId(corrId))
        : BigInt(Math.max(1, this.nowMs())) * 1000n + BigInt(Math.floor(Math.random() * 1000));
      this.sendEncryptedPeerMessage({
        type: "login_request",
        value: {
          username: this.params.targetPeerId,
          password: passwordBytes,
          myId: "cinderdesk-web",
          myName: this.params.myName || "CinderDesk Web",
          option: {
            imageQuality: imageQualityPresetToProto(this.remoteOptions.imageQuality),
            lockAfterSessionEnd: this.remoteOptions.lockAfterSessionEnd
              ? BoolOption.Yes
              : BoolOption.No,
            showRemoteCursor: this.remoteOptions.showRemoteCursor
              ? BoolOption.Yes
              : BoolOption.No,
            disableAudio: BoolOption.Yes,
            // R4-P1-06: Always keep the host clipboard channel open (`BoolOption.No`) even when
            // browser Clipboard Auto-Sync is unchecked, so manual Clipboard Send/Copy still works.
            disableClipboard: BoolOption.No,
            enableFileTransfer: BoolOption.No,
            customFps:
              this.remoteOptions.customFps > 0 ? this.remoteOptions.customFps : undefined,
            disableCamera: BoolOption.Yes,
            supportedDecoding: this.supportedDecoding ?? undefined,
          },
          videoAckRequired: false,
          sessionId,
          version: "1.5.0",
          myPlatform: "Web",
        },
      });
      if (manualApproval) {
        this.setPhase("awaiting_approval", "Waiting for remote user to accept...");
      }
    } finally {
      zeroize(passwordBytes);
    }
  }

  sendMouseEvent(event: MouseEventMsg): void {
    if (this.phase !== "connected" || this.viewOnly || !this.permissions.keyboard) return;
    this.sendEncryptedPeerMessage({ type: "mouse_event", value: event });
  }

  sendKeyEvent(event: KeyEventMsg): void {
    if (this.phase !== "connected" || this.viewOnly || !this.permissions.keyboard) return;
    this.sendEncryptedPeerMessage({ type: "key_event", value: event });
  }

  sendClipboardText(text: string): void {
    if (this.phase !== "connected" || this.viewOnly || !this.permissions.clipboard) return;
    const encoded = utf8Encoder.encode(text);
    if (encoded.byteLength > MAX_CLIPBOARD_DECOMPRESSED_BYTES) return;
    this.sendEncryptedPeerMessage({
      type: "clipboard",
      value: {
        compress: false,
        content: encoded,
        format: ClipboardFormat.Text,
      },
    });
  }

  switchDisplay(display: number): void {
    if (this.phase !== "connected") return;
    this.renderer?.switchDisplay(display);
    this.sendEncryptedPeerMessage({
      type: "misc",
      value: { type: "switch_display", value: { display } },
    });
  }

  sendRefreshVideo(): void {
    if (this.phase !== "connected") return;
    this.sendEncryptedPeerMessage({
      type: "misc",
      value: { type: "refresh_video", value: true },
    });
  }

  setViewOnly(viewOnly: boolean): void {
    this.viewOnly = viewOnly;
  }

  updateOptions(partial: Partial<WebClientRemoteOptions>): void {
    if (this.destroyed) return;
    const prev = this.remoteOptions;
    const next: WebClientRemoteOptions = { ...prev, ...partial };
    this.remoteOptions = next;

    let codecChanged = false;
    if (partial.preferCodec !== undefined && this.supportedDecoding) {
      const nextPrefer = this.resolvePreferCodec(partial.preferCodec);
      if (this.supportedDecoding.prefer !== nextPrefer) {
        this.supportedDecoding = {
          ...this.supportedDecoding,
          prefer: nextPrefer,
        };
        codecChanged = true;
      }
    }

    if (this.phase !== "connected") return;

    const delta: OptionMessage = {};
    let hasDelta = false;

    if (partial.imageQuality !== undefined) {
      delta.imageQuality = imageQualityPresetToProto(partial.imageQuality);
      hasDelta = true;
    }
    if (partial.customFps !== undefined) {
      // RustDesk interprets custom_fps <= 0 as auto/default; send explicit value (e.g. 0 -> 30 or 0)
      // Note: proto3 omits 0 on wire unless > 0, so send 0 when auto and 30/60 when capped.
      delta.customFps = partial.customFps > 0 ? partial.customFps : 30;
      hasDelta = true;
    }
    if (partial.showRemoteCursor !== undefined) {
      delta.showRemoteCursor = partial.showRemoteCursor ? BoolOption.Yes : BoolOption.No;
      hasDelta = true;
    }
    // R4-P1-06: `clipboardSync` toggles browser-side auto-sync only; do NOT send
    // `disableClipboard: BoolOption.Yes` so the manual Clipboard popover remains usable.
    if (partial.lockAfterSessionEnd !== undefined) {
      delta.lockAfterSessionEnd = partial.lockAfterSessionEnd
        ? BoolOption.Yes
        : BoolOption.No;
      hasDelta = true;
    }
    if (partial.blockInput !== undefined && this.permissions.blockInput !== false) {
      delta.blockInput = partial.blockInput ? BoolOption.Yes : BoolOption.No;
      hasDelta = true;
    }
    if (partial.privacyMode !== undefined && this.permissions.privacyMode !== false) {
      delta.privacyMode = partial.privacyMode ? BoolOption.Yes : BoolOption.No;
      hasDelta = true;
    }
    if (codecChanged && this.supportedDecoding) {
      delta.supportedDecoding = this.supportedDecoding;
      hasDelta = true;
    }

    if (hasDelta) {
      this.sendEncryptedPeerMessage({
        type: "misc",
        value: { type: "option", value: delta },
      });
      if (codecChanged) {
        this.sendRefreshVideo();
      }
    }
  }

  private resolvePreferCodec(pref: CodecPreference): number {
    if (pref === "auto") {
      return this.defaultPreferCodec;
    }
    if (this.supportedCodecs.includes(pref)) {
      return codecPreferenceToProto(pref);
    }
    return this.defaultPreferCodec;
  }

  disconnect(reason = "Disconnected by user"): void {
    if (this.destroyed) return;
    this.cleanupSession("disconnected", reason);
  }

  // -------------------------------------------------------------------------
  // Main-thread WebRTC transport bridge handlers (`v1.1.0`)
  // -------------------------------------------------------------------------

  handleWebRtcOfferReady(offerEndpoint: string, sessionKey: string): void {
    const resolve = this.pendingOfferResolve;
    this.pendingOfferResolve = null;
    this.pendingOfferReject = null;
    resolve?.({ offerEndpoint, sessionKey });
  }

  handleWebRtcOfferFailed(reason: string): void {
    const reject = this.pendingOfferReject;
    this.pendingOfferResolve = null;
    this.pendingOfferReject = null;
    reject?.(new Error(reason));
  }

  handleWebRtcLocalIce(candidate: string, sessionKey: string): void {
    this.webrtcLocalIceListener?.(candidate, sessionKey);
  }

  handleWebRtcOpen(remoteDtlsFingerprint: string): void {
    if (this.destroyed) return;
    // Set WebRTC state synchronously BEFORE resolving signaling so an immediate SignedId frame
    // arriving on the next event-loop tick never races with `start()` continuation.
    this.activeTransport = "webrtc";
    this.webrtcActive = true;
    this.webrtcRemoteDtlsFingerprint = remoteDtlsFingerprint;
    this.webrtcHandshakeComplete = false;

    const resolve = this.pendingWebRtcOpenResolve;
    this.pendingWebRtcOpenResolve = null;
    this.pendingWebRtcOpenReject = null;
    resolve?.(remoteDtlsFingerprint);
  }

  handleWebRtcFailed(reason: string): void {
    this.webrtcActive = false;
    const reject = this.pendingWebRtcOpenReject;
    this.pendingWebRtcOpenResolve = null;
    this.pendingWebRtcOpenReject = null;
    if (reject) {
      reject(new Error(reason));
    } else if (!this.destroyed && this.activeTransport === "webrtc") {
      this.failAndClose(reason || "WebRTC connection failed");
    }
  }

  handleWebRtcClosed(reason: string): void {
    this.webrtcActive = false;
    const reject = this.pendingWebRtcOpenReject;
    this.pendingWebRtcOpenResolve = null;
    this.pendingWebRtcOpenReject = null;
    if (reject) {
      reject(new Error(reason || "WebRTC closed before open"));
      return;
    }
    if (
      !this.destroyed &&
      this.activeTransport === "webrtc" &&
      this.phase !== "error" &&
      this.phase !== "disconnected"
    ) {
      this.cleanupSession("disconnected", reason || "Remote WebRTC session closed");
    }
  }

  handleWebRtcStats(candidateType: IceCandidateKind | null, rttMs: number | null): void {
    if (this.destroyed || this.activeTransport !== "webrtc") return;
    const changed = candidateType !== null && candidateType !== this.iceCandidateType;
    if (candidateType !== null) {
      this.iceCandidateType = candidateType;
    }
    if (rttMs !== null && this.lastRttMs === null) {
      this.lastRttMs = rttMs;
    }
    if (changed) {
      this.deps.postMessage({
        type: "transport",
        transport: "webrtc",
        iceCandidateType: this.iceCandidateType,
      });
    }
  }

  handleWebRtcRxFrame(raw: Uint8Array): void {
    if (this.destroyed || !this.webrtcActive || this.activeTransport !== "webrtc") return;
    this.bytesReceivedThisSec += raw.byteLength;
    try {
      if (raw.byteLength === 0) return;

      if (!this.webrtcHandshakeComplete) {
        const msg = decodePeerMessage(raw);
        if (msg.type !== "signed_id") {
          this.failAndClose("Expected SignedId from remote host over WebRTC");
          return;
        }
        if (!this.params || !this.targetPkBytes || !this.webrtcRemoteDtlsFingerprint) {
          this.failAndClose("Missing target public key or DTLS fingerprint anchor");
          return;
        }
        const kx = respondWebRtcPeerSignedId(
          msg.value,
          this.params.targetPeerId,
          this.targetPkBytes,
          this.webrtcRemoteDtlsFingerprint,
        );
        this.webrtcHandshakeComplete = true;
        this.peerKxVersion = 0; // DTLS encrypts the WebRTC DataChannel
        this.sendRawWebRtcFrame(encodePeerMessage(kx.reply));
        return;
      }

      if (this.phase !== "connected" && raw.byteLength > 64 * 1024) {
        this.failAndClose("Pre-authentication WebRTC frame exceeded 64 KiB limit");
        return;
      }

      const msg = decodePeerMessage(raw);
      this.handleDecryptedPeerMessage(msg);
    } catch (err) {
      this.failAndClose(err instanceof Error ? err.message : String(err));
    }
  }

  private createWebRtcSignalingBridge(iceServers: RTCIceServer[]): WebRtcSignalingBridge {
    return {
      createOffer: () =>
        new Promise<{ offerEndpoint: string; sessionKey: string }>((resolve, reject) => {
          this.pendingOfferResolve = resolve;
          this.pendingOfferReject = reject;
          this.deps.postMessage({ type: "webrtc_create_offer", iceServers });
        }),
      applyAnswer: (answerEndpoint: string) => {
        this.deps.postMessage({ type: "webrtc_set_answer", answerEndpoint });
      },
      addRemoteIce: (candidate: string) => {
        this.deps.postMessage({ type: "webrtc_add_ice", candidate });
      },
      onLocalIceCandidate: (cb) => {
        this.webrtcLocalIceListener = cb;
        return () => {
          if (this.webrtcLocalIceListener === cb) {
            this.webrtcLocalIceListener = null;
          }
        };
      },
      waitForOpenOrFail: (timeoutMs: number) =>
        new Promise<string>((resolve, reject) => {
          if (this.pendingWebRtcOpenTimer !== null) {
            clearTimeout(this.pendingWebRtcOpenTimer);
            this.pendingWebRtcOpenTimer = null;
          }
          const timer = setTimeout(() => {
            this.pendingWebRtcOpenTimer = null;
            if (this.pendingWebRtcOpenReject) {
              this.pendingWebRtcOpenResolve = null;
              this.pendingWebRtcOpenReject = null;
              reject(new Error("WebRTC direct P2P timed out"));
            }
          }, timeoutMs);
          this.pendingWebRtcOpenTimer = timer;
          this.pendingWebRtcOpenResolve = (fp) => {
            clearTimeout(timer);
            if (this.pendingWebRtcOpenTimer === timer) {
              this.pendingWebRtcOpenTimer = null;
            }
            resolve(fp);
          };
          this.pendingWebRtcOpenReject = (err) => {
            clearTimeout(timer);
            if (this.pendingWebRtcOpenTimer === timer) {
              this.pendingWebRtcOpenTimer = null;
            }
            reject(err);
          };
        }),
      closeWebRtc: () => {
        if (this.pendingWebRtcOpenTimer !== null) {
          clearTimeout(this.pendingWebRtcOpenTimer);
          this.pendingWebRtcOpenTimer = null;
        }
        this.pendingOfferResolve = null;
        this.pendingOfferReject = null;
        this.pendingWebRtcOpenResolve = null;
        this.pendingWebRtcOpenReject = null;
        this.webrtcLocalIceListener = null;
        this.webrtcActive = false;
        this.webrtcRemoteDtlsFingerprint = null;
        this.webrtcHandshakeComplete = false;
        this.deps.postMessage({ type: "webrtc_close" });
      },
      onPhaseChange: (phase, detail) => {
        if (!this.destroyed) {
          this.setPhase(phase, detail);
        }
      },
    };
  }

  private isTransportReady(): boolean {
    if (this.activeTransport === "webrtc") {
      return this.webrtcActive && this.webrtcHandshakeComplete;
    }
    return this.relayWs !== null && this.peerCipher !== null;
  }

  private sendRawWebRtcFrame(wire: Uint8Array): void {
    if (!this.webrtcActive) return;
    const copy = new Uint8Array(wire.byteLength);
    copy.set(wire);
    const buf = copy.buffer;
    this.deps.postMessage({ type: "webrtc_tx_frame", frame: buf }, [buf]);
  }

  private setPhase(phase: SessionPhase, detail?: string): void {
    this.phase = phase;
    this.deps.postMessage({ type: "phase", phase, detail });
  }

  private sendEncryptedPeerMessage(msg: PeerMessage): void {
    const wire = encodePeerMessage(msg);
    if (this.activeTransport === "webrtc") {
      if (!this.webrtcActive || !this.webrtcHandshakeComplete) return;
      this.sendRawWebRtcFrame(wire);
      return;
    }
    if (!this.relayWs || !this.peerCipher) return;
    const sealed = this.peerCipher.encryptFrame(wire);
    this.relayWs.send(sealed);
  }

  private handleRelayFrame(raw: Uint8Array): void {
    try {
      // Heartbeat 0-1 byte frames pass through without decrypting or advancing recvSeq
      if (raw.byteLength <= 1) {
        return;
      }

      if (!this.peerCipher) {
        // Expect plaintext Message::SignedId from host
        const msg = decodePeerMessage(raw);
        if (msg.type !== "signed_id") {
          this.failAndClose("Expected SignedId from remote host");
          return;
        }
        if (!this.params || !this.targetPkBytes) {
          this.failAndClose("Missing target public key anchor");
          return;
        }
        const kx = respondPeerSignedId(
          msg.value,
          this.params.targetPeerId,
          this.targetPkBytes,
          KX_VERSION_LATEST,
        );
        this.peerCipher = kx.cipher;
        this.peerKxVersion = kx.negotiatedVersion;
        // Send plaintext Message::PublicKey, then all subsequent traffic uses `peerCipher`
        this.relayWs?.send(encodePeerMessage(kx.reply));
        return;
      }

      if (this.phase !== "connected" && raw.byteLength > 64 * 1024) {
        this.failAndClose("Pre-authentication relay frame exceeded 64 KiB limit");
        return;
      }

      const plain = this.peerCipher.decryptFrame(raw);
      if (plain.byteLength === 0) return;
      const msg = decodePeerMessage(plain);
      this.handleDecryptedPeerMessage(msg);
    } catch (err) {
      this.failAndClose(err instanceof Error ? err.message : String(err));
    }
  }

  private handleDecryptedPeerMessage(msg: PeerMessage): void {
    switch (msg.type) {
      case "hash": {
        // P2-15: Ignore replayed Hash frames once authenticated & connected.
        if (this.phase === "connected") {
          break;
        }
        this.clearHandshakeTimer();
        this.lastHash = msg.value;
        this.setPhase("awaiting_password", "Authentication required");
        this.startPreAuthKeepalive();
        // v1.1.0: Automatically authenticate once using the user's encrypted saved password
        if (this.params?.savedPassword && !this.triedSavedPassword) {
          this.triedSavedPassword = true;
          this.submittingSavedPassword = true;
          this.submitPassword(this.params.savedPassword, false);
        }
        break;
      }
      case "peer_info": {
        // P2-15 / R2-P1-12: Handle mid-session standalone PeerInfo updates (display hotplug /
        // host-initiated active display switch / resolution change) so both video decoder display
        // filtering and mouse coordinates stay aligned with the live remote geometry.
        if (this.phase !== "connected") break;
        const pi = msg.value;
        if (pi.version) this.hostVersion = pi.version;
        if (this.renderer && pi.currentDisplay !== this.renderer.getActiveDisplay()) {
          this.renderer.switchDisplay(pi.currentDisplay);
          this.sendRefreshVideo();
        }
        const summary: RemotePeerSummary = {
          username: pi.username,
          hostname: pi.hostname,
          platform: pi.platform,
          version: pi.version,
          currentDisplay: pi.currentDisplay,
          sasEnabled: pi.sasEnabled,
          privacyModeSupported: pi.features ? pi.features.privacyMode : undefined,
          displays: pi.displays.map((d, index) => ({
            index,
            x: d.x,
            y: d.y,
            width: d.width,
            height: d.height,
            name: d.name || `Display ${index + 1}`,
            online: d.online,
            cursorEmbedded: d.cursorEmbedded,
            scale: d.scale || 1,
          })),
        };
        this.deps.postMessage({ type: "peer_info", peerInfo: summary });
        break;
      }
      case "auth_2fa": {
        this.failAndClose(
          "Target host requires 2FA / additional authentication not supported by Web Client.",
        );
        break;
      }
      case "login_response": {
        // Ignore replayed LoginResponse frames once authenticated & connected.
        if (this.phase === "connected") {
          break;
        }
        const lr = msg.value;
        if (lr.error !== undefined && lr.error !== "") {
          // #01 (P1): Official RustDesk 1.4.1 / 1.5.0 sends `LoginResponse.error = "No Password Access"`
          // to indicate the host opened the manual accept dialog and is still awaiting approval.
          if (
            isManualApprovalWaitNotification(lr.error) &&
            (this.phase === "awaiting_approval" || this.phase === "awaiting_password")
          ) {
            this.setPhase(
              "awaiting_approval",
              "Waiting for remote user to accept...",
            );
            this.startPreAuthKeepalive();
            return;
          }
          if (isUnsupportedAdditionalAuthError(lr.error)) {
            this.failAndClose(
              `Remote host requires unsupported authentication: ${lr.error}`,
            );
            return;
          }
          if (this.phase === "awaiting_password" && isRetryablePasswordError(lr.error)) {
            const wasSaved = this.submittingSavedPassword;
            this.submittingSavedPassword = false;
            this.deps.postMessage({
              type: "password_error",
              message: lr.error,
              savedPasswordInvalid: wasSaved || undefined,
            });
            return;
          }
          if (
            this.phase === "awaiting_approval" &&
            this.lastHash !== null &&
            isRetryablePasswordError(lr.error)
          ) {
            this.submittingSavedPassword = false;
            // Password-only host rejected manual approval -> fall back to password modal without disconnecting.
            this.setPhase("awaiting_password", "Authentication required");
            this.deps.postMessage({ type: "password_error", message: lr.error });
            return;
          }
          this.submittingSavedPassword = false;
          this.failAndClose(lr.error);
          return;
        }
        if (lr.peerInfo) {
          this.submittingSavedPassword = false;
          this.clearHandshakeTimer();
          this.stopPreAuthKeepalive();
          const pi = lr.peerInfo;
          if (!hasCommonCodec(this.supportedCodecs, pi.encoding)) {
            this.failAndClose(
              "No compatible video codec between this browser's WebCodecs decoders and the remote host.",
            );
            return;
          }
          if (pi.version) this.hostVersion = pi.version;
          this.renderer?.switchDisplay(pi.currentDisplay);

          const summary: RemotePeerSummary = {
            username: pi.username,
            hostname: pi.hostname,
            platform: pi.platform,
            version: pi.version,
            currentDisplay: pi.currentDisplay,
            sasEnabled: pi.sasEnabled,
            privacyModeSupported: pi.features ? pi.features.privacyMode : undefined,
            displays: pi.displays.map((d, index) => ({
              index,
              x: d.x,
              y: d.y,
              width: d.width,
              height: d.height,
              name: d.name || `Display ${index + 1}`,
              online: d.online,
              cursorEmbedded: d.cursorEmbedded,
              scale: d.scale || 1,
            })),
          };
          this.deps.postMessage({ type: "peer_info", peerInfo: summary });
          this.setPhase("connected", "Connected");
          this.startConnectedTimers();
        }
        break;
      }
      case "video_frame": {
        if (this.phase === "connected") {
          this.renderer?.decodeVideoFrame(msg.value);
        }
        break;
      }
      case "test_delay": {
        const td = msg.value;
        if (td.fromClient) {
          const rtt = Math.max(0, this.nowMs() - Number(td.time));
          this.lastRttMs = rtt;
        } else {
          // Echo host-originated TestDelay back immediately
          this.sendEncryptedPeerMessage({
            type: "test_delay",
            value: { time: td.time, fromClient: false },
          });
        }
        break;
      }
      case "clipboard": {
        this.handleIncomingClipboards([msg.value]);
        break;
      }
      case "multi_clipboards": {
        this.handleIncomingClipboards(msg.value);
        break;
      }
      case "cursor_data": {
        if (this.phase !== "connected") break;
        const rgba = decodeCursorColors(
          msg.value.width,
          msg.value.height,
          msg.value.colors,
        );
        if (!rgba) break;
        this.deps.postMessage({
          type: "cursor_data",
          cursor: {
            ...msg.value,
            colors: rgba,
          },
        });
        break;
      }
      case "cursor_position": {
        if (this.phase !== "connected") break;
        this.deps.postMessage({
          type: "cursor_position",
          x: msg.value.x,
          y: msg.value.y,
        });
        break;
      }
      case "cursor_id": {
        if (this.phase !== "connected") break;
        this.deps.postMessage({ type: "cursor_id", id: msg.value });
        break;
      }
      case "misc": {
        const m = msg.value;
        if (m.type === "switch_display") {
          this.renderer?.switchDisplay(m.value.display);
          this.deps.postMessage({ type: "display_switched", display: m.value });
        } else if (m.type === "permission_info") {
          if (m.value.permission === Permission.Keyboard) {
            this.permissions = { ...this.permissions, keyboard: m.value.enabled };
            this.deps.postMessage({ type: "permissions", permissions: this.permissions });
          } else if (m.value.permission === Permission.Clipboard) {
            this.permissions = { ...this.permissions, clipboard: m.value.enabled };
            this.deps.postMessage({ type: "permissions", permissions: this.permissions });
          } else if (m.value.permission === Permission.BlockInput) {
            this.permissions = { ...this.permissions, blockInput: m.value.enabled };
            if (!m.value.enabled) {
              this.remoteOptions = { ...this.remoteOptions, blockInput: false };
            }
            this.deps.postMessage({ type: "permissions", permissions: this.permissions });
          } else if (m.value.permission === Permission.PrivacyMode) {
            this.permissions = { ...this.permissions, privacyMode: m.value.enabled };
            if (!m.value.enabled) {
              this.remoteOptions = { ...this.remoteOptions, privacyMode: false };
            }
            this.deps.postMessage({ type: "permissions", permissions: this.permissions });
          }
        } else if (m.type === "back_notification") {
          this.handleBackNotification(m.value);
        } else if (m.type === "close_reason") {
          this.cleanupSession("disconnected", m.value || "Remote host closed the session");
        }
        break;
      }
      case "message_box": {
        if (msg.value.msgtype === "error" || msg.value.text) {
          if (this.phase === "awaiting_approval") {
            this.failAndClose(msg.value.text || msg.value.title || "Connection rejected by host");
          }
        }
        break;
      }
      default:
        break;
    }
  }

  private handleBackNotification(bn: BackNotification): void {
    if (bn.blockInputState !== undefined) {
      switch (bn.blockInputState) {
        case BlockInputState.BlkOnSucceeded:
          this.remoteOptions = { ...this.remoteOptions, blockInput: true };
          this.deps.postMessage({
            type: "option_feedback",
            kind: "block_input",
            active: true,
            message: "Remote keyboard & mouse input blocked.",
            isError: false,
          });
          break;
        case BlockInputState.BlkOnFailed:
          this.remoteOptions = { ...this.remoteOptions, blockInput: false };
          this.deps.postMessage({
            type: "option_feedback",
            kind: "block_input",
            active: false,
            message: bn.details || "Host failed to block remote input.",
            isError: true,
          });
          break;
        case BlockInputState.BlkOffSucceeded:
          this.remoteOptions = { ...this.remoteOptions, blockInput: false };
          this.deps.postMessage({
            type: "option_feedback",
            kind: "block_input",
            active: false,
            message: "Remote keyboard & mouse input restored.",
            isError: false,
          });
          break;
        case BlockInputState.BlkOffFailed:
          this.deps.postMessage({
            type: "option_feedback",
            kind: "block_input",
            active: this.remoteOptions.blockInput,
            message: bn.details || "Host failed to unblock remote input.",
            isError: true,
          });
          break;
        default:
          break;
      }
      return;
    }

    if (bn.privacyModeState !== undefined) {
      switch (bn.privacyModeState) {
        case PrivacyModeState.PrvOnSucceeded:
          this.remoteOptions = { ...this.remoteOptions, privacyMode: true };
          this.deps.postMessage({
            type: "option_feedback",
            kind: "privacy_mode",
            active: true,
            message: "Privacy mode enabled on remote host.",
            isError: false,
          });
          break;
        case PrivacyModeState.PrvOffSucceeded:
          this.remoteOptions = { ...this.remoteOptions, privacyMode: false };
          this.deps.postMessage({
            type: "option_feedback",
            kind: "privacy_mode",
            active: false,
            message: "Privacy mode disabled.",
            isError: false,
          });
          break;
        case PrivacyModeState.PrvOffByPeer:
          this.remoteOptions = { ...this.remoteOptions, privacyMode: false };
          this.deps.postMessage({
            type: "option_feedback",
            kind: "privacy_mode",
            active: false,
            message: "Privacy mode turned off by remote user (Ctrl+P).",
            isError: false,
          });
          break;
        case PrivacyModeState.PrvNotSupported:
          this.remoteOptions = { ...this.remoteOptions, privacyMode: false };
          this.deps.postMessage({
            type: "option_feedback",
            kind: "privacy_mode",
            active: false,
            message: "Privacy mode is not supported on this remote host.",
            isError: true,
          });
          break;
        case PrivacyModeState.PrvOnByOther:
        case PrivacyModeState.PrvOnFailedDenied:
        case PrivacyModeState.PrvOnFailedPlugin:
        case PrivacyModeState.PrvOnFailed:
          this.remoteOptions = { ...this.remoteOptions, privacyMode: false };
          this.deps.postMessage({
            type: "option_feedback",
            kind: "privacy_mode",
            active: false,
            message: bn.details || "Remote host denied or failed to enable privacy mode.",
            isError: true,
          });
          break;
        case PrivacyModeState.PrvOffFailed:
        case PrivacyModeState.PrvOffUnknown:
          this.deps.postMessage({
            type: "option_feedback",
            kind: "privacy_mode",
            active: this.remoteOptions.privacyMode,
            message: bn.details || "Failed to turn off privacy mode.",
            isError: true,
          });
          break;
        default:
          break;
      }
    }
  }

  private handleIncomingClipboards(
    items: readonly { compress: boolean; content: Uint8Array; format: number }[],
  ): void {
    if (this.phase !== "connected" || !this.permissions.clipboard) return;
    // Mixed-format clipboards: strictly pick Text format only (P2-08).
    const textItem = items.find((c) => c.format === ClipboardFormat.Text);
    if (!textItem) return;

    try {
      let bytes: Uint8Array;
      if (textItem.compress) {
        bytes = decompressZstdBounded(textItem.content, MAX_CLIPBOARD_DECOMPRESSED_BYTES);
      } else {
        if (textItem.content.byteLength > MAX_CLIPBOARD_DECOMPRESSED_BYTES) {
          return;
        }
        bytes = textItem.content;
      }
      const text = utf8Decoder.decode(bytes);
      this.deps.postMessage({ type: "clipboard_text", text });
    } catch {
      // Ignore malformed/oversize compressed clipboard payloads safely (no crash)
    }
  }

  private sendTestDelayProbe(): void {
    if (this.phase !== "connected") return;
    this.sendEncryptedPeerMessage({
      type: "test_delay",
      value: {
        time: BigInt(this.nowMs()),
        fromClient: true,
        lastDelay: this.lastRttMs ?? 0,
      },
    });
  }

  private startConnectedTimers(): void {
    this.stopConnectedTimers();
    // Send an immediate RTT probe upon connecting so the toolbar latency badge populates quickly.
    this.sendTestDelayProbe();
    this.delayTimer = setInterval(() => {
      this.sendTestDelayProbe();
    }, TEST_DELAY_INTERVAL_MS);

    this.telemetryTimer = setInterval(() => {
      if (this.phase !== "connected" || !this.renderer) return;
      const snap = this.renderer.sampleTelemetryAndResetFps();
      const kbps = Math.round((this.bytesReceivedThisSec * 8) / 1000);
      this.bytesReceivedThisSec = 0;
      this.deps.postMessage({
        type: "telemetry",
        telemetry: {
          codec: snap.codec,
          width: snap.width,
          height: snap.height,
          fps: snap.fps,
          rttMs: this.lastRttMs,
          kbps,
          decodeQueueSize: snap.decodeQueueSize,
          signalingKxVersion: this.signalingKxVersion,
          peerKxVersion: this.peerKxVersion,
          hostVersion: this.hostVersion,
          transport: this.activeTransport,
          iceCandidateType: this.iceCandidateType,
        },
      });
    }, TELEMETRY_INTERVAL_MS);
  }

  private startPreAuthKeepalive(): void {
    if (this.activeTransport === "webrtc") return;
    if (this.preAuthKeepaliveTimer !== null) return;
    this.preAuthKeepaliveTimer = setInterval(() => {
      if (
        this.destroyed ||
        !this.relayWs ||
        (this.phase !== "awaiting_password" && this.phase !== "awaiting_approval")
      ) {
        this.stopPreAuthKeepalive();
        return;
      }
      try {
        // 0-byte RustDesk heartbeat keeps relay & reverse proxy connections alive during login/approval
        this.relayWs.send(new Uint8Array(0));
      } catch {
        // Socket close handler will surface any error cleanly
      }
    }, PRE_AUTH_KEEPALIVE_INTERVAL_MS);
  }

  private stopPreAuthKeepalive(): void {
    if (this.preAuthKeepaliveTimer !== null) {
      clearInterval(this.preAuthKeepaliveTimer);
      this.preAuthKeepaliveTimer = null;
    }
  }

  private clearHandshakeTimer(): void {
    if (this.handshakeTimer !== null) {
      clearTimeout(this.handshakeTimer);
      this.handshakeTimer = null;
    }
  }

  private stopConnectedTimers(): void {
    this.stopPreAuthKeepalive();
    if (this.delayTimer !== null) {
      clearInterval(this.delayTimer);
      this.delayTimer = null;
    }
    if (this.telemetryTimer !== null) {
      clearInterval(this.telemetryTimer);
      this.telemetryTimer = null;
    }
  }

  private failAndClose(message: string): void {
    this.cleanupSession("error", message);
  }

  private cleanupSession(targetPhase: "error" | "disconnected", reason: string): void {
    if (this.destroyed) return;
    this.destroyed = true;
    this.phase = targetPhase;

    this.clearHandshakeTimer();
    this.stopConnectedTimers();
    this.abortController?.abort();
    this.abortController = null;

    if (this.pendingOfferReject) {
      const r = this.pendingOfferReject;
      this.pendingOfferResolve = null;
      this.pendingOfferReject = null;
      r(new Error(reason));
    }
    if (this.pendingWebRtcOpenReject) {
      const r = this.pendingWebRtcOpenReject;
      this.pendingWebRtcOpenResolve = null;
      this.pendingWebRtcOpenReject = null;
      r(new Error(reason));
    }
    this.webrtcLocalIceListener = null;
    if (this.webrtcActive) {
      this.webrtcActive = false;
      this.deps.postMessage({ type: "webrtc_close" });
    }
    this.webrtcRemoteDtlsFingerprint = null;
    this.webrtcHandshakeComplete = false;

    if (this.relayWs) {
      const ws = this.relayWs;
      this.relayWs = null;
      ws.onopen = null;
      ws.onmessage = null;
      ws.onerror = null;
      ws.onclose = null;
      try {
        ws.close(1000, truncateUtf8Bytes(reason, 120));
      } catch {
        // ignore
      }
    }

    this.renderer?.close();
    this.renderer = null;

    this.peerCipher?.zeroize();
    this.peerCipher = null;
    zeroize(this.targetPkBytes);
    this.targetPkBytes = null;
    this.lastHash = null;
    this.params = null;

    this.deps.postMessage({ type: "phase", phase: targetPhase, detail: reason });
    if (targetPhase === "error") {
      this.deps.postMessage({ type: "error", message: reason });
    } else {
      this.deps.postMessage({ type: "disconnected", reason });
    }
  }
}
