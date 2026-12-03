/**
 * Leg A WebSocket signaling client (`/ws/id?ticket=...`):
 * - Completes mandatory `KeyExchange v1` against `server_public_key`
 * - In `v1.1.0`, optionally attempts WebRTC P2P (`PunchHoleRequest` + `webrtc://` SDP offer +
 *   trickle `IceCandidate`) first, and seamlessly falls back to `RequestRelay` on the SAME
 *   encrypted `/ws/id` connection if the host is 1.4.x, behind symmetric NAT, or times out.
 * - Validates `PunchHoleResponse.pk` and `RelayResponse.pk` strictly against `target_peer_id`
 *   + `target_public_key` (fail-closed, P2-06).
 */

import {
  KX_VERSION_LATEST,
  type StreamCipher,
  bytesEqual,
  decodeBase64,
  respondServerKeyExchange,
  verifyIdPk,
} from "./crypto";
import {
  ConnType,
  decodeRendezvousMessage,
  encodeRendezvousMessage,
} from "./proto";

export interface BinaryWebSocketLike {
  binaryType: string;
  readonly readyState: number;
  onopen: ((ev: unknown) => void) | null;
  onmessage: ((ev: { data: unknown }) => void) | null;
  onerror: ((ev: unknown) => void) | null;
  onclose: ((ev: { code?: number; reason?: string }) => void) | null;
  send(data: Uint8Array | ArrayBuffer): void;
  close(code?: number, reason?: string): void;
}

export type WebSocketFactory = (url: string) => BinaryWebSocketLike;

export interface SignalingResult {
  mode: "relay";
  relayUuid: string;
  hostVersion: string | null;
  signalingKxVersion: number;
  fallbackReason?: string;
}

export interface WebRtcSignalingResult {
  mode: "webrtc";
  remoteDtlsFingerprint: string;
  hostVersion: string | null;
  signalingKxVersion: number;
}

export type CombinedSignalingResult = SignalingResult | WebRtcSignalingResult;

export interface WebRtcSignalingBridge {
  createOffer: () => Promise<{ offerEndpoint: string; sessionKey: string }>;
  applyAnswer: (answerEndpoint: string) => void;
  addRemoteIce: (candidateJson: string) => void;
  onLocalIceCandidate: (cb: (candidateJson: string, sessionKey: string) => void) => () => void;
  waitForOpenOrFail: (timeoutMs: number) => Promise<string>;
  closeWebRtc: () => void;
  onPhaseChange?: (phase: "connecting_webrtc" | "connecting_relay", detail: string) => void;
}

export interface SignalingParams {
  wsBaseUrl: string;
  wsSignalPath: string;
  wsSignalTicket: string;
  relayAuthToken: string;
  serverPublicKey: string;
  targetPeerId: string;
  targetPublicKey: string;
  timeoutMs?: number;
  webrtcTimeoutMs?: number;
  tryWebRtc?: boolean;
  createWebSocket?: WebSocketFactory;
  generateUuid?: () => string;
}

const DEFAULT_WEBRTC_TIMEOUT_MS = 4500;

function defaultWebSocketFactory(url: string): BinaryWebSocketLike {
  return new WebSocket(url) as unknown as BinaryWebSocketLike;
}

function defaultGenerateUuid(): string {
  if (typeof crypto !== "undefined" && typeof crypto.randomUUID === "function") {
    return crypto.randomUUID();
  }
  const bytes = new Uint8Array(16);
  for (let i = 0; i < 16; i++) {
    bytes[i] = Math.floor(Math.random() * 256);
  }
  bytes[6] = (bytes[6]! & 0x0f) | 0x40;
  bytes[8] = (bytes[8]! & 0x3f) | 0x80;
  const hex = Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
  return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20)}`;
}

export function normalizeBinaryData(data: unknown): Uint8Array | null {
  if (data instanceof Uint8Array) return data;
  if (data instanceof ArrayBuffer) return new Uint8Array(data);
  if (ArrayBuffer.isView(data)) {
    return new Uint8Array(data.buffer, data.byteOffset, data.byteLength);
  }
  return null;
}

export function buildWsUrl(baseUrl: string, path: string, ticket: string): string {
  const normalizedBase = baseUrl.replace(/\/+$/, "");
  const normalizedPath = path.startsWith("/") ? path : `/${path}`;
  return `${normalizedBase}${normalizedPath}?ticket=${encodeURIComponent(ticket)}`;
}

/**
 * Legacy relay-only signaling helper (kept for backwards compatibility with existing callers/tests).
 */
export async function performWebClientSignaling(
  params: SignalingParams,
  signal?: AbortSignal,
): Promise<SignalingResult> {
  const res = await performWebClientSignalingWithWebRtc(
    { ...params, tryWebRtc: false },
    undefined,
    signal,
  );
  if (res.mode !== "relay") {
    throw new Error("Unexpected WebRTC signaling result in relay-only mode");
  }
  return res;
}

/**
 * Combined `/ws/id` signaling supporting WebRTC-first P2P negotiation with seamless same-socket
 * fallback to `RequestRelay` when WebRTC is unavailable, unsupported by host (1.4.x), or times out.
 */
export async function performWebClientSignalingWithWebRtc(
  params: SignalingParams,
  webrtcBridge?: WebRtcSignalingBridge,
  signal?: AbortSignal,
): Promise<CombinedSignalingResult> {
  const serverPk = decodeBase64(params.serverPublicKey);
  const expectedTargetPk = decodeBase64(params.targetPublicKey);
  const relayUuid = (params.generateUuid ?? defaultGenerateUuid)();
  const timeoutMs = params.timeoutMs ?? 15_000;
  const webrtcTimeoutMs = params.webrtcTimeoutMs ?? DEFAULT_WEBRTC_TIMEOUT_MS;
  const createWs = params.createWebSocket ?? defaultWebSocketFactory;
  const url = buildWsUrl(params.wsBaseUrl, params.wsSignalPath, params.wsSignalTicket);
  const attemptWebRtc = Boolean(params.tryWebRtc && webrtcBridge);

  return new Promise<CombinedSignalingResult>((resolve, reject) => {
    if (signal?.aborted) {
      reject(new Error("Signaling aborted"));
      return;
    }

    const ws = createWs(url);
    ws.binaryType = "arraybuffer";

    let cipher: StreamCipher | null = null;
    let signalingKxVersion = 0;
    let settled = false;
    let relayRequested = false;
    let webrtcActive = false;
    let fallbackReason: string | undefined;
    let unsubscribeLocalIce: (() => void) | null = null;
    let localIceSent = 0;

    const cleanup = (keepWebRtc: boolean) => {
      if (timer !== null) {
        clearTimeout(timer);
        timer = null;
      }
      if (unsubscribeLocalIce) {
        unsubscribeLocalIce();
        unsubscribeLocalIce = null;
      }
      if (!keepWebRtc && webrtcActive) {
        webrtcActive = false;
        webrtcBridge?.closeWebRtc();
      }
      signal?.removeEventListener("abort", onAbort);
      ws.onopen = null;
      ws.onmessage = null;
      ws.onerror = null;
      ws.onclose = null;
      cipher?.zeroize();
      cipher = null;
      try {
        ws.close(1000, "done");
      } catch {
        // ignore
      }
    };

    const fail = (err: Error) => {
      if (settled) return;
      settled = true;
      cleanup(false);
      reject(err);
    };

    const succeed = (res: CombinedSignalingResult) => {
      if (settled) return;
      settled = true;
      cleanup(res.mode === "webrtc");
      resolve(res);
    };

    const sendEncrypted = (msg: Parameters<typeof encodeRendezvousMessage>[0]) => {
      if (settled || !cipher) return;
      try {
        ws.send(cipher.encryptFrame(encodeRendezvousMessage(msg)));
      } catch {
        // socket close/error handler will settle
      }
    };

    const sendRelayFallback = (reason?: string) => {
      if (settled || relayRequested || !cipher) return;
      relayRequested = true;
      if (reason && !fallbackReason) {
        fallbackReason = reason;
      }
      if (unsubscribeLocalIce) {
        unsubscribeLocalIce();
        unsubscribeLocalIce = null;
      }
      if (webrtcActive) {
        webrtcActive = false;
        webrtcBridge?.closeWebRtc();
      }
      if (reason) {
        webrtcBridge?.onPhaseChange?.(
          "connecting_relay",
          "Direct P2P unavailable; falling back to relay...",
        );
      }
      sendEncrypted({
        type: "request_relay",
        value: {
          id: params.targetPeerId,
          uuid: relayUuid,
          secure: true,
          connType: ConnType.DEFAULT_CONN,
          token: params.relayAuthToken,
        },
      });
    };

    const startWebRtcAttempt = async () => {
      if (!webrtcBridge || settled || !cipher) {
        sendRelayFallback();
        return;
      }
      webrtcActive = true;
      webrtcBridge.onPhaseChange?.(
        "connecting_webrtc",
        "Negotiating direct WebRTC P2P connection...",
      );

      let offerEndpoint = "";
      try {
        unsubscribeLocalIce = webrtcBridge.onLocalIceCandidate((candidate, sessionKey) => {
          if (settled || !webrtcActive || relayRequested || localIceSent >= 64) return;
          localIceSent += 1;
          sendEncrypted({
            type: "ice_candidate",
            value: {
              id: params.targetPeerId,
              sessionKey,
              candidate,
            },
          });
        });

        const offer = await webrtcBridge.createOffer();
        offerEndpoint = offer.offerEndpoint;
      } catch (err) {
        sendRelayFallback(err instanceof Error ? err.message : "WebRTC offer failed");
        return;
      }

      if (settled || !webrtcActive || relayRequested) return;

      sendEncrypted({
        type: "punch_hole_request",
        value: {
          id: params.targetPeerId,
          natType: 1, // ASYMMETRIC
          connType: ConnType.DEFAULT_CONN,
          token: params.relayAuthToken,
          version: "1.5.0",
          webrtcSdpOffer: offerEndpoint,
        },
      });

      try {
        const remoteDtlsFingerprint = await webrtcBridge.waitForOpenOrFail(webrtcTimeoutMs);
        if (settled || relayRequested) return;
        succeed({
          mode: "webrtc",
          remoteDtlsFingerprint,
          hostVersion: null,
          signalingKxVersion,
        });
      } catch (err) {
        if (!settled && !relayRequested) {
          sendRelayFallback(err instanceof Error ? err.message : "WebRTC P2P timed out");
        }
      }
    };

    const onAbort = () => fail(new Error("Signaling aborted"));
    signal?.addEventListener("abort", onAbort, { once: true });

    let timer: ReturnType<typeof setTimeout> | null = setTimeout(() => {
      fail(new Error("Signaling timed out waiting for remote desktop response"));
    }, timeoutMs);

    ws.onerror = () => {
      fail(new Error("Signaling WebSocket connection error"));
    };

    ws.onclose = (ev) => {
      if (!settled) {
        const detail = ev.reason ? `: ${ev.reason}` : "";
        fail(new Error(`Signaling connection closed unexpectedly (${ev.code ?? 1006})${detail}`));
      }
    };

    ws.onmessage = (ev) => {
      if (settled) return;
      const raw = normalizeBinaryData(ev.data);
      if (!raw) {
        fail(new Error("Unexpected non-binary frame on /ws/id"));
        return;
      }
      try {
        if (!cipher) {
          // Step 1: Server-first KeyExchange v1 (strictly mandatory on Leg A /ws/id, #03)
          const srvMsg = decodeRendezvousMessage(raw);
          if (srvMsg.type !== "key_exchange") {
            fail(new Error("Expected server KeyExchange on /ws/id"));
            return;
          }
          if (
            srvMsg.value.version < KX_VERSION_LATEST ||
            srvMsg.value.signedParams.byteLength === 0
          ) {
            fail(
              new Error(
                `Signaling server did not offer mandatory signed KeyExchange v${KX_VERSION_LATEST}`,
              ),
            );
            return;
          }
          const kx = respondServerKeyExchange(
            srvMsg.value,
            serverPk,
            KX_VERSION_LATEST,
          );
          if (kx.negotiatedVersion < KX_VERSION_LATEST) {
            fail(
              new Error(
                `Signaling handshake negotiated unsupported version ${kx.negotiatedVersion}`,
              ),
            );
            return;
          }
          cipher = kx.cipher;
          signalingKxVersion = kx.negotiatedVersion;

          // Reply with client KeyExchange
          ws.send(encodeRendezvousMessage(kx.reply));

          if (attemptWebRtc) {
            void startWebRtcAttempt();
          } else {
            sendRelayFallback();
          }
          return;
        }

        // Step 2: Ignore 0-1 byte heartbeat frames without advancing recvSeq
        if (raw.byteLength <= 1) {
          return;
        }
        const plain = cipher.decryptFrame(raw);
        const msg = decodeRendezvousMessage(plain);

        if (msg.type === "punch_hole_response" && webrtcActive && !relayRequested) {
          const phr = msg.value;
          if (phr.pk.byteLength > 0) {
            const verifiedIdPk = verifyIdPk(phr.pk, serverPk);
            if (verifiedIdPk.id !== params.targetPeerId) {
              fail(
                new Error(
                  `Signaling peer ID mismatch: expected '${params.targetPeerId}', got '${verifiedIdPk.id}'`,
                ),
              );
              return;
            }
            if (!bytesEqual(verifiedIdPk.pk, expectedTargetPk)) {
              fail(new Error("Signaling host public key does not match HTTPS session anchor"));
              return;
            }
          }
          if (phr.webrtcSdpAnswer.startsWith("webrtc://")) {
            webrtcBridge?.applyAnswer(phr.webrtcSdpAnswer);
            return;
          }
          // Host did not return a WebRTC answer (e.g. RustDesk 1.4.x or WebRTC refused) -> seamless relay fallback!
          sendRelayFallback(phr.otherFailure || "Remote host did not offer WebRTC answer");
          return;
        }

        if (msg.type === "ice_candidate" && webrtcActive && !relayRequested) {
          if (msg.value.candidate) {
            webrtcBridge?.addRemoteIce(msg.value.candidate);
          }
          return;
        }

        if (msg.type !== "relay_response") {
          return;
        }
        const rr = msg.value;
        if (rr.refuseReason) {
          fail(new Error(rr.refuseReason));
          return;
        }
        // Fail-closed server-signed IdPk check whenever the `Pk` oneof branch is present (#03):
        // an explicit empty `pk` MUST fail verification rather than silently falling back.
        if (rr.pk !== undefined) {
          const verifiedIdPk = verifyIdPk(rr.pk, serverPk);
          if (verifiedIdPk.id !== params.targetPeerId) {
            fail(
              new Error(
                `Signaling peer ID mismatch: expected '${params.targetPeerId}', got '${verifiedIdPk.id}'`,
              ),
            );
            return;
          }
          if (!bytesEqual(verifiedIdPk.pk, expectedTargetPk)) {
            fail(new Error("Signaling host public key does not match HTTPS session anchor"));
            return;
          }
        }
        succeed({
          mode: "relay",
          relayUuid: rr.uuid || relayUuid,
          hostVersion: rr.version || null,
          signalingKxVersion,
          fallbackReason,
        });
      } catch (err) {
        fail(err instanceof Error ? err : new Error(String(err)));
      }
    };
  });
}
