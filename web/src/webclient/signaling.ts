/**
 * Leg A WebSocket signaling client (`/ws/id?ticket=...`):
 * - Completes mandatory `KeyExchange v1` against `server_public_key`
 * - Sends desktop `RequestRelay { conn_type: 0, secure: true }`
 * - Validates `RelayResponse` (both server-signed `Pk(IdPk)` branch and HTTPS-anchored empty
 *   union branch) strictly against `target_peer_id` + `target_public_key` (fail-closed, P2-06).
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
  relayUuid: string;
  hostVersion: string | null;
  signalingKxVersion: number;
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
  createWebSocket?: WebSocketFactory;
  generateUuid?: () => string;
}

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

export async function performWebClientSignaling(
  params: SignalingParams,
  signal?: AbortSignal,
): Promise<SignalingResult> {
  const serverPk = decodeBase64(params.serverPublicKey);
  const expectedTargetPk = decodeBase64(params.targetPublicKey);
  const relayUuid = (params.generateUuid ?? defaultGenerateUuid)();
  const timeoutMs = params.timeoutMs ?? 15_000;
  const createWs = params.createWebSocket ?? defaultWebSocketFactory;
  const url = buildWsUrl(params.wsBaseUrl, params.wsSignalPath, params.wsSignalTicket);

  return new Promise<SignalingResult>((resolve, reject) => {
    if (signal?.aborted) {
      reject(new Error("Signaling aborted"));
      return;
    }

    const ws = createWs(url);
    ws.binaryType = "arraybuffer";

    let cipher: StreamCipher | null = null;
    let signalingKxVersion = 0;
    let settled = false;

    const cleanup = () => {
      if (timer !== null) {
        clearTimeout(timer);
        timer = null;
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
      cleanup();
      reject(err);
    };

    const succeed = (res: SignalingResult) => {
      if (settled) return;
      settled = true;
      cleanup();
      resolve(res);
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

          // Reply with client KeyExchange, then immediately send encrypted RequestRelay
          ws.send(encodeRendezvousMessage(kx.reply));
          const reqRelay = encodeRendezvousMessage({
            type: "request_relay",
            value: {
              id: params.targetPeerId,
              uuid: relayUuid,
              secure: true,
              connType: ConnType.DEFAULT_CONN,
              token: params.relayAuthToken,
            },
          });
          ws.send(cipher.encryptFrame(reqRelay));
          return;
        }

        // Step 2: Ignore 0-1 byte heartbeat frames without advancing recvSeq
        if (raw.byteLength <= 1) {
          return;
        }
        const plain = cipher.decryptFrame(raw);
        const msg = decodeRendezvousMessage(plain);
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
          relayUuid,
          hostVersion: rr.version || null,
          signalingKxVersion,
        });
      } catch (err) {
        fail(err instanceof Error ? err : new Error(String(err)));
      }
    };
  });
}
