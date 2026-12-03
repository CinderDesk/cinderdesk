/**
 * Typed RPC contract between main-thread `WebClientView` and `session.worker.ts`.
 */

import type { WebClientRemoteOptions } from "./options";
import type { KeyEventMsg, MouseEventMsg, SwitchDisplay, VideoCodecKind } from "./proto";
import type { IceCandidateKind } from "./webrtcTransport";

export type TransportKind = "webrtc" | "relay";

export type SessionPhase =
  | "idle"
  | "connecting_signal"
  | "connecting_webrtc"
  | "connecting_relay"
  | "handshaking_peer"
  | "awaiting_password"
  | "awaiting_approval"
  | "connected"
  | "disconnected"
  | "error";

export interface WebClientBootstrapParams {
  sessionCorrelationId?: string;
  wsBaseUrl: string;
  wsSignalPath: string;
  wsRelayPath: string;
  wsSignalTicket: string;
  wsRelayTicket: string;
  relayAuthToken: string;
  serverPublicKey: string;
  targetPeerId: string;
  targetPublicKey: string;
  myName: string;
  webrtcEnabled?: boolean;
  iceServers?: RTCIceServer[];
  transportMode?: "auto" | "relay";
  savedPassword?: string | null;
  initialOptions?: Partial<WebClientRemoteOptions>;
}

export interface RemoteDisplay {
  index: number;
  x: number;
  y: number;
  width: number;
  height: number;
  name: string;
  online: boolean;
  cursorEmbedded: boolean;
  scale: number;
}

export interface RemotePeerSummary {
  username: string;
  hostname: string;
  platform: string;
  version: string;
  displays: RemoteDisplay[];
  currentDisplay: number;
  sasEnabled: boolean;
  privacyModeSupported?: boolean;
}

export interface RemotePermissions {
  keyboard: boolean;
  clipboard: boolean;
  blockInput?: boolean;
  privacyMode?: boolean;
}

export interface SessionTelemetry {
  codec: string;
  width: number;
  height: number;
  fps: number;
  rttMs: number | null;
  kbps: number;
  decodeQueueSize: number;
  signalingKxVersion: number | null;
  peerKxVersion: number | null;
  hostVersion: string | null;
  transport: TransportKind;
  iceCandidateType: IceCandidateKind | null;
}

export interface CursorShapePayload {
  id: string;
  hotx: number;
  hoty: number;
  width: number;
  height: number;
  colors: Uint8Array;
}

export type MainToWorkerMessage =
  | { type: "start"; params: WebClientBootstrapParams; canvas: OffscreenCanvas }
  | { type: "submit_password"; password: string; manualApproval: boolean }
  | { type: "mouse_event"; event: MouseEventMsg }
  | { type: "key_event"; event: KeyEventMsg }
  | { type: "clipboard_text"; text: string }
  | { type: "switch_display"; display: number }
  | { type: "refresh_video" }
  | { type: "set_view_only"; viewOnly: boolean }
  | { type: "update_options"; options: Partial<WebClientRemoteOptions> }
  | { type: "disconnect" }
  // Main-thread WebRTC transport bridge -> Worker (`v1.1.0`)
  | { type: "webrtc_offer_ready"; offerEndpoint: string; sessionKey: string }
  | { type: "webrtc_offer_failed"; reason: string }
  | { type: "webrtc_local_ice"; candidate: string; sessionKey: string }
  | { type: "webrtc_open"; remoteDtlsFingerprint: string }
  | { type: "webrtc_failed"; reason: string }
  | { type: "webrtc_closed"; reason: string }
  | { type: "webrtc_rx_frame"; frame: ArrayBuffer }
  | { type: "webrtc_stats"; candidateType: IceCandidateKind | null; rttMs: number | null };

export type WorkerToMainMessage =
  | { type: "phase"; phase: SessionPhase; detail?: string }
  | {
      type: "transport";
      transport: TransportKind;
      iceCandidateType: IceCandidateKind | null;
      fallbackReason?: string;
    }
  | { type: "capabilities"; supportedCodecs: VideoCodecKind[] }
  | { type: "peer_info"; peerInfo: RemotePeerSummary }
  | { type: "display_switched"; display: SwitchDisplay }
  | { type: "permissions"; permissions: RemotePermissions }
  | {
      type: "option_feedback";
      kind: "block_input" | "privacy_mode";
      active: boolean;
      message: string;
      isError: boolean;
    }
  | { type: "clipboard_text"; text: string }
  | { type: "cursor_data"; cursor: CursorShapePayload }
  | { type: "cursor_position"; x: number; y: number }
  | { type: "cursor_id"; id: string }
  | { type: "telemetry"; telemetry: SessionTelemetry }
  | { type: "password_error"; message: string; savedPasswordInvalid?: boolean }
  | { type: "error"; message: string }
  | { type: "disconnected"; reason: string }
  // Worker -> Main-thread WebRTC transport bridge (`v1.1.0`)
  | { type: "webrtc_create_offer"; iceServers: RTCIceServer[] }
  | { type: "webrtc_set_answer"; answerEndpoint: string }
  | { type: "webrtc_add_ice"; candidate: string }
  | { type: "webrtc_tx_frame"; frame: ArrayBuffer }
  | { type: "webrtc_close" };
