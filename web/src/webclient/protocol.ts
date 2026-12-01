/**
 * Typed RPC contract between main-thread `WebClientView` and `session.worker.ts`.
 */

import type { KeyEventMsg, MouseEventMsg, SwitchDisplay } from "./proto";

export type SessionPhase =
  | "idle"
  | "connecting_signal"
  | "connecting_relay"
  | "handshaking_peer"
  | "awaiting_password"
  | "awaiting_approval"
  | "connected"
  | "disconnected"
  | "error";

export interface WebClientBootstrapParams {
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
}

export interface RemotePermissions {
  keyboard: boolean;
  clipboard: boolean;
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
  | { type: "disconnect" };

export type WorkerToMainMessage =
  | { type: "phase"; phase: SessionPhase; detail?: string }
  | { type: "peer_info"; peerInfo: RemotePeerSummary }
  | { type: "display_switched"; display: SwitchDisplay }
  | { type: "permissions"; permissions: RemotePermissions }
  | { type: "clipboard_text"; text: string }
  | { type: "cursor_data"; cursor: CursorShapePayload }
  | { type: "cursor_position"; x: number; y: number }
  | { type: "cursor_id"; id: string }
  | { type: "telemetry"; telemetry: SessionTelemetry }
  | { type: "password_error"; message: string }
  | { type: "error"; message: string }
  | { type: "disconnected"; reason: string };
