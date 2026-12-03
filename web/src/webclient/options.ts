/**
 * Persistent user preferences & RustDesk session options for the browser Web Client.
 *
 * Strictly confined to the lazy-loaded `web/src/webclient/` tree.
 */

import type { ScaleMode } from "./input";
import type { KeyboardInputMode } from "./keymap";
import { ImageQuality, PreferCodec, type VideoCodecKind } from "./proto";

export const WEBCLIENT_PREFS_STORAGE_KEY = "cinderdesk.webclient.prefs.v1";

export type ImageQualityPreset = "low" | "balanced" | "best";
export type CustomFpsPreset = 0 | 30 | 60;
export type CodecPreference = "auto" | VideoCodecKind;
export type WheelSpeedPreset = 0.5 | 1 | 1.5 | 2;
export type ConnectionTransportMode = "auto" | "relay";

export interface WebClientPreferences {
  invertWheel: boolean;
  wheelSpeed: WheelSpeedPreset;
  swapCtrlMeta: boolean;
  keyboardMode: KeyboardInputMode;
  transportMode: ConnectionTransportMode;
  scaleMode: ScaleMode;
  imageQuality: ImageQualityPreset;
  customFps: CustomFpsPreset;
  preferCodec: CodecPreference;
  showRemoteCursor: boolean;
  clipboardSync: boolean;
  lockAfterSessionEnd: boolean;
}

/**
 * Options transmitted to the remote RustDesk host (either inside `LoginRequest.option`
 * or mid-session via `Misc::Option`).
 *
 * Note: `blockInput` and `privacyMode` are intentionally session-scoped only (never persisted
 * to `localStorage`) so reconnecting never silently locks out a remote user or blanks their screen.
 */
export interface WebClientRemoteOptions {
  imageQuality: ImageQualityPreset;
  customFps: CustomFpsPreset;
  preferCodec: CodecPreference;
  showRemoteCursor: boolean;
  clipboardSync: boolean;
  lockAfterSessionEnd: boolean;
  blockInput: boolean;
  privacyMode: boolean;
}

export const DEFAULT_WEBCLIENT_PREFERENCES: WebClientPreferences = {
  invertWheel: false,
  wheelSpeed: 1,
  swapCtrlMeta: false,
  keyboardMode: "map",
  transportMode: "auto",
  scaleMode: "fit",
  imageQuality: "balanced",
  customFps: 0,
  preferCodec: "auto",
  showRemoteCursor: true,
  clipboardSync: true,
  lockAfterSessionEnd: false,
};

const VALID_WHEEL_SPEEDS: readonly WheelSpeedPreset[] = [0.5, 1, 1.5, 2];
const VALID_FPS: readonly CustomFpsPreset[] = [0, 30, 60];
const VALID_QUALITIES: readonly ImageQualityPreset[] = ["low", "balanced", "best"];
const VALID_CODECS: readonly CodecPreference[] = ["auto", "vp9", "h264", "av1", "vp8", "h265"];
const VALID_SCALES: readonly ScaleMode[] = ["fit", "actual"];
const VALID_KEYBOARD_MODES: readonly KeyboardInputMode[] = ["map", "legacy"];
const VALID_TRANSPORT_MODES: readonly ConnectionTransportMode[] = ["auto", "relay"];

export function imageQualityPresetToProto(preset: ImageQualityPreset): number {
  switch (preset) {
    case "low":
      return ImageQuality.Low;
    case "best":
      return ImageQuality.Best;
    case "balanced":
    default:
      return ImageQuality.Balanced;
  }
}

export function codecPreferenceToProto(pref: CodecPreference): number {
  switch (pref) {
    case "vp9":
      return PreferCodec.VP9;
    case "h264":
      return PreferCodec.H264;
    case "h265":
      return PreferCodec.H265;
    case "vp8":
      return PreferCodec.VP8;
    case "av1":
      return PreferCodec.AV1;
    case "auto":
    default:
      return PreferCodec.Auto;
  }
}

export function sanitizeWebClientPreferences(raw: unknown): WebClientPreferences {
  if (!raw || typeof raw !== "object") {
    return { ...DEFAULT_WEBCLIENT_PREFERENCES };
  }
  const obj = raw as Record<string, unknown>;
  const invertWheel =
    typeof obj.invertWheel === "boolean"
      ? obj.invertWheel
      : DEFAULT_WEBCLIENT_PREFERENCES.invertWheel;
  const wheelSpeed = VALID_WHEEL_SPEEDS.includes(obj.wheelSpeed as WheelSpeedPreset)
    ? (obj.wheelSpeed as WheelSpeedPreset)
    : DEFAULT_WEBCLIENT_PREFERENCES.wheelSpeed;
  const swapCtrlMeta =
    typeof obj.swapCtrlMeta === "boolean"
      ? obj.swapCtrlMeta
      : DEFAULT_WEBCLIENT_PREFERENCES.swapCtrlMeta;
  const keyboardMode = VALID_KEYBOARD_MODES.includes(obj.keyboardMode as KeyboardInputMode)
    ? (obj.keyboardMode as KeyboardInputMode)
    : DEFAULT_WEBCLIENT_PREFERENCES.keyboardMode;
  const transportMode = VALID_TRANSPORT_MODES.includes(
    obj.transportMode as ConnectionTransportMode,
  )
    ? (obj.transportMode as ConnectionTransportMode)
    : DEFAULT_WEBCLIENT_PREFERENCES.transportMode;
  const scaleMode = VALID_SCALES.includes(obj.scaleMode as ScaleMode)
    ? (obj.scaleMode as ScaleMode)
    : DEFAULT_WEBCLIENT_PREFERENCES.scaleMode;
  const imageQuality = VALID_QUALITIES.includes(obj.imageQuality as ImageQualityPreset)
    ? (obj.imageQuality as ImageQualityPreset)
    : DEFAULT_WEBCLIENT_PREFERENCES.imageQuality;
  const customFps = VALID_FPS.includes(obj.customFps as CustomFpsPreset)
    ? (obj.customFps as CustomFpsPreset)
    : DEFAULT_WEBCLIENT_PREFERENCES.customFps;
  const preferCodec = VALID_CODECS.includes(obj.preferCodec as CodecPreference)
    ? (obj.preferCodec as CodecPreference)
    : DEFAULT_WEBCLIENT_PREFERENCES.preferCodec;
  const showRemoteCursor =
    typeof obj.showRemoteCursor === "boolean"
      ? obj.showRemoteCursor
      : DEFAULT_WEBCLIENT_PREFERENCES.showRemoteCursor;
  const clipboardSync =
    typeof obj.clipboardSync === "boolean"
      ? obj.clipboardSync
      : DEFAULT_WEBCLIENT_PREFERENCES.clipboardSync;
  const lockAfterSessionEnd =
    typeof obj.lockAfterSessionEnd === "boolean"
      ? obj.lockAfterSessionEnd
      : DEFAULT_WEBCLIENT_PREFERENCES.lockAfterSessionEnd;

  return {
    invertWheel,
    wheelSpeed,
    swapCtrlMeta,
    keyboardMode,
    transportMode,
    scaleMode,
    imageQuality,
    customFps,
    preferCodec,
    showRemoteCursor,
    clipboardSync,
    lockAfterSessionEnd,
  };
}

export function loadWebClientPreferences(): WebClientPreferences {
  try {
    if (typeof window === "undefined" || !window.localStorage) {
      return { ...DEFAULT_WEBCLIENT_PREFERENCES };
    }
    const raw = window.localStorage.getItem(WEBCLIENT_PREFS_STORAGE_KEY);
    if (!raw) return { ...DEFAULT_WEBCLIENT_PREFERENCES };
    return sanitizeWebClientPreferences(JSON.parse(raw));
  } catch {
    return { ...DEFAULT_WEBCLIENT_PREFERENCES };
  }
}

export function saveWebClientPreferences(prefs: WebClientPreferences): void {
  try {
    if (typeof window === "undefined" || !window.localStorage) return;
    window.localStorage.setItem(WEBCLIENT_PREFS_STORAGE_KEY, JSON.stringify(prefs));
  } catch {
    // Ignore restricted/full storage gracefully
  }
}

export function toInitialRemoteOptions(prefs: WebClientPreferences): WebClientRemoteOptions {
  return {
    imageQuality: prefs.imageQuality,
    customFps: prefs.customFps,
    preferCodec: prefs.preferCodec,
    showRemoteCursor: prefs.showRemoteCursor,
    clipboardSync: prefs.clipboardSync,
    lockAfterSessionEnd: prefs.lockAfterSessionEnd,
    blockInput: false,
    privacyMode: false,
  };
}
