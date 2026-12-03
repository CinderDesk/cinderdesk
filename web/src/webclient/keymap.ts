/**
 * Physical DOM `KeyboardEvent.code` -> target-platform hardware keycode tables for RustDesk
 * `KeyboardMode.Map` (`src/server/input_service.rs::map_keyboard_mode`).
 *
 * Sending physical hardware keycodes instead of Unicode `Legacy` characters allows the remote
 * OS's own Input Method Editor (macOS / Windows / Linux IMEs) to receive real key presses and
 * compose/switch input sources normally.
 *
 * Strictly confined to the lazy-loaded `web/src/webclient/` subtree.
 */

export type TargetKeyPlatform = "macos" | "windows" | "linux";
export type KeyboardInputMode = "map" | "legacy";

export function normalizeTargetPlatform(platform?: string | null): TargetKeyPlatform {
  const lower = (platform ?? "").toLowerCase();
  if (lower.includes("mac") || lower.includes("darwin") || lower.includes("osx")) {
    return "macos";
  }
  if (lower.includes("win")) {
    return "windows";
  }
  return "linux";
}

const MODIFIER_DOM_CODES = new Set<string>([
  "ShiftLeft",
  "ShiftRight",
  "ControlLeft",
  "ControlRight",
  "AltLeft",
  "AltRight",
  "MetaLeft",
  "MetaRight",
]);

/**
 * macOS Carbon HIToolbox `kVK_*` virtual keycodes (`rdev::RawKey::MacVirtualKeycode`).
 */
const DOM_CODE_TO_MAC_KEYCODE: Record<string, number> = {
  // Letters (ANSI layout physical positions)
  KeyA: 0x00,
  KeyS: 0x01,
  KeyD: 0x02,
  KeyF: 0x03,
  KeyH: 0x04,
  KeyG: 0x05,
  KeyZ: 0x06,
  KeyX: 0x07,
  KeyC: 0x08,
  KeyV: 0x09,
  IntlBackslash: 0x0a,
  KeyB: 0x0b,
  KeyQ: 0x0c,
  KeyW: 0x0d,
  KeyE: 0x0e,
  KeyR: 0x0f,
  KeyY: 0x10,
  KeyT: 0x11,
  Digit1: 0x12,
  Digit2: 0x13,
  Digit3: 0x14,
  Digit4: 0x15,
  Digit6: 0x16,
  Digit5: 0x17,
  Equal: 0x18,
  Digit9: 0x19,
  Digit7: 0x1a,
  Minus: 0x1b,
  Digit8: 0x1c,
  Digit0: 0x1d,
  BracketRight: 0x1e,
  KeyO: 0x1f,
  KeyU: 0x20,
  BracketLeft: 0x21,
  KeyI: 0x22,
  KeyP: 0x23,
  Enter: 0x24,
  KeyL: 0x25,
  KeyJ: 0x26,
  Quote: 0x27,
  KeyK: 0x28,
  Semicolon: 0x29,
  Backslash: 0x2a,
  Comma: 0x2b,
  Slash: 0x2c,
  KeyN: 0x2d,
  KeyM: 0x2e,
  Period: 0x2f,
  Tab: 0x30,
  Space: 0x31,
  Backquote: 0x32,
  Backspace: 0x33,
  Escape: 0x35,
  MetaRight: 0x36,
  MetaLeft: 0x37,
  ShiftLeft: 0x38,
  CapsLock: 0x39,
  AltLeft: 0x3a,
  ControlLeft: 0x3b,
  ShiftRight: 0x3c,
  AltRight: 0x3d,
  ControlRight: 0x3e,
  // Numpad
  NumpadDecimal: 0x41,
  NumpadMultiply: 0x43,
  NumpadAdd: 0x45,
  NumLock: 0x47,
  NumpadDivide: 0x4b,
  NumpadEnter: 0x4c,
  NumpadSubtract: 0x4e,
  NumpadEqual: 0x51,
  Numpad0: 0x52,
  Numpad1: 0x53,
  Numpad2: 0x54,
  Numpad3: 0x55,
  Numpad4: 0x56,
  Numpad5: 0x57,
  Numpad6: 0x58,
  Numpad7: 0x59,
  Numpad8: 0x5b,
  Numpad9: 0x5c,
  // Function & navigation keys
  F5: 0x60,
  F6: 0x61,
  F7: 0x62,
  F3: 0x63,
  F8: 0x64,
  F9: 0x65,
  F11: 0x67,
  F10: 0x6d,
  F12: 0x6f,
  Insert: 0x72,
  Home: 0x73,
  PageUp: 0x74,
  Delete: 0x75,
  F4: 0x76,
  End: 0x77,
  F2: 0x78,
  PageDown: 0x79,
  F1: 0x7a,
  ArrowLeft: 0x7b,
  ArrowRight: 0x7c,
  ArrowDown: 0x7d,
  ArrowUp: 0x7e,
};

/**
 * Windows AT Set 1 scan codes matching `rustdesk-org/rdev` (`rdev::RawKey::ScanCode`),
 * where extended keys use the `0xE000` prefix.
 */
const DOM_CODE_TO_WIN_SCANCODE: Record<string, number> = {
  Escape: 0x01,
  Digit1: 0x02,
  Digit2: 0x03,
  Digit3: 0x04,
  Digit4: 0x05,
  Digit5: 0x06,
  Digit6: 0x07,
  Digit7: 0x08,
  Digit8: 0x09,
  Digit9: 0x0a,
  Digit0: 0x0b,
  Minus: 0x0c,
  Equal: 0x0d,
  Backspace: 0x0e,
  Tab: 0x0f,
  KeyQ: 0x10,
  KeyW: 0x11,
  KeyE: 0x12,
  KeyR: 0x13,
  KeyT: 0x14,
  KeyY: 0x15,
  KeyU: 0x16,
  KeyI: 0x17,
  KeyO: 0x18,
  KeyP: 0x19,
  BracketLeft: 0x1a,
  BracketRight: 0x1b,
  Enter: 0x1c,
  ControlLeft: 0x1d,
  KeyA: 0x1e,
  KeyS: 0x1f,
  KeyD: 0x20,
  KeyF: 0x21,
  KeyG: 0x22,
  KeyH: 0x23,
  KeyJ: 0x24,
  KeyK: 0x25,
  KeyL: 0x26,
  Semicolon: 0x27,
  Quote: 0x28,
  Backquote: 0x29,
  ShiftLeft: 0x2a,
  Backslash: 0x2b,
  KeyZ: 0x2c,
  KeyX: 0x2d,
  KeyC: 0x2e,
  KeyV: 0x2f,
  KeyB: 0x30,
  KeyN: 0x31,
  KeyM: 0x32,
  Comma: 0x33,
  Period: 0x34,
  Slash: 0x35,
  ShiftRight: 0x36,
  NumpadMultiply: 0x37,
  AltLeft: 0x38,
  Space: 0x39,
  CapsLock: 0x3a,
  F1: 0x3b,
  F2: 0x3c,
  F3: 0x3d,
  F4: 0x3e,
  F5: 0x3f,
  F6: 0x40,
  F7: 0x41,
  F8: 0x42,
  F9: 0x43,
  F10: 0x44,
  NumLock: 0x45,
  ScrollLock: 0x46,
  Numpad7: 0x47,
  Numpad8: 0x48,
  Numpad9: 0x49,
  NumpadSubtract: 0x4a,
  Numpad4: 0x4b,
  Numpad5: 0x4c,
  Numpad6: 0x4d,
  NumpadAdd: 0x4e,
  Numpad1: 0x4f,
  Numpad2: 0x50,
  Numpad3: 0x51,
  Numpad0: 0x52,
  NumpadDecimal: 0x53,
  IntlBackslash: 0x56,
  F11: 0x57,
  F12: 0x58,
  NumpadEqual: 0x59,
  // Extended keys (`0xE000 | scancode`)
  NumpadEnter: 0xe01c,
  ControlRight: 0xe01d,
  NumpadDivide: 0xe035,
  PrintScreen: 0xe037,
  AltRight: 0xe038,
  Home: 0xe047,
  ArrowUp: 0xe048,
  PageUp: 0xe049,
  ArrowLeft: 0xe04b,
  ArrowRight: 0xe04d,
  End: 0xe04f,
  ArrowDown: 0xe050,
  PageDown: 0xe051,
  Insert: 0xe052,
  Delete: 0xe053,
  MetaLeft: 0xe05b,
  MetaRight: 0xe05c,
  ContextMenu: 0xe05d,
};

/**
 * Linux Xorg keycodes (`evdev + 8`, matching `rdev::RawKey::LinuxXorgKeycode` & RustDesk Wayland).
 */
const DOM_CODE_TO_LINUX_XORG_KEYCODE: Record<string, number> = {
  Escape: 9,
  Digit1: 10,
  Digit2: 11,
  Digit3: 12,
  Digit4: 13,
  Digit5: 14,
  Digit6: 15,
  Digit7: 16,
  Digit8: 17,
  Digit9: 18,
  Digit0: 19,
  Minus: 20,
  Equal: 21,
  Backspace: 22,
  Tab: 23,
  KeyQ: 24,
  KeyW: 25,
  KeyE: 26,
  KeyR: 27,
  KeyT: 28,
  KeyY: 29,
  KeyU: 30,
  KeyI: 31,
  KeyO: 32,
  KeyP: 33,
  BracketLeft: 34,
  BracketRight: 35,
  Enter: 36,
  ControlLeft: 37,
  KeyA: 38,
  KeyS: 39,
  KeyD: 40,
  KeyF: 41,
  KeyG: 42,
  KeyH: 43,
  KeyJ: 44,
  KeyK: 45,
  KeyL: 46,
  Semicolon: 47,
  Quote: 48,
  Backquote: 49,
  ShiftLeft: 50,
  Backslash: 51,
  KeyZ: 52,
  KeyX: 53,
  KeyC: 54,
  KeyV: 55,
  KeyB: 56,
  KeyN: 57,
  KeyM: 58,
  Comma: 59,
  Period: 60,
  Slash: 61,
  ShiftRight: 62,
  NumpadMultiply: 63,
  AltLeft: 64,
  Space: 65,
  CapsLock: 66,
  F1: 67,
  F2: 68,
  F3: 69,
  F4: 70,
  F5: 71,
  F6: 72,
  F7: 73,
  F8: 74,
  F9: 75,
  F10: 76,
  NumLock: 77,
  ScrollLock: 78,
  Numpad7: 79,
  Numpad8: 80,
  Numpad9: 81,
  NumpadSubtract: 82,
  Numpad4: 83,
  Numpad5: 84,
  Numpad6: 85,
  NumpadAdd: 86,
  Numpad1: 87,
  Numpad2: 88,
  Numpad3: 89,
  Numpad0: 90,
  NumpadDecimal: 91,
  IntlBackslash: 94,
  F11: 95,
  F12: 96,
  NumpadEnter: 104,
  ControlRight: 105,
  NumpadDivide: 106,
  PrintScreen: 107,
  AltRight: 108,
  Home: 110,
  ArrowUp: 111,
  PageUp: 112,
  ArrowLeft: 113,
  ArrowRight: 114,
  End: 115,
  ArrowDown: 116,
  PageDown: 117,
  Insert: 118,
  Delete: 119,
  NumpadEqual: 125,
  Pause: 127,
  MetaLeft: 133,
  MetaRight: 134,
  ContextMenu: 135,
};

function applyCtrlMetaSwapToCode(code: string, swapCtrlMeta: boolean): string {
  if (!swapCtrlMeta) return code;
  switch (code) {
    case "ControlLeft":
      return "MetaLeft";
    case "MetaLeft":
      return "ControlLeft";
    case "ControlRight":
      return "MetaRight";
    case "MetaRight":
      return "ControlRight";
    default:
      return code;
  }
}

export function mapDomCodeToPlatformKeycode(
  code: string | undefined,
  platform: TargetKeyPlatform,
  swapCtrlMeta = false,
): { keycode: number; isModifier: boolean } | null {
  if (!code) return null;
  const effectiveCode = applyCtrlMetaSwapToCode(code, swapCtrlMeta);
  const table =
    platform === "macos"
      ? DOM_CODE_TO_MAC_KEYCODE
      : platform === "windows"
        ? DOM_CODE_TO_WIN_SCANCODE
        : DOM_CODE_TO_LINUX_XORG_KEYCODE;
  const keycode = table[effectiveCode];
  if (keycode === undefined) return null;
  return {
    keycode,
    isModifier: MODIFIER_DOM_CODES.has(effectiveCode),
  };
}
