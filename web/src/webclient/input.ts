/**
 * Mouse coordinate mapping, official RustDesk `Legacy` keyboard/IME mapping (#02), rAF move
 * batching, pre-click cursor positioning (#06), and complete pressed-state tracking/release
 * for the browser Web Client (P3-4 / P2-08).
 */

import {
  ControlKey,
  KeyboardMode,
  type KeyEventMsg,
  type MouseEventMsg,
} from "./proto";
import {
  type KeyboardInputMode,
  type TargetKeyPlatform,
  mapDomCodeToPlatformKeycode,
} from "./keymap";
import type { RemoteDisplay } from "./protocol";

// Official RustDesk `MouseEvent.mask` constants: `mask = (button << 3) | eventType`
export const MOUSE_TYPE_MOVE = 0;
export const MOUSE_TYPE_DOWN = 1;
export const MOUSE_TYPE_UP = 2;
export const MOUSE_TYPE_WHEEL = 3;

export const MOUSE_BTN_LEFT = 1;
export const MOUSE_BTN_RIGHT = 2;
export const MOUSE_BTN_MIDDLE = 4;

export type ScaleMode = "fit" | "actual";

export interface RectLike {
  left: number;
  top: number;
  width: number;
  height: number;
}

export function domButtonToRustDeskButton(domButton: number): number | null {
  switch (domButton) {
    case 0:
      return MOUSE_BTN_LEFT;
    case 1:
      return MOUSE_BTN_MIDDLE;
    case 2:
      return MOUSE_BTN_RIGHT;
    default:
      return null;
  }
}

export function makeMouseMask(button: number, eventType: number): number {
  return ((button & 0x07) << 3) | (eventType & 0x07);
}

/**
 * Computes the rendered video content box inside a canvas container rect for `"fit"` or `"actual"`.
 */
export function computeVideoContentRect(
  rect: RectLike,
  display: Pick<RemoteDisplay, "width" | "height">,
  scaleMode: ScaleMode,
): { left: number; top: number; width: number; height: number } | null {
  if (rect.width <= 0 || rect.height <= 0 || display.width <= 0 || display.height <= 0) {
    return null;
  }

  let contentLeft = rect.left;
  let contentTop = rect.top;
  let contentWidth = rect.width;
  let contentHeight = rect.height;

  if (scaleMode === "fit") {
    const containerAspect = rect.width / rect.height;
    const videoAspect = display.width / display.height;
    if (containerAspect > videoAspect) {
      contentHeight = rect.height;
      contentWidth = rect.height * videoAspect;
      contentLeft = rect.left + (rect.width - contentWidth) / 2;
    } else if (containerAspect < videoAspect) {
      contentWidth = rect.width;
      contentHeight = rect.width / videoAspect;
      contentTop = rect.top + (rect.height - contentHeight) / 2;
    }
  }

  return { left: contentLeft, top: contentTop, width: contentWidth, height: contentHeight };
}

/**
 * Maps a DOM pointer position inside a canvas bounding box into exact remote display coordinates,
 * accounting for active display offset `(display.x, display.y)` and `"fit"` aspect letterboxing.
 */
export function mapClientPointToDisplay(
  clientX: number,
  clientY: number,
  rect: RectLike,
  display: Pick<RemoteDisplay, "x" | "y" | "width" | "height">,
  scaleMode: ScaleMode,
): { x: number; y: number } | null {
  const box = computeVideoContentRect(rect, display, scaleMode);
  if (!box) return null;

  const normX = Math.min(1, Math.max(0, (clientX - box.left) / box.width));
  const normY = Math.min(1, Math.max(0, (clientY - box.top) / box.height));

  const relX = Math.min(display.width - 1, Math.max(0, Math.round(normX * (display.width - 1))));
  const relY = Math.min(display.height - 1, Math.max(0, Math.round(normY * (display.height - 1))));

  return {
    x: display.x + relX,
    y: display.y + relY,
  };
}

/**
 * Inverse mapping: converts remote display coordinates (for separate cursor overlay, #12) into
 * CSS pixel offsets relative to the canvas element's top-left corner.
 */
export function mapDisplayPointToCanvasCss(
  remoteX: number,
  remoteY: number,
  rect: RectLike,
  display: Pick<RemoteDisplay, "x" | "y" | "width" | "height">,
  scaleMode: ScaleMode,
): { x: number; y: number; scaleX: number; scaleY: number } | null {
  const box = computeVideoContentRect(
    { left: 0, top: 0, width: rect.width, height: rect.height },
    display,
    scaleMode,
  );
  if (!box) return null;
  const scaleX = box.width / display.width;
  const scaleY = box.height / display.height;
  return {
    x: box.left + (remoteX - display.x) * scaleX,
    y: box.top + (remoteY - display.y) * scaleY,
    scaleX,
    scaleY,
  };
}

const CODE_TO_CONTROL_KEY: Record<string, number> = {
  AltLeft: ControlKey.Alt,
  AltRight: ControlKey.RAlt,
  Backspace: ControlKey.Backspace,
  CapsLock: ControlKey.CapsLock,
  ControlLeft: ControlKey.Control,
  ControlRight: ControlKey.RControl,
  Delete: ControlKey.Delete,
  ArrowDown: ControlKey.DownArrow,
  End: ControlKey.End,
  Escape: ControlKey.Escape,
  F1: ControlKey.F1,
  F2: ControlKey.F2,
  F3: ControlKey.F3,
  F4: ControlKey.F4,
  F5: ControlKey.F5,
  F6: ControlKey.F6,
  F7: ControlKey.F7,
  F8: ControlKey.F8,
  F9: ControlKey.F9,
  F10: ControlKey.F10,
  F11: ControlKey.F11,
  F12: ControlKey.F12,
  Home: ControlKey.Home,
  ArrowLeft: ControlKey.LeftArrow,
  MetaLeft: ControlKey.Meta,
  MetaRight: ControlKey.RWin,
  PageDown: ControlKey.PageDown,
  PageUp: ControlKey.PageUp,
  Enter: ControlKey.Return,
  ArrowRight: ControlKey.RightArrow,
  ShiftLeft: ControlKey.Shift,
  ShiftRight: ControlKey.RShift,
  Space: ControlKey.Space,
  Tab: ControlKey.Tab,
  ArrowUp: ControlKey.UpArrow,
  Insert: ControlKey.Insert,
  Pause: ControlKey.Pause,
  ScrollLock: ControlKey.Scroll,
  NumLock: ControlKey.NumLock,
  ContextMenu: ControlKey.Apps,
  Numpad0: ControlKey.Numpad0,
  Numpad1: ControlKey.Numpad1,
  Numpad2: ControlKey.Numpad2,
  Numpad3: ControlKey.Numpad3,
  Numpad4: ControlKey.Numpad4,
  Numpad5: ControlKey.Numpad5,
  Numpad6: ControlKey.Numpad6,
  Numpad7: ControlKey.Numpad7,
  Numpad8: ControlKey.Numpad8,
  Numpad9: ControlKey.Numpad9,
  NumpadMultiply: ControlKey.Multiply,
  NumpadAdd: ControlKey.Add,
  NumpadSubtract: ControlKey.Subtract,
  NumpadDecimal: ControlKey.Decimal,
  NumpadDivide: ControlKey.Divide,
  NumpadEqual: ControlKey.Equals,
  NumpadEnter: ControlKey.NumpadEnter,
};

const KEY_TO_CONTROL_KEY: Record<string, number> = {
  Alt: ControlKey.Alt,
  Backspace: ControlKey.Backspace,
  CapsLock: ControlKey.CapsLock,
  Control: ControlKey.Control,
  Delete: ControlKey.Delete,
  ArrowDown: ControlKey.DownArrow,
  End: ControlKey.End,
  Escape: ControlKey.Escape,
  F1: ControlKey.F1,
  F2: ControlKey.F2,
  F3: ControlKey.F3,
  F4: ControlKey.F4,
  F5: ControlKey.F5,
  F6: ControlKey.F6,
  F7: ControlKey.F7,
  F8: ControlKey.F8,
  F9: ControlKey.F9,
  F10: ControlKey.F10,
  F11: ControlKey.F11,
  F12: ControlKey.F12,
  Home: ControlKey.Home,
  ArrowLeft: ControlKey.LeftArrow,
  Meta: ControlKey.Meta,
  PageDown: ControlKey.PageDown,
  PageUp: ControlKey.PageUp,
  Enter: ControlKey.Return,
  ArrowRight: ControlKey.RightArrow,
  Shift: ControlKey.Shift,
  " ": ControlKey.Space,
  Tab: ControlKey.Tab,
  ArrowUp: ControlKey.UpArrow,
  Insert: ControlKey.Insert,
};

const MODIFIER_CONTROL_KEYS = new Set<number>([
  ControlKey.Alt,
  ControlKey.RAlt,
  ControlKey.Control,
  ControlKey.RControl,
  ControlKey.Shift,
  ControlKey.RShift,
  ControlKey.Meta,
  ControlKey.RWin,
]);

const META_CONTROL_KEYS = new Set<number>([ControlKey.Meta, ControlKey.RWin]);

const WHEEL_STEP_THRESHOLD_PX = 100;
const WHEEL_LINE_PX = 40;
const WHEEL_PAGE_PX = 400;
const MAX_WHEEL_TICKS_PER_EVENT = 5;

const ALTGR_MODIFIER_KEYS = [
  ControlKey.Control,
  ControlKey.RControl,
  ControlKey.Alt,
  ControlKey.RAlt,
] as const;

const NUMPAD_NAV_KEYS = new Set<string>([
  "ArrowDown",
  "ArrowUp",
  "ArrowLeft",
  "ArrowRight",
  "Home",
  "End",
  "PageUp",
  "PageDown",
  "Insert",
  "Delete",
]);

const ALTGR_PUNCTUATION_CODES = new Set<string>([
  "Minus",
  "Equal",
  "BracketLeft",
  "BracketRight",
  "Backslash",
  "Semicolon",
  "Quote",
  "Comma",
  "Period",
  "Slash",
  "Backquote",
  "IntlBackslash",
]);

const PHYSICAL_CODE_TO_ASCII: Record<string, number> = {
  Minus: 0x2d, // '-'
  Equal: 0x3d, // '='
  BracketLeft: 0x5b, // '['
  BracketRight: 0x5d, // ']'
  Backslash: 0x5c, // '\\'
  Semicolon: 0x3b, // ';'
  Quote: 0x27, // '\''
  Comma: 0x2c, // ','
  Period: 0x2e, // '.'
  Slash: 0x2f, // '/'
  Backquote: 0x60, // '`'
};

function physicalCodeToAsciiCharCode(code: string | undefined): number | null {
  if (!code) return null;
  if (code.length === 4 && code.startsWith("Key")) {
    const ch = code.charCodeAt(3);
    if (ch >= 0x41 && ch <= 0x5a) {
      return ch + 32; // 'a'..'z'
    }
  }
  if (code.length === 6 && code.startsWith("Digit")) {
    const ch = code.charCodeAt(5);
    if (ch >= 0x30 && ch <= 0x39) {
      return ch; // '0'..'9'
    }
  }
  return PHYSICAL_CODE_TO_ASCII[code] ?? null;
}

function isAltGrSymbolForCode(code: string, cp: number): boolean {
  if (code.startsWith("Key")) {
    const isAsciiLetter = (cp >= 0x41 && cp <= 0x5a) || (cp >= 0x61 && cp <= 0x7a);
    return !isAsciiLetter;
  }
  if (code.startsWith("Digit")) {
    const isAsciiDigit = cp >= 0x30 && cp <= 0x39;
    return !isAsciiDigit;
  }
  return ALTGR_PUNCTUATION_CODES.has(code);
}

export interface KeyboardEventLike {
  key: string;
  code: string;
  altKey?: boolean;
  ctrlKey?: boolean;
  shiftKey?: boolean;
  metaKey?: boolean;
  isComposing?: boolean;
  keyCode?: number;
  getModifierState?: (keyArg: string) => boolean;
}

export function extractModifiers(
  ev: {
    altKey?: boolean;
    ctrlKey?: boolean;
    shiftKey?: boolean;
    metaKey?: boolean;
  },
  opts?: { swapCtrlMeta?: boolean },
): number[] {
  const mods: number[] = [];
  const swap = Boolean(opts?.swapCtrlMeta);
  const ctrlPressed = swap ? Boolean(ev.metaKey) : Boolean(ev.ctrlKey);
  const metaPressed = swap ? Boolean(ev.ctrlKey) : Boolean(ev.metaKey);
  if (ctrlPressed) mods.push(ControlKey.Control);
  if (ev.shiftKey) mods.push(ControlKey.Shift);
  if (ev.altKey) mods.push(ControlKey.Alt);
  if (metaPressed) mods.push(ControlKey.Meta);
  return mods;
}

function maybeSwapCtrlMetaControlKey(controlKey: number, swapCtrlMeta: boolean): number {
  if (!swapCtrlMeta) return controlKey;
  switch (controlKey) {
    case ControlKey.Control:
      return ControlKey.Meta;
    case ControlKey.RControl:
      return ControlKey.RWin;
    case ControlKey.Meta:
      return ControlKey.Control;
    case ControlKey.RWin:
      return ControlKey.RControl;
    default:
      return controlKey;
  }
}

export type MappedKeyTarget =
  | { kind: "control"; controlKey: number; isModifier: boolean }
  | { kind: "chr"; charCode: number }
  | { kind: "seq"; text: string };

/**
 * Maps a DOM keyboard event into official RustDesk `KeyboardMode.Legacy` payloads (#02):
 * - Control/modifier keys -> `ControlKey` (`down`/`up`)
 * - Printable ASCII (`0x21..=0x7e`) -> `chr` (`Key::Layout` in RustDesk `Legacy`):
 *   - Plain typing (no Ctrl/Alt/Meta shortcut modifier) preserves the browser-resolved character
 *     code point (`Shift+A` / Caps Lock -> `'A'` (65), `a` -> `'a'` (97)) because official
 *     RustDesk 1.4.1/1.5.0 injects non-shortcut characters directly by code point.
 *   - Shortcut combinations (Ctrl/Alt/Meta held) normalize ASCII `A-Z` to lowercase so shortcuts
 *     like Ctrl+Shift+C pair cleanly across OSes.
 *   - `pressedByCode` tracks the exact mapped target per physical `ev.code` so `keyup` always
 *     releases the matching `chr` even if Shift is released before the letter key.
 * - Printable non-ASCII characters -> `seq` (`press: true` via `key_sequence`)
 */
export function mapDomKey(
  ev: KeyboardEventLike,
  opts?: { altRightHeld?: boolean; swapCtrlMeta?: boolean },
): MappedKeyTarget | null {
  const swapCtrlMeta = Boolean(opts?.swapCtrlMeta);
  // NumLock OFF: Numpad keys report `code: "Numpad*"` with navigation `key` (Arrow*, Home, End,
  // PageUp/Down, Insert, Delete). Prefer the resolved navigation ControlKey over Numpad0-9.
  if (ev.code && ev.code.startsWith("Numpad") && NUMPAD_NAV_KEYS.has(ev.key)) {
    const navKey = KEY_TO_CONTROL_KEY[ev.key];
    if (navKey !== undefined) {
      return {
        kind: "control",
        controlKey: navKey,
        isModifier: false,
      };
    }
  }
  // P1-21: Dead key followed by Space emits `code === "Space"` with a non-space printable `key`
  // (e.g. "^", "~", "`"). Only map `Space` to `ControlKey.Space` when `ev.key === " "`.
  const byCode =
    ev.code && (ev.code !== "Space" || ev.key === " ")
      ? CODE_TO_CONTROL_KEY[ev.code]
      : undefined;
  if (byCode !== undefined) {
    const controlKey = maybeSwapCtrlMetaControlKey(byCode, swapCtrlMeta);
    return {
      kind: "control",
      controlKey,
      isModifier: MODIFIER_CONTROL_KEYS.has(controlKey),
    };
  }
  const byKey = KEY_TO_CONTROL_KEY[ev.key];
  if (byKey !== undefined) {
    const controlKey = maybeSwapCtrlMetaControlKey(byKey, swapCtrlMeta);
    return {
      kind: "control",
      controlKey,
      isModifier: MODIFIER_CONTROL_KEYS.has(controlKey),
    };
  }
  const chars = Array.from(ev.key);
  const singleChar = chars.length === 1 ? chars[0]! : undefined;
  const singleCp = singleChar?.codePointAt(0);
  // R4-P1-07: On macOS, `Cmd+Option+<Key>` (and with Swap Ctrl/Cmd -> `Ctrl+Alt+<Key>`) produces
  // non-ASCII Option-layer symbols (e.g. `"¬"`, `"†"`) or `"Dead"` (e.g. `Cmd+Option+I/E/N/U`).
  // Physical `metaKey` is always a shortcut chord, never AltGr text entry — fall back to `ev.code`.
  if (ev.metaKey && (ev.key === "Dead" || (singleCp !== undefined && singleCp > 0x7f))) {
    const fallbackCharCode = physicalCodeToAsciiCharCode(ev.code);
    if (fallbackCharCode !== null) {
      return { kind: "chr", charCode: fallbackCharCode };
    }
  }
  if (singleChar !== undefined) {
    const ch = singleChar;
    const cp = singleCp;
    if (cp !== undefined && cp >= 0x21) {
      // P1-21 / R2-P1-10: European AltGr combinations (`AltGraph`, Windows `Ctrl+Alt` producing a
      // symbol / with Right-Alt held, or macOS Option producing a symbol on a letter/digit key)
      // must inject the resolved character via `seq` without Ctrl/Alt shortcut modifiers so
      // `@`, `\`, `{`, `[`, `~`, `€` type cleanly across keyboard layouts.
      const isAltGraph =
        !ev.metaKey &&
        (Boolean(ev.getModifierState?.("AltGraph")) ||
          (Boolean(ev.ctrlKey && ev.altKey) &&
            (Boolean(opts?.altRightHeld) ||
              cp > 0x7f ||
              (Boolean(ev.code) && isAltGrSymbolForCode(ev.code, cp)))) ||
          (Boolean(!ev.ctrlKey && ev.altKey) &&
            (cp > 0x7f ||
              (Boolean(ev.code) &&
                (ev.code.startsWith("Key") || ev.code.startsWith("Digit")) &&
                isAltGrSymbolForCode(ev.code, cp)))));
      if (isAltGraph || cp > 0x7f) {
        return { kind: "seq", text: ch };
      }
      if (cp <= 0x7e) {
        const isShortcut = Boolean(ev.ctrlKey || ev.altKey || ev.metaKey);
        const charCode = isShortcut && cp >= 0x41 && cp <= 0x5a ? cp + 32 : cp;
        return { kind: "chr", charCode };
      }
    }
  }
  return null;
}

export interface InputTransport {
  sendMouse(ev: MouseEventMsg): void;
  sendKey(ev: KeyEventMsg): void;
}

/**
 * Stateful remote-input controller tracking EVERY currently pressed regular key, modifier key,
 * and mouse button (including active drags), emitting pre-click MOVE when needed (#06), using
 * official RustDesk `KeyboardMode.Legacy` payloads (#02), coalescing mouse moves on rAF,
 * deduplicating IME commits, and releasing held state cleanly on blur/view-only/display-switch.
 */
export class InputSessionController {
  private readonly transport: InputTransport;
  private readonly requestFrame: (cb: () => void) => number;
  private readonly cancelFrame: (id: number) => void;

  private readonly pressedControlKeys = new Set<number>();
  private readonly pressedChrKeys = new Set<number>();
  private readonly pressedByCode = new Map<string, MappedKeyTarget>();
  private readonly pressedMapKeys = new Map<string, { keycode: number; isModifier: boolean }>();
  private readonly pressedMapKeycodes = new Map<number, boolean>();
  private readonly pressedMouseButtons = new Map<number, { x: number; y: number }>();

  private composing = false;
  private altRightPhysicallyHeld = false;
  private readonly physicalMetaCodesHeld = new Set<string>();
  private invertWheel = false;
  private wheelSpeed = 1;
  private swapCtrlMeta = false;
  private keyboardMode: KeyboardInputMode = "legacy";
  private targetPlatform: TargetKeyPlatform = "linux";
  private pendingMove: MouseEventMsg | null = null;
  private moveRafId: number | null = null;
  private hasSentMove = false;
  private lastSentMovePoint: { x: number; y: number } = { x: 0, y: 0 };
  private lastMousePoint: { x: number; y: number } = { x: 0, y: 0 };
  private wheelAccumX = 0;
  private wheelAccumY = 0;

  constructor(
    transport: InputTransport,
    opts?: {
      requestFrame?: (cb: () => void) => number;
      cancelFrame?: (id: number) => void;
      invertWheel?: boolean;
      wheelSpeed?: number;
      swapCtrlMeta?: boolean;
      keyboardMode?: KeyboardInputMode;
      targetPlatform?: TargetKeyPlatform;
    },
  ) {
    this.transport = transport;
    this.invertWheel = Boolean(opts?.invertWheel);
    this.wheelSpeed =
      typeof opts?.wheelSpeed === "number" && Number.isFinite(opts.wheelSpeed)
        ? Math.max(0.25, Math.min(4, opts.wheelSpeed))
        : 1;
    this.swapCtrlMeta = Boolean(opts?.swapCtrlMeta);
    this.keyboardMode = opts?.keyboardMode ?? "legacy";
    this.targetPlatform = opts?.targetPlatform ?? "linux";
    this.requestFrame =
      opts?.requestFrame ??
      ((cb) =>
        typeof requestAnimationFrame === "function"
          ? requestAnimationFrame(cb)
          : (setTimeout(cb, 16) as unknown as number));
    this.cancelFrame =
      opts?.cancelFrame ??
      ((id) => {
        if (typeof cancelAnimationFrame === "function") {
          cancelAnimationFrame(id);
        } else {
          clearTimeout(id);
        }
      });
  }

  setInvertWheel(invert: boolean): void {
    const next = Boolean(invert);
    if (this.invertWheel === next) return;
    this.invertWheel = next;
    this.wheelAccumX = 0;
    this.wheelAccumY = 0;
  }

  setWheelSpeed(speed: number): void {
    const next = Number.isFinite(speed) ? Math.max(0.25, Math.min(4, speed)) : 1;
    if (this.wheelSpeed === next) return;
    this.wheelSpeed = next;
    this.wheelAccumX = 0;
    this.wheelAccumY = 0;
  }

  setSwapCtrlMeta(swap: boolean, opts?: { sendToRemote?: boolean }): void {
    const next = Boolean(swap);
    if (this.swapCtrlMeta === next) return;
    if (this.hasPressedState()) {
      this.releaseAll({ sendToRemote: Boolean(opts?.sendToRemote) });
    }
    this.swapCtrlMeta = next;
  }

  setKeyboardMode(mode: KeyboardInputMode, opts?: { sendToRemote?: boolean }): void {
    if (this.keyboardMode === mode) return;
    if (this.hasPressedState()) {
      this.releaseAll({ sendToRemote: Boolean(opts?.sendToRemote) });
    }
    this.keyboardMode = mode;
  }

  setTargetPlatform(platform: TargetKeyPlatform, opts?: { sendToRemote?: boolean }): void {
    if (this.targetPlatform === platform) return;
    if (this.hasPressedState()) {
      this.releaseAll({ sendToRemote: Boolean(opts?.sendToRemote) });
    }
    this.targetPlatform = platform;
  }

  hasPressedState(): boolean {
    return (
      this.pressedControlKeys.size > 0 ||
      this.pressedChrKeys.size > 0 ||
      this.pressedMapKeycodes.size > 0 ||
      this.pressedMouseButtons.size > 0
    );
  }

  handleMouseMove(x: number, y: number, modifiers: number[]): void {
    this.lastMousePoint = { x, y };
    for (const btn of this.pressedMouseButtons.keys()) {
      this.pressedMouseButtons.set(btn, { x, y });
    }
    this.pendingMove = {
      mask: makeMouseMask(0, MOUSE_TYPE_MOVE),
      x,
      y,
      modifiers,
    };
    if (this.moveRafId === null) {
      this.moveRafId = this.requestFrame(() => {
        this.moveRafId = null;
        this.flushPendingMove();
      });
    }
  }

  flushPendingMove(): void {
    if (this.moveRafId !== null) {
      this.cancelFrame(this.moveRafId);
      this.moveRafId = null;
    }
    if (this.pendingMove) {
      const m = this.pendingMove;
      this.pendingMove = null;
      this.hasSentMove = true;
      this.lastSentMovePoint = { x: m.x, y: m.y };
      this.transport.sendMouse(m);
    }
  }

  handleMouseDown(domButton: number, x: number, y: number, modifiers: number[]): void {
    const btn = domButtonToRustDeskButton(domButton);
    if (btn === null) return;
    this.flushPendingMove();
    // #06: Official RustDesk host DOWN presses at the current pointer position without moving;
    // ensure absolute remote coordinates are positioned before the first click or any jump.
    if (
      !this.hasSentMove ||
      this.lastSentMovePoint.x !== x ||
      this.lastSentMovePoint.y !== y
    ) {
      this.hasSentMove = true;
      this.lastSentMovePoint = { x, y };
      this.transport.sendMouse({
        mask: makeMouseMask(0, MOUSE_TYPE_MOVE),
        x,
        y,
        modifiers,
      });
    }
    this.lastMousePoint = { x, y };
    this.pressedMouseButtons.set(btn, { x, y });
    this.transport.sendMouse({
      mask: makeMouseMask(btn, MOUSE_TYPE_DOWN),
      x,
      y,
      modifiers,
    });
  }

  handleMouseUp(domButton: number, x: number, y: number, modifiers: number[]): void {
    const btn = domButtonToRustDeskButton(domButton);
    if (btn === null) return;
    this.flushPendingMove();
    this.lastMousePoint = { x, y };
    this.pressedMouseButtons.delete(btn);
    this.transport.sendMouse({
      mask: makeMouseMask(btn, MOUSE_TYPE_UP),
      x,
      y,
      modifiers,
    });
  }

  /**
   * Releases a currently held mouse button when `mouseup` occurs outside the canvas (e.g. over
   * the toolbar or letterbox bars, #06), emitting UP strictly once at the last drag point.
   */
  handleWindowMouseUp(domButton: number): void {
    const btn = domButtonToRustDeskButton(domButton);
    if (btn === null) return;
    const heldPos = this.pressedMouseButtons.get(btn);
    if (!heldPos) return;
    this.flushPendingMove();
    this.pressedMouseButtons.delete(btn);
    this.transport.sendMouse({
      mask: makeMouseMask(btn, MOUSE_TYPE_UP),
      x: heldPos.x,
      y: heldPos.y,
    });
  }

  handleWheel(deltaX: number, deltaY: number, modifiers: number[], deltaMode = 0): void {
    // P1-19: Convert DOM delta units to pixels and accumulate fractional trackpad deltas
    // so 120Hz sub-pixel inertia events do not fire dozens of full remote scroll steps.
    const unitScale =
      deltaMode === 1 ? WHEEL_LINE_PX : deltaMode === 2 ? WHEEL_PAGE_PX : 1;
    const pxX = deltaX * unitScale * this.wheelSpeed;
    const pxY = deltaY * unitScale * this.wheelSpeed;

    if (pxX !== 0 && this.wheelAccumX !== 0 && Math.sign(pxX) !== Math.sign(this.wheelAccumX)) {
      this.wheelAccumX = 0;
    }
    if (pxY !== 0 && this.wheelAccumY !== 0 && Math.sign(pxY) !== Math.sign(this.wheelAccumY)) {
      this.wheelAccumY = 0;
    }

    this.wheelAccumX += pxX;
    this.wheelAccumY += pxY;

    const ticksX = Math.trunc(this.wheelAccumX / WHEEL_STEP_THRESHOLD_PX);
    const ticksY = Math.trunc(this.wheelAccumY / WHEEL_STEP_THRESHOLD_PX);
    if (ticksX === 0 && ticksY === 0) return;

    this.wheelAccumX -= ticksX * WHEEL_STEP_THRESHOLD_PX;
    this.wheelAccumY -= ticksY * WHEEL_STEP_THRESHOLD_PX;

    const dir = this.invertWheel ? 1 : -1;
    const stepX =
      ticksX === 0
        ? 0
        : Math.max(-MAX_WHEEL_TICKS_PER_EVENT, Math.min(MAX_WHEEL_TICKS_PER_EVENT, dir * ticksX));
    const stepY =
      ticksY === 0
        ? 0
        : Math.max(-MAX_WHEEL_TICKS_PER_EVENT, Math.min(MAX_WHEEL_TICKS_PER_EVENT, dir * ticksY));
    this.flushPendingMove();
    this.transport.sendMouse({
      mask: makeMouseMask(0, MOUSE_TYPE_WHEEL),
      x: stepX,
      y: stepY,
      modifiers,
    });
  }

  isComposing(): boolean {
    return this.composing;
  }

  handleCompositionStart(): void {
    this.composing = true;
  }

  handleCompositionEnd(committedText: string): void {
    this.composing = false;
    if (!committedText) return;
    this.transport.sendKey({
      press: true,
      seq: committedText,
      mode: KeyboardMode.Legacy,
    });
  }

  /**
   * Handles direct text insertion (e.g. virtual keyboard / voice input / browser text insertion
   * outside `keydown` and `compositionend`) via `KeyboardMode.Legacy` `seq`.
   */
  handleTextInput(text: string): void {
    if (this.composing || !text) return;
    this.transport.sendKey({
      press: true,
      seq: text,
      mode: KeyboardMode.Legacy,
    });
  }

  handleKeyDown(ev: KeyboardEventLike): void {
    if (this.composing || ev.isComposing || ev.key === "Process" || ev.keyCode === 229) {
      return;
    }
    if (ev.code === "AltRight") {
      this.altRightPhysicallyHeld = true;
    }
    if (ev.code === "MetaLeft" || ev.code === "MetaRight") {
      this.physicalMetaCodesHeld.add(ev.code);
    }

    const metaHeld = Boolean(
      ev.metaKey ||
        this.physicalMetaCodesHeld.size > 0 ||
        (!this.swapCtrlMeta &&
          (this.pressedControlKeys.has(ControlKey.Meta) ||
            this.pressedControlKeys.has(ControlKey.RWin))),
    );

    // v1.1.0: `KeyboardMode.Map` sends physical platform hardware keycodes (Windows ScanCode,
    // macOS Carbon VirtualKeycode, Linux Xorg keycode) so remote OS IMEs work natively.
    if (this.keyboardMode === "map" && ev.code) {
      const mappedHw = mapDomCodeToPlatformKeycode(
        ev.code,
        this.targetPlatform,
        this.swapCtrlMeta,
      );
      if (mappedHw) {
        if (metaHeld && !mappedHw.isModifier) {
          this.releaseNonModifierKeys();
          this.transport.sendKey({
            down: true,
            chr: mappedHw.keycode,
            mode: KeyboardMode.Map,
          });
          this.transport.sendKey({
            down: false,
            chr: mappedHw.keycode,
            mode: KeyboardMode.Map,
          });
          return;
        }
        this.pressedMapKeys.set(ev.code, mappedHw);
        this.pressedMapKeycodes.set(mappedHw.keycode, mappedHw.isModifier);
        this.transport.sendKey({
          down: true,
          chr: mappedHw.keycode,
          mode: KeyboardMode.Map,
        });
        return;
      }
    }

    const mapped = mapDomKey(ev, {
      altRightHeld:
        this.altRightPhysicallyHeld || this.pressedControlKeys.has(ControlKey.RAlt),
      swapCtrlMeta: this.swapCtrlMeta,
    });
    if (!mapped) return;

    const modifiers = extractModifiers(ev, { swapCtrlMeta: this.swapCtrlMeta });

    if (mapped.kind === "control") {
      // R2-P1-11: macOS Cocoa suppresses `keyup` for non-modifier keys pressed while Meta (Cmd)
      // is held. Emit an atomic down+up click for non-modifier chords (e.g. Cmd+Backspace) so
      // remote auto-repeat and sticky chords (Cmd+C -> Cmd+V) can never occur.
      if (metaHeld && !mapped.isModifier) {
        this.releaseNonModifierKeys();
        this.transport.sendKey({
          down: true,
          controlKey: mapped.controlKey,
          modifiers,
          mode: KeyboardMode.Legacy,
        });
        this.transport.sendKey({
          down: false,
          controlKey: mapped.controlKey,
          mode: KeyboardMode.Legacy,
        });
        return;
      }
      if (ev.code) this.pressedByCode.set(ev.code, mapped);
      this.pressedControlKeys.add(mapped.controlKey);
      this.transport.sendKey({
        down: true,
        controlKey: mapped.controlKey,
        modifiers: mapped.isModifier ? undefined : modifiers,
        mode: KeyboardMode.Legacy,
      });
    } else if (mapped.kind === "chr") {
      if (metaHeld) {
        this.releaseNonModifierKeys();
        this.transport.sendKey({
          down: true,
          chr: mapped.charCode,
          modifiers: modifiers.length > 0 ? modifiers : undefined,
          mode: KeyboardMode.Legacy,
        });
        this.transport.sendKey({
          down: false,
          chr: mapped.charCode,
          mode: KeyboardMode.Legacy,
        });
        return;
      }
      if (ev.code) this.pressedByCode.set(ev.code, mapped);
      this.pressedChrKeys.add(mapped.charCode);
      this.transport.sendKey({
        down: true,
        chr: mapped.charCode,
        modifiers: modifiers.length > 0 ? modifiers : undefined,
        mode: KeyboardMode.Legacy,
      });
    } else {
      // R2-P1-10: Release any remote Ctrl/Alt keys previously sent during AltGr / macOS Option
      // press so `key_sequence` (e.g. `AltGr+\`) is never interpreted remotely as `Ctrl+\` (SIGQUIT).
      this.releaseAltGrModifiers();
      // Non-ASCII or AltGr character committed atomically via `seq` under `KeyboardMode.Legacy`
      this.transport.sendKey({
        press: true,
        seq: mapped.text,
        mode: KeyboardMode.Legacy,
      });
    }
  }

  private releaseAltGrModifiers(): void {
    for (const ck of ALTGR_MODIFIER_KEYS) {
      if (this.pressedControlKeys.delete(ck)) {
        this.transport.sendKey({
          down: false,
          controlKey: ck,
          mode: KeyboardMode.Legacy,
        });
      }
    }
    for (const [code, target] of this.pressedByCode.entries()) {
      if (
        target.kind === "control" &&
        (target.controlKey === ControlKey.Control ||
          target.controlKey === ControlKey.RControl ||
          target.controlKey === ControlKey.Alt ||
          target.controlKey === ControlKey.RAlt)
      ) {
        this.pressedByCode.delete(code);
      }
    }
  }

  private releaseNonModifierKeys(): void {
    for (const chr of this.pressedChrKeys) {
      this.transport.sendKey({
        down: false,
        chr,
        mode: KeyboardMode.Legacy,
      });
    }
    this.pressedChrKeys.clear();

    const nonModifiers: number[] = [];
    for (const ck of this.pressedControlKeys) {
      if (!MODIFIER_CONTROL_KEYS.has(ck)) {
        nonModifiers.push(ck);
      }
    }
    for (const ck of nonModifiers) {
      this.pressedControlKeys.delete(ck);
      this.transport.sendKey({
        down: false,
        controlKey: ck,
        mode: KeyboardMode.Legacy,
      });
    }

    for (const [code, target] of this.pressedByCode.entries()) {
      if (target.kind !== "control" || !target.isModifier) {
        this.pressedByCode.delete(code);
      }
    }

    for (const [keycode, isModifier] of Array.from(this.pressedMapKeycodes.entries())) {
      if (!isModifier) {
        this.pressedMapKeycodes.delete(keycode);
        this.transport.sendKey({
          down: false,
          chr: keycode,
          mode: KeyboardMode.Map,
        });
      }
    }
    for (const [code, target] of this.pressedMapKeys.entries()) {
      if (!target.isModifier) {
        this.pressedMapKeys.delete(code);
      }
    }
  }

  handleKeyUp(ev: KeyboardEventLike): void {
    if (ev.code === "AltRight") {
      this.altRightPhysicallyHeld = false;
    }
    const liftedPhysicalMeta = ev.code === "MetaLeft" || ev.code === "MetaRight";
    if (liftedPhysicalMeta) {
      this.physicalMetaCodesHeld.delete(ev.code);
    }
    if (this.composing || ev.isComposing || ev.key === "Process" || ev.keyCode === 229) {
      return;
    }
    if (ev.code) {
      const mappedHw = this.pressedMapKeys.get(ev.code);
      if (mappedHw) {
        this.pressedMapKeys.delete(ev.code);
        if (liftedPhysicalMeta && this.physicalMetaCodesHeld.size === 0) {
          this.releaseNonModifierKeys();
        }
        this.pressedMapKeycodes.delete(mappedHw.keycode);
        this.transport.sendKey({
          down: false,
          chr: mappedHw.keycode,
          mode: KeyboardMode.Map,
        });
        return;
      }
    }
    // P1-18: Only emit `down: false` for keys actually tracked as pressed so IME candidate
    // confirmation keyups (Enter/Space/Digit) or already-compensated Meta chords never leak.
    let mapped: MappedKeyTarget | undefined;
    if (ev.code) {
      mapped = this.pressedByCode.get(ev.code);
      if (!mapped) return;
      this.pressedByCode.delete(ev.code);
    } else {
      const candidate = mapDomKey(ev, {
        altRightHeld: this.pressedControlKeys.has(ControlKey.RAlt),
        swapCtrlMeta: this.swapCtrlMeta,
      });
      if (!candidate || candidate.kind === "seq") return;
      if (
        (candidate.kind === "control" && !this.pressedControlKeys.has(candidate.controlKey)) ||
        (candidate.kind === "chr" && !this.pressedChrKeys.has(candidate.charCode))
      ) {
        return;
      }
      mapped = candidate;
    }
    if (!mapped || mapped.kind === "seq") return;

    const modifiers = extractModifiers(ev, { swapCtrlMeta: this.swapCtrlMeta });
    if (mapped.kind === "control") {
      // P1-17: macOS Cocoa suppresses `keyup` for non-modifier keys pressed while Meta (Cmd)
      // is held. When the last physical Meta key lifts, proactively release all held non-modifier keys.
      if (liftedPhysicalMeta && this.physicalMetaCodesHeld.size === 0) {
        this.releaseNonModifierKeys();
      } else if (!this.swapCtrlMeta && META_CONTROL_KEYS.has(mapped.controlKey)) {
        const anotherMetaHeld =
          (mapped.controlKey !== ControlKey.Meta && this.pressedControlKeys.has(ControlKey.Meta)) ||
          (mapped.controlKey !== ControlKey.RWin && this.pressedControlKeys.has(ControlKey.RWin));
        if (!anotherMetaHeld) {
          this.releaseNonModifierKeys();
        }
      }
      this.pressedControlKeys.delete(mapped.controlKey);
      this.transport.sendKey({
        down: false,
        controlKey: mapped.controlKey,
        modifiers: mapped.isModifier ? undefined : modifiers,
        mode: KeyboardMode.Legacy,
      });
    } else {
      this.pressedChrKeys.delete(mapped.charCode);
      this.transport.sendKey({
        down: false,
        chr: mapped.charCode,
        modifiers: modifiers.length > 0 ? modifiers : undefined,
        mode: KeyboardMode.Legacy,
      });
    }
  }

  sendCtrlAltDel(): void {
    this.transport.sendKey({
      press: true,
      controlKey: ControlKey.CtrlAltDel,
      mode: KeyboardMode.Legacy,
    });
  }

  sendLockScreen(): void {
    this.transport.sendKey({
      press: true,
      controlKey: ControlKey.LockScreen,
      mode: KeyboardMode.Legacy,
    });
  }

  /**
   * Releases ALL currently pressed mouse buttons (including active drags), regular keys, and
   * modifier keys. When `sendToRemote === false` (e.g. after disconnect), performs local state
   * cleanup ONLY without emitting any events to the closed transport.
   */
  releaseAll(options: { sendToRemote: boolean }): void {
    if (this.moveRafId !== null) {
      this.cancelFrame(this.moveRafId);
      this.moveRafId = null;
    }
    this.pendingMove = null;
    this.composing = false;
    this.altRightPhysicallyHeld = false;
    this.physicalMetaCodesHeld.clear();
    this.wheelAccumX = 0;
    this.wheelAccumY = 0;

    if (!options.sendToRemote) {
      this.pressedMouseButtons.clear();
      this.pressedChrKeys.clear();
      this.pressedControlKeys.clear();
      this.pressedByCode.clear();
      this.pressedMapKeys.clear();
      this.pressedMapKeycodes.clear();
      this.hasSentMove = false;
      return;
    }

    // 1. Release all pressed mouse buttons (ending drags cleanly)
    for (const [btn, pt] of this.pressedMouseButtons.entries()) {
      const pos = pt ?? this.lastMousePoint;
      this.transport.sendMouse({
        mask: makeMouseMask(btn, MOUSE_TYPE_UP),
        x: pos.x,
        y: pos.y,
      });
    }
    this.pressedMouseButtons.clear();

    // 2. Release all regular ASCII `chr` keys first
    for (const chr of this.pressedChrKeys) {
      this.transport.sendKey({
        down: false,
        chr,
        mode: KeyboardMode.Legacy,
      });
    }
    this.pressedChrKeys.clear();

    // 3. Release non-modifier control keys, then modifier keys last
    const nonModifiers: number[] = [];
    const modifiers: number[] = [];
    for (const ck of this.pressedControlKeys) {
      if (MODIFIER_CONTROL_KEYS.has(ck)) {
        modifiers.push(ck);
      } else {
        nonModifiers.push(ck);
      }
    }
    for (const ck of [...nonModifiers, ...modifiers]) {
      this.transport.sendKey({
        down: false,
        controlKey: ck,
        mode: KeyboardMode.Legacy,
      });
    }
    this.pressedControlKeys.clear();
    this.pressedByCode.clear();

    // 4. Release any held `KeyboardMode.Map` keys (non-modifiers first, modifiers last)
    const mapNonModifiers: number[] = [];
    const mapModifiers: number[] = [];
    for (const [kc, isMod] of this.pressedMapKeycodes.entries()) {
      if (isMod) {
        mapModifiers.push(kc);
      } else {
        mapNonModifiers.push(kc);
      }
    }
    for (const kc of [...mapNonModifiers, ...mapModifiers]) {
      this.transport.sendKey({
        down: false,
        chr: kc,
        mode: KeyboardMode.Map,
      });
    }
    this.pressedMapKeycodes.clear();
    this.pressedMapKeys.clear();
  }
}
