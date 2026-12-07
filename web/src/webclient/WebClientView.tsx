import {
  type FormEvent,
  useCallback,
  useEffect,
  useMemo,
  useRef,
  useState,
} from "react";
import {
  Activity,
  AlertTriangle,
  ArrowLeft,
  Clipboard as ClipboardIcon,
  Copy,
  Eye,
  EyeOff,
  Keyboard,
  KeyRound,
  Loader2,
  Lock,
  Maximize2,
  Minimize2,
  Monitor,
  Power,
  Radio,
  RefreshCw,
  RotateCcw,
  Send,
  ShieldAlert,
  SlidersHorizontal,
  Trash2,
  X,
  Zap,
} from "lucide-react";
import { LanguageSelector } from "../components/LanguageSelector";
import { type TranslationKey, translate, useI18n } from "../i18n";
import { adminApi, type WebClientSessionResponse } from "../lib/api";
import { useAuthStore } from "../store/auth";
import { ClipboardSyncController } from "./clipboard";
import {
  InputSessionController,
  type ScaleMode,
  extractModifiers,
  mapClientPointToDisplay,
  mapDisplayPointToCanvasCss,
} from "./input";
import { normalizeTargetPlatform } from "./keymap";
import {
  DEFAULT_WEBCLIENT_PREFERENCES,
  type CodecPreference,
  type CustomFpsPreset,
  type ImageQualityPreset,
  type WebClientPreferences,
  type WebClientRemoteOptions,
  type WheelSpeedPreset,
  loadWebClientPreferences,
  saveWebClientPreferences,
  toInitialRemoteOptions,
} from "./options";
import type { VideoCodecKind } from "./proto";
import type {
  CursorShapePayload,
  MainToWorkerMessage,
  RemoteDisplay,
  RemotePeerSummary,
  RemotePermissions,
  SessionPhase,
  SessionTelemetry,
  TransportKind,
  WorkerToMainMessage,
} from "./protocol";
import { type IceCandidateKind, WebRtcTransportHost } from "./webrtcTransport";

const MAX_CLIPBOARD_SEND_UTF8_BYTES = 1024 * 1024; // 1 MiB (matches worker ceiling, #16)
const MAX_CACHED_CURSORS = 64;
const MAX_CURSOR_DIMENSION = 256;
const utf8Encoder = new TextEncoder();

const WHEEL_SPEED_OPTIONS: readonly WheelSpeedPreset[] = [0.5, 1, 1.5, 2];
const IMAGE_QUALITY_OPTIONS: readonly { value: ImageQualityPreset; labelKey: TranslationKey }[] = [
  { value: "low", labelKey: "wc.qualityLow" },
  { value: "balanced", labelKey: "wc.qualityBalanced" },
  { value: "best", labelKey: "wc.qualityBest" },
];
const FPS_OPTIONS: readonly CustomFpsPreset[] = [0, 30, 60];
const ALL_VIDEO_CODECS: readonly VideoCodecKind[] = ["vp9", "h264", "av1", "vp8", "h265"];
const CODEC_LABELS: Record<CodecPreference, string> = {
  auto: "Auto",
  vp9: "VP9",
  h264: "H.264",
  av1: "AV1",
  vp8: "VP8",
  h265: "H.265",
};

function extractErrorMessage(err: unknown, fallback: string): string {
  if (err instanceof Error && err.message) return err.message;
  if (
    typeof err === "object" &&
    err !== null &&
    "message" in err &&
    typeof (err as { message?: unknown }).message === "string" &&
    (err as { message: string }).message.length > 0
  ) {
    return (err as { message: string }).message;
  }
  return fallback;
}

interface CachedCursorShape {
  id: string;
  colors: Uint8ClampedArray;
  hotx: number;
  hoty: number;
  width: number;
  height: number;
}

function makeCachedCursorShape(cursor: CursorShapePayload): CachedCursorShape | null {
  const { width, height, colors } = cursor;
  if (
    width <= 0 ||
    height <= 0 ||
    width > MAX_CURSOR_DIMENSION ||
    height > MAX_CURSOR_DIMENSION ||
    colors.byteLength !== width * height * 4
  ) {
    return null;
  }
  return {
    id: cursor.id,
    colors: new Uint8ClampedArray(colors),
    hotx: cursor.hotx,
    hoty: cursor.hoty,
    width,
    height,
  };
}

export interface BrowserWebCodecsSupport {
  supported: boolean;
  missing: string[];
}

export function checkWebClientBrowserSupport(): BrowserWebCodecsSupport {
  const missing: string[] = [];
  if (typeof VideoDecoder !== "function") {
    missing.push("WebCodecs VideoDecoder");
  }
  if (typeof OffscreenCanvas !== "function") {
    missing.push("OffscreenCanvas");
  }
  if (
    typeof HTMLCanvasElement === "undefined" ||
    typeof HTMLCanvasElement.prototype.transferControlToOffscreen !== "function"
  ) {
    missing.push("Canvas.transferControlToOffscreen");
  }
  return { supported: missing.length === 0, missing };
}

export interface WebClientWorkerLike {
  onmessage: ((ev: MessageEvent<WorkerToMainMessage>) => void) | null;
  onerror: ((ev: unknown) => void) | null;
  postMessage(msg: MainToWorkerMessage, transfer?: Transferable[]): void;
  terminate(): void;
}

export interface WebClientViewProps {
  peerId: string;
  onExit: () => void;
  /** Test seam: override WebCodecs capability detection without mutating globals. */
  browserSupportOverride?: BrowserWebCodecsSupport;
  /** Test seam: provide a deterministic Worker mock. */
  createWorker?: () => WebClientWorkerLike;
  /** Test seam: override session issuance API call. */
  issueSession?: (targetPeerId: string) => Promise<WebClientSessionResponse>;
  /** Test seam: override saved credential PUT API call. */
  saveCredential?: (targetPeerId: string, password: string) => Promise<{ saved: boolean }>;
  /** Test seam: override saved credential DELETE API call. */
  deleteCredential?: (targetPeerId: string) => Promise<{ deleted: boolean }>;
  /** Test seam: override OffscreenCanvas creation for jsdom tests. */
  transferCanvas?: (canvas: HTMLCanvasElement) => OffscreenCanvas;
}

function defaultCreateWorker(): WebClientWorkerLike {
  return new Worker(new URL("./session.worker.ts", import.meta.url), {
    type: "module",
  }) as unknown as WebClientWorkerLike;
}

function resolveWsBaseUrl(): string {
  const proto = window.location.protocol === "https:" ? "wss:" : "ws:";
  return `${proto}//${window.location.host}`;
}

export default function WebClientView({
  peerId,
  onExit,
  browserSupportOverride,
  createWorker = defaultCreateWorker,
  issueSession = adminApi.createWebClientSession,
  saveCredential = adminApi.saveWebClientCredential,
  deleteCredential = adminApi.deleteWebClientCredential,
  transferCanvas,
}: WebClientViewProps) {
  const { t } = useI18n();
  const user = useAuthStore((s) => s.user);
  const myNameRef = useRef(user?.display_name || user?.username || "CinderDesk Web");
  useEffect(() => {
    // #07: Keep operator display name in a ref so profile edits never restart an active desktop.
    myNameRef.current = user?.display_name || user?.username || "CinderDesk Web";
  }, [user?.display_name, user?.username]);

  const support = useMemo(
    () => browserSupportOverride ?? checkWebClientBrowserSupport(),
    [browserSupportOverride],
  );

  const [sessionAttempt, setSessionAttempt] = useState(0);
  const [phase, setPhase] = useState<SessionPhase>(
    support.supported ? "connecting_signal" : "error",
  );
  const [phaseDetail, setPhaseDetail] = useState<
    { kind: "key"; key: TranslationKey } | { kind: "text"; text: string }
  >({ kind: "key", key: "wc.issuingTicket" });
  const [targetMeta, setTargetMeta] = useState<{
    hostname: string | null;
    platform: string | null;
  }>({ hostname: null, platform: null });
  const [peerInfo, setPeerInfo] = useState<RemotePeerSummary | null>(null);
  const [activeDisplayIdx, setActiveDisplayIdx] = useState(0);
  const [permissions, setPermissions] = useState<RemotePermissions>({
    keyboard: true,
    clipboard: true,
    blockInput: true,
    privacyMode: true,
  });
  const [telemetry, setTelemetry] = useState<SessionTelemetry | null>(null);
  const [activeTransport, setActiveTransport] = useState<TransportKind | null>(null);
  const [iceCandidateType, setIceCandidateType] = useState<IceCandidateKind | null>(null);
  const [transportFallbackReason, setTransportFallbackReason] = useState<string | null>(null);
  const [monitorOpen, setMonitorOpen] = useState(false);
  const [supportedCodecs, setSupportedCodecs] = useState<VideoCodecKind[]>([]);
  const [viewOnly, setViewOnly] = useState(false);
  const [prefs, setPrefs] = useState<WebClientPreferences>(() => loadWebClientPreferences());
  const scaleMode: ScaleMode = prefs.scaleMode;
  const [isFullscreen, setIsFullscreen] = useState(false);

  // Session-only host security toggles (never persisted across sessions)
  const [optionsOpen, setOptionsOpen] = useState(false);
  const [blockInput, setBlockInput] = useState(false);
  const [privacyMode, setPrivacyMode] = useState(false);
  const [optionFeedback, setOptionFeedback] = useState<{
    message: string;
    isError: boolean;
  } | null>(null);
  const optionFeedbackTimerRef = useRef<number | null>(null);

  // Ephemeral in-memory password state (cleared on submit, disconnect, and unmount).
  const [passwordInput, setPasswordInput] = useState("");
  const [rememberPassword, setRememberPassword] = useState(true);
  const [hasSavedPassword, setHasSavedPassword] = useState(false);
  const [clearingSavedPassword, setClearingSavedPassword] = useState(false);
  const pendingSavePasswordRef = useRef<string | null>(null);
  const [passwordError, setPasswordError] = useState<string | null>(null);
  const [terminalMessage, setTerminalMessage] = useState<string | null>(null);

  // Clipboard drawer & fallback state (reset on every new session, #08)
  const [clipboardOpen, setClipboardOpen] = useState(false);
  const [remoteClipboardText, setRemoteClipboardText] = useState("");
  const [manualClipboardInput, setManualClipboardInput] = useState("");
  const [clipboardPermissionFallback, setClipboardPermissionFallback] = useState(false);
  const [clipboardFeedback, setClipboardFeedback] = useState<string | null>(null);
  const [clipboardFeedbackIsError, setClipboardFeedbackIsError] = useState(false);

  // Separate remote cursor overlay refs (#12 / PERF-09: imperative zero-rerender canvas + true LRU)
  const cursorCacheRef = useRef<Map<string, CachedCursorShape>>(new Map());
  const cursorCanvasRef = useRef<HTMLCanvasElement | null>(null);
  const activeCursorRef = useRef<CachedCursorShape | null>(null);
  const remoteCursorPosRef = useRef<{ x: number; y: number } | null>(null);
  const canvasRectRef = useRef<{ width: number; height: number }>({ width: 0, height: 0 });
  const [cursorOverlayReady, setCursorOverlayReady] = useState(false);

  const rootRef = useRef<HTMLDivElement | null>(null);
  const canvasRef = useRef<HTMLCanvasElement | null>(null);
  const imeInputRef = useRef<HTMLTextAreaElement | null>(null);
  const optionsPopoverRef = useRef<HTMLDivElement | null>(null);
  const clipboardPopoverRef = useRef<HTMLDivElement | null>(null);
  const monitorPopoverRef = useRef<HTMLDivElement | null>(null);
  const optionsToggleBtnRef = useRef<HTMLButtonElement | null>(null);
  const clipboardToggleBtnRef = useRef<HTMLButtonElement | null>(null);
  const monitorToggleBtnRef = useRef<HTMLButtonElement | null>(null);
  const moreOptionsBtnRef = useRef<HTMLButtonElement | null>(null);
  const pendingCompCommitRef = useRef("");
  const pendingCompTimerRef = useRef<number | null>(null);
  const lastCompEndAtRef = useRef(0);
  const exitButtonRef = useRef<HTMLButtonElement | null>(null);
  const workerRef = useRef<WebClientWorkerLike | null>(null);
  const sessionGenRef = useRef(0);
  const phaseRef = useRef<SessionPhase>(phase);
  const viewOnlyRef = useRef(viewOnly);
  const permissionsRef = useRef(permissions);
  const prefsRef = useRef<WebClientPreferences>(prefs);
  const clipboardCtrlRef = useRef(new ClipboardSyncController());

  useEffect(() => {
    phaseRef.current = phase;
  }, [phase]);
  useEffect(() => {
    viewOnlyRef.current = viewOnly;
  }, [viewOnly]);
  useEffect(() => {
    permissionsRef.current = permissions;
  }, [permissions]);
  useEffect(() => {
    prefsRef.current = prefs;
    saveWebClientPreferences(prefs);
  }, [prefs]);

  const inputCtrl = useMemo(
    () =>
      new InputSessionController(
        {
          sendMouse: (event) => {
            if (
              phaseRef.current !== "connected" ||
              viewOnlyRef.current ||
              !permissionsRef.current.keyboard
            ) {
              return;
            }
            workerRef.current?.postMessage({ type: "mouse_event", event });
          },
          sendKey: (event) => {
            if (
              phaseRef.current !== "connected" ||
              viewOnlyRef.current ||
              !permissionsRef.current.keyboard
            ) {
              return;
            }
            workerRef.current?.postMessage({ type: "key_event", event });
          },
        },
        {
          invertWheel: prefsRef.current.invertWheel,
          wheelSpeed: prefsRef.current.wheelSpeed,
          swapCtrlMeta: prefsRef.current.swapCtrlMeta,
          keyboardMode: prefsRef.current.keyboardMode,
        },
      ),
    [],
  );

  useEffect(() => {
    inputCtrl.setInvertWheel(prefs.invertWheel);
  }, [inputCtrl, prefs.invertWheel]);

  useEffect(() => {
    inputCtrl.setWheelSpeed(prefs.wheelSpeed);
  }, [inputCtrl, prefs.wheelSpeed]);

  useEffect(() => {
    const online =
      phaseRef.current === "connected" &&
      !viewOnlyRef.current &&
      permissionsRef.current.keyboard;
    inputCtrl.setSwapCtrlMeta(prefs.swapCtrlMeta, { sendToRemote: online });
  }, [inputCtrl, prefs.swapCtrlMeta]);

  useEffect(() => {
    const online =
      phaseRef.current === "connected" &&
      !viewOnlyRef.current &&
      permissionsRef.current.keyboard;
    inputCtrl.setKeyboardMode(prefs.keyboardMode, { sendToRemote: online });
  }, [inputCtrl, prefs.keyboardMode]);

  useEffect(() => {
    inputCtrl.setTargetPlatform(
      normalizeTargetPlatform(peerInfo?.platform ?? targetMeta.platform),
    );
  }, [inputCtrl, peerInfo?.platform, targetMeta.platform]);

  const activeDisplay: RemoteDisplay = useMemo(() => {
    const found = peerInfo?.displays.find((d) => d.index === activeDisplayIdx);
    if (found) return found;
    return {
      index: 0,
      x: 0,
      y: 0,
      width: telemetry?.width || 1920,
      height: telemetry?.height || 1080,
      name: "Display 1",
      online: true,
      cursorEmbedded: true,
      scale: 1,
    };
  }, [peerInfo, activeDisplayIdx, telemetry]);

  const canWriteInput =
    phase === "connected" && !viewOnly && permissions.keyboard;
  const canWriteClipboard =
    phase === "connected" && !viewOnly && permissions.clipboard;

  const activeDisplayRef = useRef<RemoteDisplay>(activeDisplay);
  const scaleModeRef = useRef<ScaleMode>(scaleMode);
  useEffect(() => {
    activeDisplayRef.current = activeDisplay;
  }, [activeDisplay]);
  useEffect(() => {
    scaleModeRef.current = scaleMode;
  }, [scaleMode]);

  const paintCursorBitmap = useCallback((shape: CachedCursorShape) => {
    const el = cursorCanvasRef.current;
    if (!el) return;
    if (el.width !== shape.width || el.height !== shape.height) {
      el.width = shape.width;
      el.height = shape.height;
    }
    try {
      const ctx = el.getContext("2d");
      if (ctx && typeof ctx.createImageData === "function") {
        ctx.clearRect(0, 0, shape.width, shape.height);
        const imgData = ctx.createImageData(shape.width, shape.height);
        imgData.data.set(shape.colors);
        ctx.putImageData(imgData, 0, 0);
      }
    } catch {
      // Headless / jsdom without 2D canvas implementation
    }
  }, []);

  const syncCursorTransform = useCallback(() => {
    const el = cursorCanvasRef.current;
    const shape = activeCursorRef.current;
    const pos = remoteCursorPosRef.current;
    const disp = activeDisplayRef.current;
    if (
      !el ||
      !shape ||
      !pos ||
      phaseRef.current !== "connected" ||
      disp.cursorEmbedded ||
      !prefsRef.current.showRemoteCursor
    ) {
      if (el) el.style.display = "none";
      return;
    }
    // PERF-09: Hide separate cursor overlay when pointer moves outside the active monitor bounds
    if (
      pos.x < disp.x ||
      pos.x >= disp.x + disp.width ||
      pos.y < disp.y ||
      pos.y >= disp.y + disp.height
    ) {
      el.style.display = "none";
      return;
    }
    const rectW = canvasRectRef.current.width || disp.width;
    const rectH = canvasRectRef.current.height || disp.height;
    const mapped = mapDisplayPointToCanvasCss(
      pos.x,
      pos.y,
      { left: 0, top: 0, width: rectW, height: rectH },
      disp,
      scaleModeRef.current,
    );
    if (!mapped) {
      el.style.display = "none";
      return;
    }
    const tx = Math.round(mapped.x - shape.hotx * mapped.scaleX);
    const ty = Math.round(mapped.y - shape.hoty * mapped.scaleY);
    el.style.display = "block";
    el.style.width = `${Math.max(1, Math.round(shape.width * mapped.scaleX))}px`;
    el.style.height = `${Math.max(1, Math.round(shape.height * mapped.scaleY))}px`;
    el.style.transform = `translate3d(${tx}px, ${ty}px, 0)`;
  }, []);

  // Paint & position the separate cursor canvas whenever it mounts or display/scale changes
  useEffect(() => {
    if (
      phase === "connected" &&
      !activeDisplay.cursorEmbedded &&
      prefs.showRemoteCursor &&
      cursorOverlayReady
    ) {
      if (activeCursorRef.current) {
        paintCursorBitmap(activeCursorRef.current);
      }
      syncCursorTransform();
    }
  }, [
    phase,
    activeDisplay,
    scaleMode,
    prefs.showRemoteCursor,
    cursorOverlayReady,
    paintCursorBitmap,
    syncCursorTransform,
  ]);

  const closePopovers = useCallback(() => {
    setOptionsOpen(false);
    setClipboardOpen(false);
    setMonitorOpen(false);
  }, []);

  // P1-18 / R2-P1-11: Automatically hand focus to hidden IME input when entering interactive
  // connected state, without stealing focus while any floating popover is open.
  useEffect(() => {
    if (canWriteInput && !clipboardOpen && !optionsOpen && !monitorOpen) {
      imeInputRef.current?.focus({ preventScroll: true });
    }
  }, [canWriteInput, clipboardOpen, optionsOpen, monitorOpen]);

  // R4-P1-07: When any floating popover is open, blur the hidden IME textarea so stray keys
  // never leak to the remote host, dismiss on Escape regardless of focus location, and dismiss
  // when clicking outside the open popover and its toolbar toggle buttons.
  useEffect(() => {
    if (!optionsOpen && !clipboardOpen && !monitorOpen) return;
    imeInputRef.current?.blur();

    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === "Escape") {
        e.preventDefault();
        e.stopPropagation();
        setOptionsOpen(false);
        setClipboardOpen(false);
        setMonitorOpen(false);
      }
    };

    const onPointerDown = (e: PointerEvent) => {
      const target = e.target as Node | null;
      if (!target) return;
      if (
        optionsPopoverRef.current?.contains(target) ||
        clipboardPopoverRef.current?.contains(target) ||
        monitorPopoverRef.current?.contains(target) ||
        optionsToggleBtnRef.current?.contains(target) ||
        clipboardToggleBtnRef.current?.contains(target) ||
        monitorToggleBtnRef.current?.contains(target) ||
        moreOptionsBtnRef.current?.contains(target)
      ) {
        return;
      }
      setOptionsOpen(false);
      setClipboardOpen(false);
      setMonitorOpen(false);
    };

    window.addEventListener("keydown", onKeyDown, true);
    window.addEventListener("pointerdown", onPointerDown, true);
    return () => {
      window.removeEventListener("keydown", onKeyDown, true);
      window.removeEventListener("pointerdown", onPointerDown, true);
    };
  }, [optionsOpen, clipboardOpen, monitorOpen]);

  // Clear pending IME deduplication & option feedback timers on unmount
  useEffect(() => {
    return () => {
      if (pendingCompTimerRef.current !== null) {
        window.clearTimeout(pendingCompTimerRef.current);
        pendingCompTimerRef.current = null;
      }
      if (optionFeedbackTimerRef.current !== null) {
        window.clearTimeout(optionFeedbackTimerRef.current);
        optionFeedbackTimerRef.current = null;
      }
      pendingCompCommitRef.current = "";
    };
  }, []);

  // P1-19: Mount native non-passive wheel listener so preventDefault() blocks page scroll & back-swipe
  useEffect(() => {
    const el = canvasRef.current;
    if (!el) return;
    const onWheel = (e: WheelEvent) => {
      if (
        phaseRef.current !== "connected" ||
        viewOnlyRef.current ||
        !permissionsRef.current.keyboard
      ) {
        return;
      }
      e.preventDefault();
      inputCtrl.handleWheel(
        e.deltaX,
        e.deltaY,
        extractModifiers(e, { swapCtrlMeta: prefsRef.current.swapCtrlMeta }),
        e.deltaMode,
      );
    };
    el.addEventListener("wheel", onWheel, { passive: false });
    return () => el.removeEventListener("wheel", onWheel);
  }, [peerId, sessionAttempt, inputCtrl]);

  // Track canvas CSS size for separate cursor overlay mapping (#12 / PERF-09)
  useEffect(() => {
    const el = canvasRef.current;
    if (!el) return;
    const syncRect = () => {
      const r = el.getBoundingClientRect();
      canvasRectRef.current = { width: r.width, height: r.height };
      syncCursorTransform();
    };
    syncRect();
    window.addEventListener("resize", syncRect);
    let ro: ResizeObserver | null = null;
    if (typeof ResizeObserver === "function") {
      ro = new ResizeObserver(syncRect);
      ro.observe(el);
    }
    return () => {
      window.removeEventListener("resize", syncRect);
      ro?.disconnect();
    };
  }, [peerId, sessionAttempt, scaleMode, activeDisplayIdx, syncCursorTransform]);

  // Main session lifecycle: issue ticket -> spawn Worker -> transfer fresh OffscreenCanvas
  useEffect(() => {
    if (!support.supported) return;

    let cancelled = false;
    let activeWorker: WebClientWorkerLike | null = null;
    let activeWebRtc: WebRtcTransportHost | null = null;
    const myGen = ++sessionGenRef.current;
    const clipCtrl = clipboardCtrlRef.current;

    const closeActiveWebRtc = () => {
      if (activeWebRtc) {
        activeWebRtc.close();
        activeWebRtc = null;
      }
    };

    // #08 & #12: Cleanly reset per-session UI, permissions, clipboard, and cursor state
    clipCtrl.reset();
    cursorCacheRef.current.clear();
    inputCtrl.releaseAll({ sendToRemote: false });
    pendingSavePasswordRef.current = null;

    const startSession = async () => {
      setPhase("connecting_signal");
      setPhaseDetail({ kind: "key", key: "wc.authorizingSession" });
      setPasswordError(null);
      setTerminalMessage(null);
      setPeerInfo(null);
      setTelemetry(null);
      setActiveTransport(null);
      setIceCandidateType(null);
      setTransportFallbackReason(null);
      setHasSavedPassword(false);
      setSupportedCodecs([]);
      setPermissions({ keyboard: true, clipboard: true, blockInput: true, privacyMode: true });
      setBlockInput(false);
      setPrivacyMode(false);
      setOptionFeedback(null);
      setRemoteClipboardText("");
      setManualClipboardInput("");
      setClipboardPermissionFallback(false);
      setClipboardFeedback(null);
      setClipboardFeedbackIsError(false);
      activeCursorRef.current = null;
      remoteCursorPosRef.current = null;
      setCursorOverlayReady(false);

      let issued: WebClientSessionResponse;
      try {
        issued = await issueSession(peerId);
      } catch (err) {
        if (cancelled) return;
        const msg = err instanceof Error ? err.message : "Failed to create Web Client session";
        closePopovers();
        setPhase("error");
        setTerminalMessage(msg);
        return;
      }

      if (cancelled) return;
      setTargetMeta({
        hostname: issued.target_hostname,
        platform: issued.target_platform,
      });
      setHasSavedPassword(Boolean(issued.has_saved_password));

      const canvasEl = canvasRef.current;
      if (!canvasEl) {
        closePopovers();
        setPhase("error");
        setTerminalMessage("Canvas surface unavailable");
        return;
      }

      let offscreen: OffscreenCanvas;
      try {
        offscreen = transferCanvas
          ? transferCanvas(canvasEl)
          : canvasEl.transferControlToOffscreen();
      } catch (err) {
        closePopovers();
        setPhase("error");
        setTerminalMessage(
          err instanceof Error
            ? err.message
            : "Failed to initialize OffscreenCanvas for video decoding",
        );
        return;
      }

      let worker: WebClientWorkerLike;
      try {
        worker = createWorker();
      } catch (err) {
        if (cancelled || sessionGenRef.current !== myGen) return;
        inputCtrl.releaseAll({ sendToRemote: false });
        closePopovers();
        setPhase("error");
        setTerminalMessage(
          extractErrorMessage(err, "Failed to start Web Client protocol worker"),
        );
        return;
      }
      activeWorker = worker;
      workerRef.current = worker;

      worker.onerror = () => {
        if (cancelled || sessionGenRef.current !== myGen) return;
        inputCtrl.releaseAll({ sendToRemote: false });
        closePopovers();
        setPhase("error");
        setTerminalMessage("Web Client protocol worker encountered an unexpected error");
      };

      worker.onmessage = (ev: MessageEvent<WorkerToMainMessage>) => {
        if (cancelled || sessionGenRef.current !== myGen) return;
        const msg = ev.data;
        switch (msg.type) {
          case "phase":
            setPhase(msg.phase);
            if (msg.detail) setPhaseDetail({ kind: "text", text: msg.detail });
            if (msg.phase === "disconnected" || msg.phase === "error") {
              closeActiveWebRtc();
              inputCtrl.releaseAll({ sendToRemote: false });
              pendingSavePasswordRef.current = null;
              setPasswordInput("");
              setBlockInput(false);
              setPrivacyMode(false);
              closePopovers();
            }
            break;
          case "transport":
            setActiveTransport(msg.transport);
            setIceCandidateType(msg.iceCandidateType);
            setTransportFallbackReason(
              msg.transport === "relay" ? (msg.fallbackReason ?? null) : null,
            );
            break;
          case "webrtc_create_offer": {
            closeActiveWebRtc();
            const host = new WebRtcTransportHost({
              iceServers: msg.iceServers,
              onLocalIceCandidate: (candidate, sessionKey) => {
                if (cancelled || sessionGenRef.current !== myGen || activeWebRtc !== host) return;
                worker.postMessage({ type: "webrtc_local_ice", candidate, sessionKey });
              },
              onOpen: (remoteDtlsFingerprint) => {
                if (cancelled || sessionGenRef.current !== myGen || activeWebRtc !== host) return;
                worker.postMessage({ type: "webrtc_open", remoteDtlsFingerprint });
              },
              onMessage: (frame) => {
                if (cancelled || sessionGenRef.current !== myGen || activeWebRtc !== host) return;
                const copy = new Uint8Array(frame.byteLength);
                copy.set(frame);
                const buf = copy.buffer;
                worker.postMessage({ type: "webrtc_rx_frame", frame: buf }, [buf]);
              },
              onStats: (stats) => {
                if (cancelled || sessionGenRef.current !== myGen || activeWebRtc !== host) return;
                worker.postMessage({
                  type: "webrtc_stats",
                  candidateType: stats.candidateType,
                  rttMs: stats.rttMs,
                });
              },
              onFailed: (reason) => {
                if (cancelled || sessionGenRef.current !== myGen || activeWebRtc !== host) return;
                activeWebRtc = null;
                worker.postMessage({ type: "webrtc_failed", reason });
              },
              onClose: (reason) => {
                if (cancelled || sessionGenRef.current !== myGen || activeWebRtc !== host) return;
                activeWebRtc = null;
                worker.postMessage({ type: "webrtc_closed", reason });
              },
            });
            activeWebRtc = host;
            void host
              .createOffer()
              .then(({ offerEndpoint, sessionKey }) => {
                if (cancelled || sessionGenRef.current !== myGen || activeWebRtc !== host) {
                  host.close();
                  return;
                }
                worker.postMessage({ type: "webrtc_offer_ready", offerEndpoint, sessionKey });
              })
              .catch((err) => {
                if (cancelled || sessionGenRef.current !== myGen || activeWebRtc !== host) {
                  host.close();
                  return;
                }
                activeWebRtc = null;
                host.close();
                worker.postMessage({
                  type: "webrtc_offer_failed",
                  reason: err instanceof Error ? err.message : "WebRTC offer failed",
                });
              });
            break;
          }
          case "webrtc_set_answer": {
            const host = activeWebRtc;
            if (!host) break;
            void host.applyAnswer(msg.answerEndpoint).catch((err) => {
              if (cancelled || sessionGenRef.current !== myGen || activeWebRtc !== host) return;
              activeWebRtc = null;
              host.close();
              worker.postMessage({
                type: "webrtc_failed",
                reason: err instanceof Error ? err.message : "Invalid WebRTC SDP answer",
              });
            });
            break;
          }
          case "webrtc_add_ice": {
            void activeWebRtc?.addRemoteIceCandidate(msg.candidate);
            break;
          }
          case "webrtc_tx_frame": {
            activeWebRtc?.sendFrame(new Uint8Array(msg.frame));
            break;
          }
          case "webrtc_close": {
            closeActiveWebRtc();
            break;
          }
          case "capabilities":
            setSupportedCodecs(msg.supportedCodecs);
            break;
          case "option_feedback":
            if (msg.kind === "block_input") {
              setBlockInput(msg.active);
            } else if (msg.kind === "privacy_mode") {
              setPrivacyMode(msg.active);
            }
            setOptionFeedback({ message: msg.message, isError: msg.isError });
            if (optionFeedbackTimerRef.current !== null) {
              window.clearTimeout(optionFeedbackTimerRef.current);
            }
            optionFeedbackTimerRef.current = window.setTimeout(() => {
              optionFeedbackTimerRef.current = null;
              setOptionFeedback(null);
            }, 4000);
            break;
          case "peer_info":
            setPeerInfo(msg.peerInfo);
            setActiveDisplayIdx(msg.peerInfo.currentDisplay);
            setPasswordInput("");
            setPasswordError(null);
            // v1.1.0: Only persist device password AFTER host authentication succeeds.
            if (pendingSavePasswordRef.current) {
              const pwToSave = pendingSavePasswordRef.current;
              pendingSavePasswordRef.current = null;
              void saveCredential(peerId, pwToSave)
                .then(() => {
                  if (cancelled || sessionGenRef.current !== myGen) return;
                  setHasSavedPassword(true);
                })
                .catch(() => {
                  // Non-fatal: active remote desktop session remains unaffected
                });
            }
            break;
          case "display_switched":
            setActiveDisplayIdx(msg.display.display);
            setPeerInfo((prev) => {
              if (!prev) return prev;
              const updatedDisplays = prev.displays.map((d) =>
                d.index === msg.display.display
                  ? {
                      ...d,
                      // Proto3 omits 0 / false on the wire; host SwitchDisplay carries full
                      // geometry & cursor mode, so 0 / false must overwrite previous values.
                      x: msg.display.x ?? 0,
                      y: msg.display.y ?? 0,
                      width:
                        msg.display.width && msg.display.width > 0
                          ? msg.display.width
                          : d.width,
                      height:
                        msg.display.height && msg.display.height > 0
                          ? msg.display.height
                          : d.height,
                      cursorEmbedded: msg.display.cursorEmbedded ?? false,
                    }
                  : d,
              );
              return {
                ...prev,
                currentDisplay: msg.display.display,
                displays: updatedDisplays,
              };
            });
            break;
          case "permissions":
            if (!msg.permissions.keyboard && phaseRef.current === "connected") {
              inputCtrl.releaseAll({ sendToRemote: true });
            }
            if (msg.permissions.blockInput === false) {
              setBlockInput(false);
            }
            if (msg.permissions.privacyMode === false) {
              setPrivacyMode(false);
            }
            setPermissions(msg.permissions);
            break;
          case "clipboard_text":
            setRemoteClipboardText(msg.text);
            if (prefsRef.current.clipboardSync) {
              void clipCtrl.applyRemoteText(msg.text).then((res) => {
                if (cancelled || sessionGenRef.current !== myGen) return;
                if (!res.writtenToSystem) {
                  setClipboardPermissionFallback(true);
                }
              });
            }
            break;
          case "cursor_data": {
            // #12 / PERF-09: Cache remote cursor bitmap in true LRU order (bounded to 64 entries)
            // and paint directly onto the persistent cursor <canvas> with zero PNG/Base64 encoding.
            const shape = makeCachedCursorShape(msg.cursor);
            if (shape) {
              const cache = cursorCacheRef.current;
              if (cache.has(shape.id)) {
                cache.delete(shape.id);
              } else if (cache.size >= MAX_CACHED_CURSORS) {
                const oldestKey = cache.keys().next().value;
                if (oldestKey !== undefined) cache.delete(oldestKey);
              }
              cache.set(shape.id, shape);
              activeCursorRef.current = shape;
              paintCursorBitmap(shape);
              syncCursorTransform();
              if (remoteCursorPosRef.current) {
                setCursorOverlayReady((prev) => (prev ? prev : true));
              }
            }
            break;
          }
          case "cursor_id": {
            const cache = cursorCacheRef.current;
            const found = cache.get(msg.id);
            if (found) {
              cache.delete(msg.id);
              cache.set(msg.id, found);
              activeCursorRef.current = found;
              paintCursorBitmap(found);
              syncCursorTransform();
              if (remoteCursorPosRef.current) {
                setCursorOverlayReady((prev) => (prev ? prev : true));
              }
            }
            break;
          }
          case "cursor_position":
            remoteCursorPosRef.current = { x: msg.x, y: msg.y };
            syncCursorTransform();
            if (activeCursorRef.current) {
              setCursorOverlayReady((prev) => (prev ? prev : true));
            }
            break;
          case "telemetry":
            setTelemetry(msg.telemetry);
            setActiveTransport(msg.telemetry.transport);
            setIceCandidateType(msg.telemetry.iceCandidateType);
            break;
          case "password_error":
            pendingSavePasswordRef.current = null;
            setPasswordError(
              msg.savedPasswordInvalid
                ? translate("wc.savedPasswordInvalid")
                : msg.message,
            );
            setPasswordInput("");
            break;
          case "error":
            closeActiveWebRtc();
            inputCtrl.releaseAll({ sendToRemote: false });
            pendingSavePasswordRef.current = null;
            closePopovers();
            setPhase("error");
            setTerminalMessage(msg.message);
            setPasswordInput("");
            setBlockInput(false);
            setPrivacyMode(false);
            break;
          case "disconnected":
            closeActiveWebRtc();
            inputCtrl.releaseAll({ sendToRemote: false });
            pendingSavePasswordRef.current = null;
            closePopovers();
            setPhase("disconnected");
            setTerminalMessage(msg.reason);
            setPasswordInput("");
            setBlockInput(false);
            setPrivacyMode(false);
            break;
          default:
            break;
        }
      };

      const startPayload: MainToWorkerMessage = {
        type: "start",
        params: {
          sessionCorrelationId: issued.session_correlation_id,
          wsBaseUrl: resolveWsBaseUrl(),
          wsSignalPath: issued.ws_signal_path,
          wsRelayPath: issued.ws_relay_path,
          wsSignalTicket: issued.ws_signal_ticket,
          wsRelayTicket: issued.ws_relay_ticket,
          relayAuthToken: issued.relay_auth_token,
          serverPublicKey: issued.server_public_key,
          targetPeerId: issued.target_peer_id,
          targetPublicKey: issued.target_public_key,
          myName: myNameRef.current,
          webrtcEnabled: Boolean(issued.webrtc_enabled),
          iceServers: issued.ice_servers ?? [],
          transportMode: prefsRef.current.transportMode,
          savedPassword: issued.saved_password ?? null,
          initialOptions: toInitialRemoteOptions(prefsRef.current),
        },
        canvas: offscreen,
      };
      try {
        worker.postMessage(
          startPayload,
          offscreen ? [offscreen as unknown as Transferable] : undefined,
        );
        // #08: Sync current View-Only preference immediately to the new Worker
        if (viewOnlyRef.current) {
          worker.postMessage({ type: "set_view_only", viewOnly: true });
        }
      } catch (err) {
        if (cancelled || sessionGenRef.current !== myGen) return;
        worker.onmessage = null;
        worker.onerror = null;
        try {
          worker.terminate();
        } catch {
          // ignore
        }
        if (workerRef.current === worker) {
          workerRef.current = null;
        }
        activeWorker = null;
        inputCtrl.releaseAll({ sendToRemote: false });
        closePopovers();
        setPhase("error");
        setTerminalMessage(
          extractErrorMessage(err, "Failed to initialize Web Client worker session"),
        );
      }
    };

    void startSession().catch((err) => {
      if (cancelled || sessionGenRef.current !== myGen) return;
      inputCtrl.releaseAll({ sendToRemote: false });
      closePopovers();
      setPhase("error");
      setTerminalMessage(
        extractErrorMessage(err, "Unexpected error starting Web Client session"),
      );
    });

    return () => {
      cancelled = true;
      sessionGenRef.current += 1;
      closeActiveWebRtc();
      inputCtrl.releaseAll({ sendToRemote: false });
      pendingSavePasswordRef.current = null;
      setPasswordInput("");
      if (activeWorker) {
        try {
          activeWorker.postMessage({ type: "disconnect" });
        } catch {
          // ignore
        }
        activeWorker.onmessage = null;
        activeWorker.onerror = null;
        activeWorker.terminate();
      }
      if (workerRef.current === activeWorker) {
        workerRef.current = null;
      }
    };
  }, [
    peerId,
    sessionAttempt,
    support.supported,
    createWorker,
    issueSession,
    saveCredential,
    transferCanvas,
    inputCtrl,
    closePopovers,
    paintCursorBitmap,
    syncCursorTransform,
  ]);

  // Global window listeners: blur/visibility release, window mouseup drag release (#06),
  // and session-bound focus clipboard sync (#08)
  useEffect(() => {
    const releaseIfOnline = () => {
      const online = phaseRef.current === "connected" && !viewOnlyRef.current;
      inputCtrl.releaseAll({ sendToRemote: online });
    };

    const onBlur = () => releaseIfOnline();
    const onVisibility = () => {
      if (document.visibilityState === "hidden") {
        releaseIfOnline();
      }
    };
    const onWindowMouseUp = (ev: MouseEvent) => {
      // #06: Release any active drag even if pointer was released on toolbar or outside canvas
      if (phaseRef.current === "connected" && !viewOnlyRef.current) {
        inputCtrl.handleWindowMouseUp(ev.button);
      } else {
        inputCtrl.releaseAll({ sendToRemote: false });
      }
    };
    const onFocus = () => {
      if (phaseRef.current !== "connected" || !prefsRef.current.clipboardSync) return;
      // #08: Bind async clipboard read to initiating session generation & worker instance
      const boundGen = sessionGenRef.current;
      const boundWorker = workerRef.current;
      if (!boundWorker) return;
      void clipboardCtrlRef.current
        .readAndPrepareOutbound({
          viewOnly: viewOnlyRef.current,
          remoteClipboardAllowed: permissionsRef.current.clipboard,
        })
        .then((res) => {
          if (
            sessionGenRef.current !== boundGen ||
            workerRef.current !== boundWorker ||
            phaseRef.current !== "connected"
          ) {
            return;
          }
          if (res.permissionDenied) {
            setClipboardPermissionFallback(true);
          } else if (
            res.text !== null &&
            clipboardCtrlRef.current.canSendLocalText(res.text, {
              viewOnly: viewOnlyRef.current,
              remoteClipboardAllowed: permissionsRef.current.clipboard,
            }) &&
            utf8Encoder.encode(res.text).byteLength <= MAX_CLIPBOARD_SEND_UTF8_BYTES
          ) {
            boundWorker.postMessage({ type: "clipboard_text", text: res.text });
            clipboardCtrlRef.current.markSent(res.text);
          }
        });
    };
    const onFullscreenChange = () => {
      setIsFullscreen(Boolean(document.fullscreenElement));
    };

    window.addEventListener("blur", onBlur);
    window.addEventListener("focus", onFocus);
    window.addEventListener("mouseup", onWindowMouseUp);
    document.addEventListener("visibilitychange", onVisibility);
    document.addEventListener("fullscreenchange", onFullscreenChange);
    return () => {
      window.removeEventListener("blur", onBlur);
      window.removeEventListener("focus", onFocus);
      window.removeEventListener("mouseup", onWindowMouseUp);
      document.removeEventListener("visibilitychange", onVisibility);
      document.removeEventListener("fullscreenchange", onFullscreenChange);
    };
  }, [inputCtrl]);

  const handleToggleViewOnly = useCallback(() => {
    setViewOnly((prev) => {
      const next = !prev;
      if (next && phaseRef.current === "connected") {
        inputCtrl.releaseAll({ sendToRemote: true });
      }
      workerRef.current?.postMessage({ type: "set_view_only", viewOnly: next });
      return next;
    });
  }, [inputCtrl]);

  const postRemoteOptionUpdate = useCallback((partial: Partial<WebClientRemoteOptions>) => {
    workerRef.current?.postMessage({ type: "update_options", options: partial });
  }, []);

  const showTransientOptionFeedback = useCallback((message: string, isError = false) => {
    setOptionFeedback({ message, isError });
    if (optionFeedbackTimerRef.current !== null) {
      window.clearTimeout(optionFeedbackTimerRef.current);
    }
    optionFeedbackTimerRef.current = window.setTimeout(() => {
      optionFeedbackTimerRef.current = null;
      setOptionFeedback(null);
    }, 3000);
  }, []);

  const updatePref = useCallback(
    <K extends keyof WebClientPreferences>(key: K, value: WebClientPreferences[K]) => {
      setPrefs((prev) => {
        if (prev[key] === value) return prev;
        return { ...prev, [key]: value };
      });
      if (
        key === "imageQuality" ||
        key === "customFps" ||
        key === "preferCodec" ||
        key === "showRemoteCursor" ||
        key === "clipboardSync" ||
        key === "lockAfterSessionEnd"
      ) {
        postRemoteOptionUpdate({ [key]: value } as Partial<WebClientRemoteOptions>);
      }
    },
    [postRemoteOptionUpdate],
  );

  const handleToggleScaleMode = useCallback(() => {
    setPrefs((prev) => ({
      ...prev,
      scaleMode: prev.scaleMode === "fit" ? "actual" : "fit",
    }));
  }, []);

  const handleToggleBlockInput = useCallback(() => {
    if (phaseRef.current !== "connected" || permissionsRef.current.blockInput === false) return;
    setBlockInput((prev) => {
      const next = !prev;
      postRemoteOptionUpdate({ blockInput: next });
      return next;
    });
  }, [postRemoteOptionUpdate]);

  const handleTogglePrivacyMode = useCallback(() => {
    if (phaseRef.current !== "connected" || permissionsRef.current.privacyMode === false) return;
    setPrivacyMode((prev) => {
      const next = !prev;
      postRemoteOptionUpdate({ privacyMode: next });
      return next;
    });
  }, [postRemoteOptionUpdate]);

  const handleRefreshVideo = useCallback(() => {
    if (phaseRef.current !== "connected") return;
    workerRef.current?.postMessage({ type: "refresh_video" });
    showTransientOptionFeedback(translate("wc.feedbackRefresh"));
  }, [showTransientOptionFeedback]);

  const handleLockRemoteScreen = useCallback(() => {
    if (!canWriteInput) return;
    inputCtrl.sendLockScreen();
    showTransientOptionFeedback(translate("wc.feedbackLock"));
  }, [canWriteInput, inputCtrl, showTransientOptionFeedback]);

  const handleReleaseStuckKeys = useCallback(() => {
    if (!canWriteInput) return;
    inputCtrl.releaseAll({ sendToRemote: true });
    showTransientOptionFeedback(translate("wc.feedbackReleaseKeys"));
  }, [canWriteInput, inputCtrl, showTransientOptionFeedback]);

  const handleResetOptions = useCallback(() => {
    const defaults = { ...DEFAULT_WEBCLIENT_PREFERENCES };
    setPrefs(defaults);
    const resetPayload: Partial<WebClientRemoteOptions> = {
      imageQuality: defaults.imageQuality,
      customFps: defaults.customFps,
      preferCodec: defaults.preferCodec,
      showRemoteCursor: defaults.showRemoteCursor,
      clipboardSync: defaults.clipboardSync,
      lockAfterSessionEnd: defaults.lockAfterSessionEnd,
    };
    if (blockInput) {
      setBlockInput(false);
      if (phaseRef.current === "connected") {
        resetPayload.blockInput = false;
      }
    }
    if (privacyMode) {
      setPrivacyMode(false);
      if (phaseRef.current === "connected") {
        resetPayload.privacyMode = false;
      }
    }
    postRemoteOptionUpdate(resetPayload);
    showTransientOptionFeedback(translate("wc.feedbackReset"));
  }, [blockInput, privacyMode, postRemoteOptionUpdate, showTransientOptionFeedback]);

  const handleSwitchDisplay = useCallback(
    (displayIndex: number) => {
      if (phaseRef.current === "connected" && !viewOnlyRef.current) {
        inputCtrl.releaseAll({ sendToRemote: true });
      }
      setActiveDisplayIdx(displayIndex);
      workerRef.current?.postMessage({ type: "switch_display", display: displayIndex });
    },
    [inputCtrl],
  );

  const handlePasswordSubmit = useCallback(
    (e: FormEvent) => {
      e.preventDefault();
      if (!passwordInput) {
        setPasswordError(translate("wc.passwordMissingErr"));
        return;
      }
      closePopovers();
      setPasswordError(null);
      const pw = passwordInput;
      pendingSavePasswordRef.current = rememberPassword ? pw : null;
      setPasswordInput("");
      workerRef.current?.postMessage({
        type: "submit_password",
        password: pw,
        manualApproval: false,
      });
    },
    [passwordInput, rememberPassword, closePopovers],
  );

  const handleRequestManualApproval = useCallback(() => {
    closePopovers();
    setPasswordError(null);
    pendingSavePasswordRef.current = null;
    setPasswordInput("");
    workerRef.current?.postMessage({
      type: "submit_password",
      password: "",
      manualApproval: true,
    });
  }, [closePopovers]);

  const handleForgetSavedPassword = useCallback(async () => {
    if (clearingSavedPassword) return;
    setClearingSavedPassword(true);
    try {
      await deleteCredential(peerId);
      setHasSavedPassword(false);
      showTransientOptionFeedback(translate("wc.feedbackPasswordForgot"));
    } catch {
      showTransientOptionFeedback(translate("wc.feedbackPasswordClearFailed"), true);
    } finally {
      setClearingSavedPassword(false);
    }
  }, [clearingSavedPassword, deleteCredential, peerId, showTransientOptionFeedback]);

  const handleDisconnect = useCallback(() => {
    inputCtrl.releaseAll({ sendToRemote: false });
    setPasswordInput("");
    workerRef.current?.postMessage({ type: "disconnect" });
  }, [inputCtrl]);

  const handleReconnect = useCallback(() => {
    setSessionAttempt((n) => n + 1);
  }, []);

  const handleToggleFullscreen = useCallback(() => {
    const el = rootRef.current;
    if (!el) return;
    if (document.fullscreenElement) {
      void document.exitFullscreen?.();
    } else {
      void el.requestFullscreen?.();
    }
  }, []);

  const handleManualSendClipboard = useCallback(() => {
    if (!canWriteClipboard || !manualClipboardInput) return;
    // #16: Enforce exact 1 MiB UTF-8 byte ceiling BEFORE posting so oversized text never reports success
    const byteLen = utf8Encoder.encode(manualClipboardInput).byteLength;
    if (byteLen > MAX_CLIPBOARD_SEND_UTF8_BYTES) {
      setClipboardFeedbackIsError(true);
      setClipboardFeedback(
        translate("wc.clipboardOversized", { bytes: byteLen.toLocaleString() }),
      );
      return;
    }
    if (
      clipboardCtrlRef.current.canSendLocalText(manualClipboardInput, {
        viewOnly,
        remoteClipboardAllowed: permissions.clipboard,
        forceManual: true,
      }) &&
      workerRef.current
    ) {
      workerRef.current.postMessage({
        type: "clipboard_text",
        text: manualClipboardInput,
      });
      clipboardCtrlRef.current.markSent(manualClipboardInput);
      setClipboardFeedbackIsError(false);
      setClipboardFeedback(translate("wc.clipboardSent"));
      window.setTimeout(() => setClipboardFeedback(null), 1800);
    }
  }, [canWriteClipboard, manualClipboardInput, viewOnly, permissions.clipboard]);

  const handleManualCopyRemote = useCallback(async () => {
    if (!remoteClipboardText) return;
    try {
      await navigator.clipboard.writeText(remoteClipboardText);
      setClipboardFeedbackIsError(false);
      setClipboardFeedback(translate("wc.clipboardCopied"));
      setClipboardPermissionFallback(false);
    } catch {
      setClipboardPermissionFallback(true);
      setClipboardFeedbackIsError(true);
      setClipboardFeedback(translate("wc.clipboardWriteBlocked"));
    }
    window.setTimeout(() => setClipboardFeedback(null), 2500);
  }, [remoteClipboardText]);

  const computePoint = useCallback(
    (clientX: number, clientY: number) => {
      const el = canvasRef.current;
      if (!el) return null;
      return mapClientPointToDisplay(
        clientX,
        clientY,
        el.getBoundingClientRect(),
        activeDisplay,
        scaleMode,
      );
    },
    [activeDisplay, scaleMode],
  );

  // Unsupported browser compatibility degradation view (P3-4)
  if (!support.supported) {
    return (
      <div className="flex min-h-screen flex-col items-center justify-center bg-neutral-950 p-6 text-neutral-100">
        <div
          role="alert"
          className="w-full max-w-lg rounded-2xl border border-amber-500/30 bg-neutral-900 p-6 shadow-2xl"
        >
          <div className="flex items-center gap-3 text-amber-400">
            <ShieldAlert className="h-6 w-6 shrink-0" />
            <h1 className="text-lg font-semibold">
              {t("wc.unsupportedTitle")}
            </h1>
          </div>
          <p className="mt-3 text-sm text-neutral-300">
            {t("wc.unsupportedBody")}{" "}
            <span className="font-mono text-amber-300">{support.missing.join(", ")}</span>.
          </p>
          <div className="mt-4 rounded-xl border border-neutral-800 bg-neutral-950/70 p-3.5 text-xs text-neutral-300">
            <div className="font-semibold text-neutral-200">{t("wc.supportedBrowsers")}</div>
            <ul className="mt-1.5 list-disc space-y-1 pl-4">
              <li>Chrome / Edge 120+</li>
              <li>Firefox 130+</li>
              <li>Safari 17.4+ (macOS 14+)</li>
            </ul>
          </div>
          <div className="mt-5 flex justify-end">
            <button
              type="button"
              onClick={onExit}
              className="inline-flex items-center gap-2 rounded-lg bg-amber-500 px-4 py-2 text-xs font-semibold text-neutral-950 hover:bg-amber-400"
            >
              <ArrowLeft className="h-3.5 w-3.5" />
              {t("wc.backToConsole")}
            </button>
          </div>
        </div>
      </div>
    );
  }

  const displayTitle =
    peerInfo?.hostname || targetMeta.hostname || peerId;
  const resolvedPhaseDetail =
    phaseDetail.kind === "key" ? t(phaseDetail.key) : phaseDetail.text;
  const availableCodecs = supportedCodecs.length > 0 ? supportedCodecs : ALL_VIDEO_CODECS;
  const effectivePreferCodec: CodecPreference =
    prefs.preferCodec !== "auto" && availableCodecs.includes(prefs.preferCodec)
      ? prefs.preferCodec
      : "auto";

  return (
    <div
      ref={rootRef}
      className="fixed inset-0 flex flex-col bg-neutral-950 text-neutral-100 select-none"
    >
      {/* Top Floating Control Bar */}
      <header className="flex flex-wrap items-center justify-between gap-2 border-b border-neutral-800 bg-neutral-900/95 px-3 py-2 text-xs backdrop-blur">
        <div className="flex items-center gap-2.5">
          <button
            ref={exitButtonRef}
            type="button"
            onClick={onExit}
            aria-label={t("wc.backToConsole")}
            className="inline-flex items-center gap-1.5 rounded-lg border border-neutral-700 bg-neutral-800 px-2.5 py-1.5 font-medium text-neutral-200 hover:border-amber-500/50 hover:text-white"
          >
            <ArrowLeft className="h-3.5 w-3.5" />
            <span>{t("wc.console")}</span>
          </button>

          <div className="flex items-center gap-2">
            <span
              className={`h-2 w-2 rounded-full ${
                phase === "connected"
                  ? "bg-emerald-400"
                  : phase === "error" || phase === "disconnected"
                    ? "bg-rose-400"
                    : "animate-pulse bg-amber-400"
              }`}
            />
            <span className="font-semibold text-white">{displayTitle}</span>
            <span className="font-mono text-[11px] text-neutral-400">{peerId}</span>
            {peerInfo?.platform && (
              <span className="hidden rounded bg-neutral-800 px-1.5 py-0.5 text-[10px] text-neutral-300 sm:inline">
                {peerInfo.platform}
              </span>
            )}
          </div>
        </div>

        {/* Display Switcher Pills */}
        {peerInfo && peerInfo.displays.length > 1 && (
          <div className="flex items-center gap-1" role="group" aria-label={t("wc.remoteDisplays")}>
            {peerInfo.displays.map((d) => (
              <button
                key={d.index}
                type="button"
                onClick={() => handleSwitchDisplay(d.index)}
                aria-pressed={activeDisplayIdx === d.index}
                className={`inline-flex items-center gap-1 rounded-md px-2 py-1 text-[11px] font-medium transition-colors ${
                  activeDisplayIdx === d.index
                    ? "bg-amber-500 text-neutral-950"
                    : "border border-neutral-700 bg-neutral-800 text-neutral-300 hover:border-amber-500/50"
                }`}
              >
                <Monitor className="h-3 w-3" />
                <span>{d.name || `Display ${d.index + 1}`}</span>
              </button>
            ))}
          </div>
        )}

        {/* Right Controls & Telemetry */}
        <div className="flex flex-wrap items-center gap-1.5">
          {phase === "connected" && (activeTransport || telemetry) && (
            <button
              ref={monitorToggleBtnRef}
              type="button"
              data-testid="webclient-telemetry"
              aria-expanded={monitorOpen}
              aria-label={t("wc.qualityMonitorToggle")}
              onClick={() => {
                setMonitorOpen((v) => {
                  const next = !v;
                  if (next) {
                    setOptionsOpen(false);
                    setClipboardOpen(false);
                  }
                  return next;
                });
              }}
              className={`inline-flex items-center gap-1.5 rounded-md border px-2 py-1 font-mono text-[10px] font-medium transition-colors ${
                (telemetry?.transport ?? activeTransport) === "webrtc"
                  ? "border-emerald-500/40 bg-emerald-500/10 text-emerald-300 hover:border-emerald-400/70"
                  : "border-amber-500/40 bg-amber-500/10 text-amber-300 hover:border-amber-400/70"
              }`}
            >
              {(telemetry?.transport ?? activeTransport) === "webrtc" ? (
                <Zap className="h-3 w-3 shrink-0" />
              ) : (
                <Radio className="h-3 w-3 shrink-0" />
              )}
              <span data-testid="webclient-transport-label">
                {(telemetry?.transport ?? activeTransport) === "webrtc"
                  ? t("wc.transportWebRtc")
                  : t("wc.transportRelay")}
              </span>
              {telemetry && telemetry.rttMs !== null && (
                <>
                  <span className="opacity-40">·</span>
                  <span>{telemetry.rttMs} ms</span>
                </>
              )}
              {telemetry && (
                <>
                  <span className="hidden opacity-40 sm:inline">·</span>
                  <span className="hidden sm:inline">{telemetry.fps} fps</span>
                  <span className="hidden opacity-40 lg:inline">·</span>
                  <span className="hidden lg:inline">{telemetry.codec || "—"}</span>
                  <span className="hidden opacity-40 xl:inline">·</span>
                  <span className="hidden xl:inline">
                    {telemetry.width}×{telemetry.height}
                  </span>
                  <span className="hidden opacity-40 xl:inline">·</span>
                  <span className="hidden xl:inline">{telemetry.kbps} kbps</span>
                </>
              )}
            </button>
          )}

          {canWriteInput && (
            <span
              data-testid="focus-escape-hint"
              title={t("wc.exitFocusTitle")}
              className="hidden rounded-md border border-neutral-800 bg-neutral-950 px-2 py-1 font-mono text-[10px] text-neutral-400 xl:inline-flex"
            >
              {t("wc.exitFocusHint")}
            </span>
          )}

          <button
            type="button"
            onClick={handleToggleScaleMode}
            className="rounded-md border border-neutral-700 bg-neutral-800 px-2 py-1 text-[11px] font-medium text-neutral-200 hover:border-amber-500/50"
          >
            {scaleMode === "fit" ? t("wc.fit") : t("wc.actual")}
          </button>

          <button
            type="button"
            onClick={handleToggleViewOnly}
            aria-pressed={viewOnly}
            className={`inline-flex items-center gap-1 rounded-md border px-2 py-1 text-[11px] font-medium ${
              viewOnly
                ? "border-amber-500/60 bg-amber-500/15 text-amber-300"
                : "border-neutral-700 bg-neutral-800 text-neutral-200 hover:border-amber-500/50"
            }`}
          >
            {viewOnly ? <EyeOff className="h-3 w-3" /> : <Eye className="h-3 w-3" />}
            <span>{viewOnly ? t("wc.viewOnly") : t("wc.interactive")}</span>
          </button>

          <button
            type="button"
            disabled={!canWriteInput}
            onClick={() => inputCtrl.sendCtrlAltDel()}
            className="rounded-md border border-neutral-700 bg-neutral-800 px-2 py-1 text-[11px] font-medium text-neutral-200 hover:border-amber-500/50 disabled:cursor-not-allowed disabled:opacity-40"
          >
            {t("wc.ctrlAltDel")}
          </button>

          <button
            ref={clipboardToggleBtnRef}
            type="button"
            onClick={() => {
              setClipboardOpen((v) => {
                const next = !v;
                if (next) {
                  setOptionsOpen(false);
                  setMonitorOpen(false);
                }
                return next;
              });
            }}
            aria-expanded={clipboardOpen}
            className={`inline-flex items-center gap-1 rounded-md border px-2 py-1 text-[11px] font-medium ${
              clipboardOpen || clipboardPermissionFallback
                ? "border-amber-500/60 bg-amber-500/15 text-amber-300"
                : "border-neutral-700 bg-neutral-800 text-neutral-200 hover:border-amber-500/50"
            }`}
          >
            <ClipboardIcon className="h-3 w-3" />
            <span>{t("wc.clipboard")}</span>
          </button>

          <button
            ref={optionsToggleBtnRef}
            type="button"
            onClick={() => {
              setOptionsOpen((v) => {
                const next = !v;
                if (next) {
                  setClipboardOpen(false);
                  setMonitorOpen(false);
                }
                return next;
              });
            }}
            aria-expanded={optionsOpen}
            className={`inline-flex items-center gap-1 rounded-md border px-2 py-1 text-[11px] font-medium ${
              optionsOpen || blockInput || privacyMode
                ? "border-amber-500/60 bg-amber-500/15 text-amber-300"
                : "border-neutral-700 bg-neutral-800 text-neutral-200 hover:border-amber-500/50"
            }`}
          >
            <SlidersHorizontal className="h-3 w-3" />
            <span>{t("wc.options")}</span>
            {(blockInput || privacyMode) && (
              <span
                aria-hidden="true"
                className="h-1.5 w-1.5 rounded-full bg-amber-400"
              />
            )}
          </button>

          <LanguageSelector variant="webclient" />

          <button
            type="button"
            onClick={handleToggleFullscreen}
            aria-label={isFullscreen ? t("wc.exitFullscreen") : t("wc.enterFullscreen")}
            className="rounded-md border border-neutral-700 bg-neutral-800 p-1.5 text-neutral-200 hover:border-amber-500/50"
          >
            {isFullscreen ? (
              <Minimize2 className="h-3.5 w-3.5" />
            ) : (
              <Maximize2 className="h-3.5 w-3.5" />
            )}
          </button>

          {phase === "connected" && (
            <button
              type="button"
              onClick={handleDisconnect}
              className="inline-flex items-center gap-1 rounded-md border border-rose-500/40 bg-rose-500/15 px-2.5 py-1 text-[11px] font-medium text-rose-300 hover:bg-rose-500/25"
            >
              <Power className="h-3 w-3" />
              <span>{t("wc.disconnect")}</span>
            </button>
          )}
        </div>
      </header>

      {/* Permission Restriction Banner */}
      {phase === "connected" && (!permissions.keyboard || !permissions.clipboard) && (
        <div className="flex items-center gap-2 border-b border-amber-500/20 bg-amber-500/10 px-3 py-1 text-[11px] text-amber-200">
          <AlertTriangle className="h-3.5 w-3.5 shrink-0" />
          <span>
            {t("wc.hostDisabledBanner", {
              items: [
                !permissions.keyboard && t("wc.permKeyboardMouse"),
                !permissions.clipboard && t("wc.permClipboardSync"),
              ]
                .filter(Boolean)
                .join(", "),
            })}
          </span>
        </div>
      )}

      {/* Viewport Wrapper (keeps floating popovers pinned without compressing remote canvas) */}
      <div className="relative flex min-h-0 flex-1 flex-col">
        {/* Connection & Quality Monitor Floating Popover (v1.1.0) */}
        {monitorOpen && phase === "connected" && (
          <div
            ref={monitorPopoverRef}
            role="region"
            aria-label={t("wc.qualityMonitor")}
            data-testid="webclient-quality-monitor"
            className="absolute right-3 top-3 z-30 w-72 rounded-2xl border border-neutral-700/80 bg-neutral-900/95 p-3.5 text-xs shadow-2xl backdrop-blur-md"
          >
            <div className="mb-2.5 flex items-center justify-between gap-2 border-b border-neutral-800 pb-2">
              <div className="flex items-center gap-1.5">
                <Activity className="h-3.5 w-3.5 text-amber-400" />
                <span className="font-semibold text-white">{t("wc.qualityMonitor")}</span>
              </div>
              <button
                type="button"
                aria-label={t("common.close")}
                onClick={() => setMonitorOpen(false)}
                className="rounded-md border border-neutral-700 bg-neutral-800 p-1 text-neutral-300 hover:border-amber-500/50 hover:text-white"
              >
                <X className="h-3 w-3" />
              </button>
            </div>
            <dl className="space-y-1.5 font-mono text-[11px]">
              <div className="flex items-center justify-between gap-2">
                <dt className="font-sans text-neutral-400">{t("wc.metricTransport")}</dt>
                <dd
                  className={
                    (telemetry?.transport ?? activeTransport) === "webrtc"
                      ? "font-semibold text-emerald-300"
                      : "font-semibold text-amber-300"
                  }
                >
                  {(telemetry?.transport ?? activeTransport) === "webrtc"
                    ? t("wc.transportWebRtc")
                    : t("wc.transportRelay")}
                </dd>
              </div>
              {(telemetry?.transport ?? activeTransport) === "webrtc" && (
                <div className="flex items-center justify-between gap-2">
                  <dt className="font-sans text-neutral-400">{t("wc.metricIcePath")}</dt>
                  <dd className="text-neutral-200">
                    {iceCandidateType === "host"
                      ? t("wc.iceHost")
                      : iceCandidateType === "srflx"
                        ? t("wc.iceSrflx")
                        : iceCandidateType === "prflx"
                          ? t("wc.icePrflx")
                          : iceCandidateType === "relay"
                            ? t("wc.iceRelay")
                            : "—"}
                  </dd>
                </div>
              )}
              {(telemetry?.transport ?? activeTransport) === "relay" && transportFallbackReason && (
                <div className="space-y-0.5 rounded-lg border border-amber-500/20 bg-amber-500/5 px-2 py-1.5">
                  <dt className="font-sans text-[10px] font-medium text-amber-300">
                    {t("wc.metricFallbackReason")}
                  </dt>
                  <dd
                    data-testid="webclient-fallback-reason"
                    className="break-words font-sans text-[10px] leading-snug text-neutral-300"
                  >
                    {transportFallbackReason}
                  </dd>
                </div>
              )}
              <div className="flex items-center justify-between gap-2">
                <dt className="font-sans text-neutral-400">{t("wc.metricLatency")}</dt>
                <dd className="text-neutral-200">
                  {telemetry && telemetry.rttMs !== null ? `${telemetry.rttMs} ms` : "—"}
                </dd>
              </div>
              <div className="flex items-center justify-between gap-2">
                <dt className="font-sans text-neutral-400">{t("wc.metricFps")}</dt>
                <dd className="text-neutral-200">{telemetry ? `${telemetry.fps} fps` : "—"}</dd>
              </div>
              <div className="flex items-center justify-between gap-2">
                <dt className="font-sans text-neutral-400">{t("wc.metricBitrate")}</dt>
                <dd className="text-neutral-200">
                  {telemetry ? `${telemetry.kbps} kbps` : "—"}
                </dd>
              </div>
              <div className="flex items-center justify-between gap-2">
                <dt className="font-sans text-neutral-400">{t("wc.metricResolution")}</dt>
                <dd className="text-neutral-200">
                  {telemetry ? `${telemetry.width}×${telemetry.height}` : "—"}
                </dd>
              </div>
              <div className="flex items-center justify-between gap-2">
                <dt className="font-sans text-neutral-400">{t("wc.metricCodec")}</dt>
                <dd className="uppercase text-neutral-200">{telemetry?.codec || "—"}</dd>
              </div>
            </dl>
          </div>
        )}

        {/* Options Floating Popover (Input, Display, Host & Session Actions) */}
        {optionsOpen && (
          <div
            ref={optionsPopoverRef}
            role="region"
            aria-label={t("wc.optionsRegion")}
            onKeyDown={(e) => {
              if (e.key === "Escape") {
                e.stopPropagation();
                setOptionsOpen(false);
              }
            }}
            className="absolute right-3 top-3 z-30 max-h-[calc(100%-1.5rem)] w-[min(48rem,calc(100%-1.5rem))] overflow-y-auto rounded-2xl border border-neutral-700/80 bg-neutral-900/95 p-4 text-xs shadow-2xl backdrop-blur-md"
          >
            <div className="mb-3 flex items-center justify-between gap-2 border-b border-neutral-800 pb-2.5">
              <div className="flex items-center gap-2">
                <SlidersHorizontal className="h-3.5 w-3.5 text-amber-400" />
                <span className="font-semibold text-white">{t("wc.optionsTitle")}</span>
                <span className="hidden text-[10px] text-neutral-400 sm:inline">
                  {t("wc.optionsSubtitle")}
                </span>
              </div>
              <button
                type="button"
                aria-label={t("wc.closeOptions")}
                onClick={() => setOptionsOpen(false)}
                className="rounded-md border border-neutral-700 bg-neutral-800 p-1 text-neutral-300 hover:border-amber-500/50 hover:text-white"
              >
                <X className="h-3.5 w-3.5" />
              </button>
            </div>

            <div className="space-y-3">
              <div className="grid gap-3 md:grid-cols-3">
                {/* Column 1: Input & Mouse */}
                <div className="space-y-2.5 rounded-xl border border-neutral-800 bg-neutral-950/60 p-3">
                  <div className="text-[11px] font-semibold uppercase tracking-wide text-neutral-400">
                    {t("wc.sectionInput")}
                  </div>

                  <div className="space-y-1">
                    <div className="font-medium text-neutral-200">{t("wc.keyboardMode")}</div>
                    <div
                      className="grid grid-cols-2 gap-1"
                      role="group"
                      aria-label={t("wc.keyboardModeGroup")}
                    >
                      <button
                        type="button"
                        aria-pressed={prefs.keyboardMode === "map"}
                        onClick={() => updatePref("keyboardMode", "map")}
                        className={`truncate rounded-md px-1.5 py-1 text-[11px] font-medium ${
                          prefs.keyboardMode === "map"
                            ? "bg-amber-500 text-neutral-950"
                            : "border border-neutral-700 bg-neutral-800 text-neutral-300 hover:border-amber-500/50"
                        }`}
                      >
                        {t("wc.keyboardModeMap")}
                      </button>
                      <button
                        type="button"
                        aria-pressed={prefs.keyboardMode === "legacy"}
                        onClick={() => updatePref("keyboardMode", "legacy")}
                        className={`truncate rounded-md px-1.5 py-1 text-[11px] font-medium ${
                          prefs.keyboardMode === "legacy"
                            ? "bg-amber-500 text-neutral-950"
                            : "border border-neutral-700 bg-neutral-800 text-neutral-300 hover:border-amber-500/50"
                        }`}
                      >
                        {t("wc.keyboardModeLegacy")}
                      </button>
                    </div>
                    <div className="text-[10px] leading-snug text-neutral-400">
                      {t("wc.keyboardModeDesc")}
                    </div>
                  </div>

                  <label className="flex cursor-pointer items-center justify-between gap-2">
                    <div>
                      <div className="font-medium text-neutral-200">{t("wc.invertWheel")}</div>
                      <div className="text-[10px] text-neutral-400">
                        {t("wc.invertWheelDesc")}
                      </div>
                    </div>
                    <input
                      type="checkbox"
                      aria-label={t("wc.invertWheel")}
                      checked={prefs.invertWheel}
                      onChange={(e) => updatePref("invertWheel", e.target.checked)}
                      className="h-4 w-4 accent-amber-500"
                    />
                  </label>

                  <div className="space-y-1">
                    <div className="flex items-center justify-between text-neutral-300">
                      <span className="font-medium">{t("wc.wheelSpeed")}</span>
                      <span className="font-mono text-[10px] text-neutral-400">
                        {prefs.wheelSpeed}×
                      </span>
                    </div>
                    <div className="grid grid-cols-4 gap-1" role="group" aria-label={t("wc.wheelSpeedGroup")}>
                      {WHEEL_SPEED_OPTIONS.map((spd) => (
                        <button
                          key={spd}
                          type="button"
                          aria-pressed={prefs.wheelSpeed === spd}
                          onClick={() => updatePref("wheelSpeed", spd)}
                          className={`rounded-md px-2 py-1 text-[11px] font-medium ${
                            prefs.wheelSpeed === spd
                              ? "bg-amber-500 text-neutral-950"
                              : "border border-neutral-700 bg-neutral-800 text-neutral-300 hover:border-amber-500/50"
                          }`}
                        >
                          {spd}×
                        </button>
                      ))}
                    </div>
                  </div>

                  <label className="flex cursor-pointer items-center justify-between gap-2">
                    <div>
                      <div className="font-medium text-neutral-200">{t("wc.swapCtrlMeta")}</div>
                      <div className="text-[10px] text-neutral-400">
                        {t("wc.swapCtrlMetaDesc")}
                      </div>
                    </div>
                    <input
                      type="checkbox"
                      aria-label={t("wc.swapCtrlMetaLabel")}
                      checked={prefs.swapCtrlMeta}
                      onChange={(e) => updatePref("swapCtrlMeta", e.target.checked)}
                      className="h-4 w-4 accent-amber-500"
                    />
                  </label>

                  <label className="flex cursor-pointer items-center justify-between gap-2">
                    <div>
                      <div className="font-medium text-neutral-200">{t("wc.showRemoteCursor")}</div>
                      <div className="text-[10px] text-neutral-400">
                        {t("wc.showRemoteCursorDesc")}
                      </div>
                    </div>
                    <input
                      type="checkbox"
                      aria-label={t("wc.showRemoteCursor")}
                      checked={prefs.showRemoteCursor}
                      onChange={(e) => updatePref("showRemoteCursor", e.target.checked)}
                      className="h-4 w-4 accent-amber-500"
                    />
                  </label>
                </div>

                {/* Column 2: Display & Video */}
                <div className="space-y-2.5 rounded-xl border border-neutral-800 bg-neutral-950/60 p-3">
                  <div className="text-[11px] font-semibold uppercase tracking-wide text-neutral-400">
                    {t("wc.sectionDisplay")}
                  </div>

                  <div className="space-y-1">
                    <div className="font-medium text-neutral-300">{t("wc.imageQuality")}</div>
                    <div className="grid grid-cols-3 gap-1" role="group" aria-label={t("wc.imageQualityGroup")}>
                      {IMAGE_QUALITY_OPTIONS.map((opt) => (
                        <button
                          key={opt.value}
                          type="button"
                          aria-pressed={prefs.imageQuality === opt.value}
                          title={t(opt.labelKey)}
                          onClick={() => updatePref("imageQuality", opt.value)}
                          className={`truncate rounded-md px-1.5 py-1 text-[11px] font-medium ${
                            prefs.imageQuality === opt.value
                              ? "bg-amber-500 text-neutral-950"
                              : "border border-neutral-700 bg-neutral-800 text-neutral-300 hover:border-amber-500/50"
                          }`}
                        >
                          {t(opt.labelKey)}
                        </button>
                      ))}
                    </div>
                  </div>

                  <div className="space-y-1">
                    <div className="font-medium text-neutral-300">{t("wc.maxFps")}</div>
                    <div className="grid grid-cols-3 gap-1" role="group" aria-label={t("wc.maxFpsGroup")}>
                      {FPS_OPTIONS.map((fpsVal) => (
                        <button
                          key={fpsVal}
                          type="button"
                          aria-pressed={prefs.customFps === fpsVal}
                          onClick={() => updatePref("customFps", fpsVal)}
                          className={`truncate rounded-md px-1.5 py-1 text-[11px] font-medium ${
                            prefs.customFps === fpsVal
                              ? "bg-amber-500 text-neutral-950"
                              : "border border-neutral-700 bg-neutral-800 text-neutral-300 hover:border-amber-500/50"
                          }`}
                        >
                          {fpsVal === 0 ? t("common.auto") : t("wc.fpsValue", { fps: fpsVal })}
                        </button>
                      ))}
                    </div>
                  </div>

                  <label className="block space-y-1">
                    <span className="font-medium text-neutral-300">{t("wc.preferredCodec")}</span>
                    <select
                      aria-label={t("wc.preferredCodec")}
                      value={effectivePreferCodec}
                      onChange={(e) =>
                        updatePref("preferCodec", e.target.value as CodecPreference)
                      }
                      className="w-full rounded-md border border-neutral-700 bg-neutral-900 px-2 py-1.5 text-[11px] text-neutral-200 outline-none focus:border-amber-500"
                    >
                      <option value="auto">{t("common.auto")}</option>
                      {availableCodecs.map((codec) => (
                        <option key={codec} value={codec}>
                          {CODEC_LABELS[codec]}
                        </option>
                      ))}
                    </select>
                  </label>
                </div>

                {/* Column 3: Host Session & Security */}
                <div className="space-y-2.5 rounded-xl border border-neutral-800 bg-neutral-950/60 p-3">
                  <div className="text-[11px] font-semibold uppercase tracking-wide text-neutral-400">
                    {t("wc.sectionHost")}
                  </div>

                  <div className="space-y-1">
                    <div className="font-medium text-neutral-200">{t("wc.connectionMode")}</div>
                    <div
                      className="grid grid-cols-2 gap-1"
                      role="group"
                      aria-label={t("wc.connectionModeGroup")}
                    >
                      <button
                        type="button"
                        aria-pressed={prefs.transportMode === "auto"}
                        onClick={() => updatePref("transportMode", "auto")}
                        className={`truncate rounded-md px-1.5 py-1 text-[11px] font-medium ${
                          prefs.transportMode === "auto"
                            ? "bg-amber-500 text-neutral-950"
                            : "border border-neutral-700 bg-neutral-800 text-neutral-300 hover:border-amber-500/50"
                        }`}
                      >
                        {t("wc.connectionModeAuto")}
                      </button>
                      <button
                        type="button"
                        aria-pressed={prefs.transportMode === "relay"}
                        onClick={() => updatePref("transportMode", "relay")}
                        className={`truncate rounded-md px-1.5 py-1 text-[11px] font-medium ${
                          prefs.transportMode === "relay"
                            ? "bg-amber-500 text-neutral-950"
                            : "border border-neutral-700 bg-neutral-800 text-neutral-300 hover:border-amber-500/50"
                        }`}
                      >
                        {t("wc.connectionModeRelay")}
                      </button>
                    </div>
                    <div className="text-[10px] leading-snug text-neutral-400">
                      {t("wc.connectionModeDesc")}
                    </div>
                  </div>

                  <label className="flex cursor-pointer items-center justify-between gap-2">
                    <div>
                      <div className="font-medium text-neutral-200">{t("wc.clipboardAutoSync")}</div>
                      <div className="text-[10px] text-neutral-400">
                        {t("wc.clipboardAutoSyncDesc")}
                      </div>
                    </div>
                    <input
                      type="checkbox"
                      aria-label={t("wc.clipboardAutoSync")}
                      checked={prefs.clipboardSync}
                      onChange={(e) => updatePref("clipboardSync", e.target.checked)}
                      className="h-4 w-4 accent-amber-500"
                    />
                  </label>

                  <label className="flex cursor-pointer items-center justify-between gap-2">
                    <div>
                      <div className="font-medium text-neutral-200">{t("wc.lockOnDisconnect")}</div>
                      <div className="text-[10px] text-neutral-400">
                        {t("wc.lockOnDisconnectDesc")}
                      </div>
                    </div>
                    <input
                      type="checkbox"
                      aria-label={t("wc.lockOnDisconnect")}
                      checked={prefs.lockAfterSessionEnd}
                      onChange={(e) => updatePref("lockAfterSessionEnd", e.target.checked)}
                      className="h-4 w-4 accent-amber-500"
                    />
                  </label>

                  <label
                    className={`flex items-center justify-between gap-2 ${
                      phase === "connected" && permissions.blockInput !== false
                        ? "cursor-pointer"
                        : "cursor-not-allowed opacity-50"
                    }`}
                  >
                    <div>
                      <div className="font-medium text-neutral-200">{t("wc.blockRemoteInput")}</div>
                      <div className="text-[10px] text-neutral-400">
                        {permissions.blockInput === false
                          ? t("wc.disabledByHostPolicy")
                          : t("wc.blockRemoteInputDesc")}
                      </div>
                    </div>
                    <input
                      type="checkbox"
                      aria-label={t("wc.blockRemoteInput")}
                      disabled={phase !== "connected" || permissions.blockInput === false}
                      checked={blockInput}
                      onChange={handleToggleBlockInput}
                      className="h-4 w-4 accent-amber-500"
                    />
                  </label>

                  <label
                    className={`flex items-center justify-between gap-2 ${
                      phase === "connected" &&
                      permissions.privacyMode !== false &&
                      peerInfo?.privacyModeSupported !== false
                        ? "cursor-pointer"
                        : "cursor-not-allowed opacity-50"
                    }`}
                  >
                    <div>
                      <div className="font-medium text-neutral-200">{t("wc.privacyMode")}</div>
                      <div className="text-[10px] text-neutral-400">
                        {permissions.privacyMode === false
                          ? t("wc.disabledByHostPolicy")
                          : peerInfo?.privacyModeSupported === false
                            ? t("wc.privacyNotSupported")
                            : t("wc.privacyModeDesc")}
                      </div>
                    </div>
                    <input
                      type="checkbox"
                      aria-label={t("wc.privacyMode")}
                      disabled={
                        phase !== "connected" ||
                        permissions.privacyMode === false ||
                        peerInfo?.privacyModeSupported === false
                      }
                      checked={privacyMode}
                      onChange={handleTogglePrivacyMode}
                      className="h-4 w-4 accent-amber-500"
                    />
                  </label>
                </div>
              </div>

              {/* Session Actions & Feedback Strip */}
              <div className="flex flex-wrap items-center justify-between gap-2 border-t border-neutral-800 pt-2.5">
                <div className="flex flex-wrap items-center gap-1.5">
                  <button
                    type="button"
                    disabled={phase !== "connected"}
                    onClick={handleRefreshVideo}
                    className="inline-flex items-center gap-1 rounded-md border border-neutral-700 bg-neutral-800 px-2.5 py-1 text-[11px] font-medium text-neutral-200 hover:border-amber-500/50 disabled:cursor-not-allowed disabled:opacity-40"
                  >
                    <RefreshCw className="h-3 w-3" />
                    <span>{t("wc.refreshScreen")}</span>
                  </button>
                  <button
                    type="button"
                    disabled={!canWriteInput}
                    onClick={handleLockRemoteScreen}
                    className="inline-flex items-center gap-1 rounded-md border border-neutral-700 bg-neutral-800 px-2.5 py-1 text-[11px] font-medium text-neutral-200 hover:border-amber-500/50 disabled:cursor-not-allowed disabled:opacity-40"
                  >
                    <Lock className="h-3 w-3" />
                    <span>{t("wc.lockRemoteScreen")}</span>
                  </button>
                  <button
                    type="button"
                    disabled={!canWriteInput}
                    onClick={handleReleaseStuckKeys}
                    className="inline-flex items-center gap-1 rounded-md border border-neutral-700 bg-neutral-800 px-2.5 py-1 text-[11px] font-medium text-neutral-200 hover:border-amber-500/50 disabled:cursor-not-allowed disabled:opacity-40"
                  >
                    <Keyboard className="h-3 w-3" />
                    <span>{t("wc.releaseStuckKeys")}</span>
                  </button>
                  {hasSavedPassword && (
                    <button
                      type="button"
                      disabled={clearingSavedPassword}
                      onClick={() => void handleForgetSavedPassword()}
                      className="inline-flex items-center gap-1 rounded-md border border-rose-500/40 bg-rose-500/10 px-2.5 py-1 text-[11px] font-medium text-rose-300 hover:bg-rose-500/20 disabled:opacity-40"
                    >
                      <Trash2 className="h-3 w-3" />
                      <span>{t("wc.forgetSavedPassword")}</span>
                    </button>
                  )}
                </div>

                <button
                  type="button"
                  onClick={handleResetOptions}
                  className="inline-flex items-center gap-1 rounded-md border border-neutral-700 bg-neutral-800 px-2.5 py-1 text-[11px] font-medium text-neutral-300 hover:border-amber-500/50 hover:text-white"
                >
                  <RotateCcw className="h-3 w-3" />
                  <span>{t("wc.resetDefaults")}</span>
                </button>
              </div>

              {optionFeedback && (
                <div
                  role={optionFeedback.isError ? "alert" : "status"}
                  className={`text-[11px] ${
                    optionFeedback.isError ? "text-rose-300" : "text-amber-300"
                  }`}
                >
                  {optionFeedback.message}
                </div>
              )}
            </div>
          </div>
        )}

        {/* Clipboard Floating Popover (Manual Copy / Send Fallback) */}
        {clipboardOpen && (
          <div
            ref={clipboardPopoverRef}
            role="region"
            aria-label={t("wc.clipboardRegion")}
            onKeyDown={(e) => {
              if (e.key === "Escape") {
                e.stopPropagation();
                setClipboardOpen(false);
              }
            }}
            className="absolute right-3 top-3 z-30 max-h-[calc(100%-1.5rem)] w-[min(38rem,calc(100%-1.5rem))] overflow-y-auto rounded-2xl border border-neutral-700/80 bg-neutral-900/95 p-4 text-xs shadow-2xl backdrop-blur-md"
          >
            <div className="mb-3 flex items-center justify-between gap-2 border-b border-neutral-800 pb-2">
              <div className="flex items-center gap-2">
                <ClipboardIcon className="h-3.5 w-3.5 text-amber-400" />
                <span className="font-semibold text-white">{t("wc.clipboardTitle")}</span>
              </div>
              <button
                type="button"
                aria-label={t("wc.closeClipboard")}
                onClick={() => setClipboardOpen(false)}
                className="rounded-md border border-neutral-700 bg-neutral-800 p-1 text-neutral-300 hover:border-amber-500/50 hover:text-white"
              >
                <X className="h-3.5 w-3.5" />
              </button>
            </div>
            <div className="grid gap-3 md:grid-cols-2">
              <div className="space-y-1.5">
                <div className="flex items-center justify-between">
                  <span className="font-medium text-neutral-300">{t("wc.remoteClipboard")}</span>
                  <button
                    type="button"
                    disabled={!remoteClipboardText}
                    onClick={() => void handleManualCopyRemote()}
                    className="inline-flex items-center gap-1 rounded border border-neutral-700 bg-neutral-800 px-2 py-0.5 text-[11px] hover:border-amber-500/50 disabled:opacity-40"
                  >
                    <Copy className="h-3 w-3" />
                    {t("wc.copyLocally")}
                  </button>
                </div>
                <textarea
                  readOnly
                  rows={3}
                  value={remoteClipboardText}
                  placeholder={t("wc.remoteClipboardEmpty")}
                  className="w-full rounded-lg border border-neutral-700 bg-neutral-950 p-2 font-mono text-[11px] text-neutral-200 select-text"
                />
              </div>

              <div className="space-y-1.5">
                <div className="flex items-center justify-between">
                  <span className="font-medium text-neutral-300">{t("wc.sendTextToRemote")}</span>
                  <button
                    type="button"
                    disabled={!canWriteClipboard || !manualClipboardInput}
                    onClick={handleManualSendClipboard}
                    className="inline-flex items-center gap-1 rounded bg-amber-500 px-2 py-0.5 text-[11px] font-semibold text-neutral-950 hover:bg-amber-400 disabled:cursor-not-allowed disabled:opacity-40"
                  >
                    <Send className="h-3 w-3" />
                    {t("wc.sendToRemote")}
                  </button>
                </div>
                <textarea
                  rows={3}
                  disabled={!canWriteClipboard}
                  value={manualClipboardInput}
                  onChange={(e) => setManualClipboardInput(e.target.value)}
                  placeholder={
                    !permissions.clipboard
                      ? t("wc.clipboardDisabledByHost")
                      : viewOnly
                        ? t("wc.clipboardDisabledViewOnly")
                        : t("wc.clipboardSendPlaceholder")
                  }
                  className="w-full rounded-lg border border-neutral-700 bg-neutral-950 p-2 font-mono text-[11px] text-neutral-200 select-text disabled:opacity-50"
                />
              </div>
            </div>
            {(clipboardPermissionFallback || clipboardFeedback) && (
              <div
                role={clipboardFeedbackIsError ? "alert" : "status"}
                className={`mt-2 text-[11px] ${
                  clipboardFeedbackIsError ? "text-rose-300" : "text-amber-300"
                }`}
              >
                {clipboardFeedback ?? t("wc.clipboardFallbackNotice")}
              </div>
            )}
          </div>
        )}

        {/* Main Viewport Canvas Container */}
        <main
          className={`relative flex flex-1 items-center justify-center overflow-auto bg-black ${
            scaleMode === "actual" ? "items-start justify-start" : ""
          }`}
        >
        <div
          className={`relative ${
            scaleMode === "fit" ? "h-full w-full" : "inline-block"
          }`}
        >
          {/* Hidden native editable IME & keyboard target so real browsers can start CJK/IME
              composition while canvas renders the remote video surface (#1 & #5). */}
          <textarea
            ref={imeInputRef}
            data-testid="remote-input-target"
            aria-label={`Remote desktop keyboard and IME input for ${peerId}. Press Ctrl+Shift+\` (or Ctrl+Alt+Shift+Escape) to move focus back to the toolbar.`}
            autoCapitalize="off"
            autoComplete="off"
            autoCorrect="off"
            spellCheck={false}
            tabIndex={0}
            onBlur={(e) => {
              // Cancel any in-flight local IME buffer and immediately release held remote keys
              // whenever focus leaves the remote desktop (including clicking same-page toolbar buttons).
              e.currentTarget.value = "";
              if (pendingCompTimerRef.current !== null) {
                window.clearTimeout(pendingCompTimerRef.current);
                pendingCompTimerRef.current = null;
              }
              pendingCompCommitRef.current = "";
              lastCompEndAtRef.current = 0;
              const online =
                phaseRef.current === "connected" &&
                !viewOnlyRef.current &&
                permissionsRef.current.keyboard;
              inputCtrl.releaseAll({ sendToRemote: online });
            }}
            onCompositionStart={() => {
              if (pendingCompTimerRef.current !== null) {
                window.clearTimeout(pendingCompTimerRef.current);
                pendingCompTimerRef.current = null;
              }
              pendingCompCommitRef.current = "";
              if (!canWriteInput) return;
              inputCtrl.handleCompositionStart();
            }}
            onCompositionEnd={(e) => {
              // R2-P1-09: Deduplicate Safari/WebKit's trailing `input("insertText")` (which can
              // fire in the next macrotask after microtasks flush) by prefix-stripping the committed
              // string rather than dropping all input, and record timestamp for WebKit #165004.
              const committed = e.data;
              pendingCompCommitRef.current = committed;
              lastCompEndAtRef.current = performance.now();
              if (pendingCompTimerRef.current !== null) {
                window.clearTimeout(pendingCompTimerRef.current);
              }
              pendingCompTimerRef.current = window.setTimeout(() => {
                pendingCompTimerRef.current = null;
                pendingCompCommitRef.current = "";
                if (imeInputRef.current && !inputCtrl.isComposing()) {
                  imeInputRef.current.value = "";
                }
              }, 0);
              if (!canWriteInput) return;
              inputCtrl.handleCompositionEnd(committed);
            }}
            onInput={(e) => {
              const native = e.nativeEvent as InputEvent | undefined;
              const isComposingEvent = Boolean(
                native?.isComposing || inputCtrl.isComposing(),
              );
              if (isComposingEvent) {
                return;
              }
              let val = e.currentTarget.value;
              e.currentTarget.value = "";
              const pendingCommit = pendingCompCommitRef.current;
              if (pendingCommit) {
                pendingCompCommitRef.current = "";
                if (pendingCompTimerRef.current !== null) {
                  window.clearTimeout(pendingCompTimerRef.current);
                  pendingCompTimerRef.current = null;
                }
                if (val.startsWith(pendingCommit)) {
                  val = val.slice(pendingCommit.length);
                }
              }
              if (!canWriteInput || !val) return;
              const inputType = native?.inputType ?? "";
              if (
                inputType === "insertCompositionText" ||
                inputType === "insertFromComposition"
              ) {
                return;
              }
              inputCtrl.handleTextInput(val);
            }}
            onKeyDown={(e) => {
              if (!canWriteInput) return;
              const isComposingEvent = Boolean(
                e.nativeEvent?.isComposing ||
                  inputCtrl.isComposing() ||
                  e.key === "Process" ||
                  e.keyCode === 229,
              );
              if (isComposingEvent) {
                // Allow browser / OS IME to process candidate keys natively without leaking to remote
                return;
              }
              // R2-P1-09 (WebKit Bug #165004): Safari fires a stray non-composing `keydown("Enter")`
              // immediately after `compositionend` when confirming IME candidates with Enter.
              if (
                e.key === "Enter" &&
                lastCompEndAtRef.current > 0 &&
                performance.now() - lastCompEndAtRef.current < 50
              ) {
                e.preventDefault();
                lastCompEndAtRef.current = 0;
                return;
              }
              lastCompEndAtRef.current = 0;
              // P1-21: Cross-platform local keyboard escape out of remote capture back to toolbar.
              // `Ctrl+Shift+Backquote` is never intercepted by Windows/macOS/Linux; `Escape` combos
              // remain supported for muscle memory on platforms that pass them through.
              const isFocusEscape =
                (e.code === "Backquote" && e.ctrlKey && e.shiftKey && !e.altKey && !e.metaKey) ||
                (e.key === "Escape" && e.shiftKey && (e.ctrlKey || e.altKey));
              if (isFocusEscape) {
                e.preventDefault();
                inputCtrl.releaseAll({ sendToRemote: true });
                exitButtonRef.current?.focus();
                return;
              }
              e.preventDefault();
              inputCtrl.handleKeyDown({
                key: e.key,
                code: e.code,
                altKey: e.altKey,
                ctrlKey: e.ctrlKey,
                shiftKey: e.shiftKey,
                metaKey: e.metaKey,
                isComposing: false,
                keyCode: e.keyCode,
                getModifierState: (key) => e.nativeEvent.getModifierState(key),
              });
            }}
            onKeyUp={(e) => {
              if (!canWriteInput) return;
              const isComposingEvent = Boolean(
                e.nativeEvent?.isComposing ||
                  inputCtrl.isComposing() ||
                  e.key === "Process" ||
                  e.keyCode === 229,
              );
              if (isComposingEvent) {
                return;
              }
              e.preventDefault();
              inputCtrl.handleKeyUp({
                key: e.key,
                code: e.code,
                altKey: e.altKey,
                ctrlKey: e.ctrlKey,
                shiftKey: e.shiftKey,
                metaKey: e.metaKey,
                isComposing: false,
                keyCode: e.keyCode,
                getModifierState: (key) => e.nativeEvent.getModifierState(key),
              });
            }}
            className="pointer-events-none absolute left-0 top-0 h-6 w-6 resize-none overflow-hidden border-0 bg-transparent p-0 text-transparent caret-transparent opacity-0 outline-none"
          />

          <canvas
            key={`${peerId}:${sessionAttempt}`}
            ref={canvasRef}
            tabIndex={-1}
            aria-label={`Remote desktop canvas for ${peerId}`}
            onFocus={() => {
              imeInputRef.current?.focus({ preventScroll: true });
            }}
            onContextMenu={(e) => e.preventDefault()}
            onMouseMove={(e) => {
              if (!canWriteInput) return;
              const pt = computePoint(e.clientX, e.clientY);
              if (!pt) return;
              inputCtrl.handleMouseMove(
                pt.x,
                pt.y,
                extractModifiers(e, { swapCtrlMeta: prefsRef.current.swapCtrlMeta }),
              );
            }}
            onMouseDown={(e) => {
              // Prevent default so clicking the canvas keeps focus on the hidden IME textarea
              // (preserving held modifiers for Ctrl+Click / Shift+Click) and focuses it if blurred.
              e.preventDefault();
              if (optionsOpen) setOptionsOpen(false);
              if (clipboardOpen) setClipboardOpen(false);
              if (monitorOpen) setMonitorOpen(false);
              imeInputRef.current?.focus({ preventScroll: true });
              if (!canWriteInput) return;
              const pt = computePoint(e.clientX, e.clientY);
              if (!pt) return;
              inputCtrl.handleMouseDown(
                e.button,
                pt.x,
                pt.y,
                extractModifiers(e, { swapCtrlMeta: prefsRef.current.swapCtrlMeta }),
              );
            }}
            onMouseUp={(e) => {
              if (!canWriteInput) return;
              const pt = computePoint(e.clientX, e.clientY);
              if (!pt) return;
              inputCtrl.handleMouseUp(
                e.button,
                pt.x,
                pt.y,
                extractModifiers(e, { swapCtrlMeta: prefsRef.current.swapCtrlMeta }),
              );
            }}
            className={`outline-none ${
              scaleMode === "fit"
                ? "h-full w-full object-contain"
                : "max-w-none"
            } ${canWriteInput ? "cursor-default" : "cursor-not-allowed"}`}
          />

          {/* Separate Remote Cursor Overlay (#12 / PERF-09: imperative zero-rerender canvas) */}
          {phase === "connected" &&
            !activeDisplay.cursorEmbedded &&
            prefs.showRemoteCursor &&
            cursorOverlayReady && (
            <canvas
              ref={cursorCanvasRef}
              data-testid="remote-cursor"
              aria-hidden="true"
              className="pointer-events-none absolute left-0 top-0 z-10 select-none"
            />
          )}
        </div>

        {/* Connecting / Handshaking Overlay */}
        {(phase === "connecting_signal" ||
          phase === "connecting_webrtc" ||
          phase === "connecting_relay" ||
          phase === "handshaking_peer") && (
          <div className="absolute inset-0 z-20 flex items-center justify-center bg-neutral-950/85 backdrop-blur-sm">
            <div className="w-full max-w-sm rounded-2xl border border-neutral-800 bg-neutral-900 p-6 text-center shadow-2xl">
              <Loader2 className="mx-auto h-8 w-8 animate-spin text-amber-400" />
              <h2 className="mt-3 text-base font-semibold text-white">
                {t("wc.connectingTo", { target: displayTitle })}
              </h2>
              <p className="mt-1.5 text-xs text-neutral-400">{resolvedPhaseDetail}</p>
              <button
                type="button"
                onClick={onExit}
                className="mt-5 rounded-lg border border-neutral-700 bg-neutral-800 px-4 py-1.5 text-xs font-medium text-neutral-200 hover:border-amber-500/50"
              >
                {t("common.cancel")}
              </button>
            </div>
          </div>
        )}

        {/* Password / Manual Approval Modal */}
        {phase === "awaiting_password" && (
          <div className="absolute inset-0 z-20 flex items-center justify-center bg-neutral-950/85 p-4 backdrop-blur-sm">
            <form
              onSubmit={handlePasswordSubmit}
              className="w-full max-w-md rounded-2xl border border-neutral-800 bg-neutral-900 p-6 shadow-2xl"
            >
              <div className="flex items-center gap-2.5 text-amber-400">
                <KeyRound className="h-5 w-5" />
                <h2 className="text-base font-semibold text-white">
                  {t("wc.authRequired")}
                </h2>
              </div>
              <p className="mt-1.5 text-xs text-neutral-400">
                {t("wc.authPrompt", { peerId })}
              </p>

              {passwordError && (
                <div
                  role="alert"
                  className="mt-3 rounded-lg border border-rose-500/40 bg-rose-500/10 px-3 py-2 text-xs text-rose-300"
                >
                  {passwordError}
                </div>
              )}

              <label className="mt-4 block text-xs font-medium text-neutral-300">
                {t("wc.connectionPassword")}
                <input
                  type="password"
                  autoFocus
                  autoComplete="off"
                  value={passwordInput}
                  onChange={(e) => setPasswordInput(e.target.value)}
                  placeholder={t("wc.passwordPlaceholder")}
                  className="mt-1.5 w-full rounded-lg border border-neutral-700 bg-neutral-950 px-3 py-2 text-sm text-white outline-none focus:border-amber-500 select-text"
                />
              </label>

              <div className="mt-2.5 flex flex-wrap items-center justify-between gap-2 text-[11px] text-neutral-300">
                <label className="inline-flex cursor-pointer items-center gap-1.5">
                  <input
                    type="checkbox"
                    checked={rememberPassword}
                    onChange={(e) => setRememberPassword(e.target.checked)}
                    className="h-3.5 w-3.5 accent-amber-500"
                  />
                  <span>{t("wc.rememberPassword")}</span>
                </label>
                {hasSavedPassword && (
                  <button
                    type="button"
                    disabled={clearingSavedPassword}
                    onClick={() => void handleForgetSavedPassword()}
                    className="inline-flex items-center gap-1 text-[11px] text-rose-300 hover:text-rose-200 disabled:opacity-40"
                  >
                    <Trash2 className="h-3 w-3" />
                    <span>{t("wc.forgetSavedPassword")}</span>
                  </button>
                )}
              </div>

              {/* Quick Pre-Connect Options Summary */}
              <div className="mt-3 flex flex-wrap items-center justify-between gap-2 rounded-lg border border-neutral-800 bg-neutral-950/70 px-3 py-2 text-[11px] text-neutral-300">
                <label className="inline-flex cursor-pointer items-center gap-1.5">
                  <input
                    type="checkbox"
                    checked={prefs.invertWheel}
                    onChange={(e) => updatePref("invertWheel", e.target.checked)}
                    className="h-3.5 w-3.5 accent-amber-500"
                  />
                  <span>{t("wc.quickInvertWheel")}</span>
                </label>
                <div className="flex items-center gap-2 text-[10px] text-neutral-400">
                  <span>
                    {t("wc.quickQuality", {
                      quality: t(
                        prefs.imageQuality === "low"
                          ? "wc.qualityLow"
                          : prefs.imageQuality === "best"
                            ? "wc.qualityBest"
                            : "wc.qualityBalanced",
                      ),
                    })}
                  </span>
                  <span>·</span>
                  <button
                    ref={moreOptionsBtnRef}
                    type="button"
                    onClick={() => {
                      setClipboardOpen(false);
                      setOptionsOpen((v) => !v);
                    }}
                    className="font-medium text-amber-400 hover:text-amber-300"
                  >
                    {t("wc.moreOptions")}
                  </button>
                </div>
              </div>

              <div className="mt-5 flex flex-wrap items-center justify-between gap-2">
                <button
                  type="button"
                  onClick={handleRequestManualApproval}
                  className="rounded-lg border border-neutral-700 bg-neutral-800 px-3 py-2 text-xs font-medium text-neutral-200 hover:border-amber-500/50"
                >
                  {t("wc.requestHostApproval")}
                </button>
                <div className="flex items-center gap-2">
                  <button
                    type="button"
                    onClick={onExit}
                    className="rounded-lg border border-neutral-700 bg-neutral-800 px-3 py-2 text-xs font-medium text-neutral-300 hover:text-white"
                  >
                    {t("common.cancel")}
                  </button>
                  <button
                    type="submit"
                    className="rounded-lg bg-amber-500 px-4 py-2 text-xs font-semibold text-neutral-950 hover:bg-amber-400"
                  >
                    {t("wc.connect")}
                  </button>
                </div>
              </div>
            </form>
          </div>
        )}

        {/* Waiting for Manual Host Approval */}
        {phase === "awaiting_approval" && (
          <div className="absolute inset-0 z-20 flex items-center justify-center bg-neutral-950/85 p-4 backdrop-blur-sm">
            <div className="w-full max-w-sm rounded-2xl border border-neutral-800 bg-neutral-900 p-6 text-center shadow-2xl">
              <Loader2 className="mx-auto h-8 w-8 animate-spin text-amber-400" />
              <h2 className="mt-3 text-base font-semibold text-white">
                {t("wc.waitingApprovalTitle")}
              </h2>
              <p className="mt-1.5 text-xs text-neutral-400">
                {t("wc.waitingApprovalDesc", { peerId })}
              </p>
              <button
                type="button"
                onClick={onExit}
                className="mt-5 rounded-lg border border-neutral-700 bg-neutral-800 px-4 py-1.5 text-xs font-medium text-neutral-200 hover:border-amber-500/50"
              >
                {t("common.cancel")}
              </button>
            </div>
          </div>
        )}

        {/* Disconnected / Error Overlay */}
        {(phase === "error" || phase === "disconnected") && (
          <div className="absolute inset-0 z-20 flex items-center justify-center bg-neutral-950/85 p-4 backdrop-blur-sm">
            <div
              role={phase === "error" ? "alert" : "status"}
              className="w-full max-w-md rounded-2xl border border-neutral-800 bg-neutral-900 p-6 shadow-2xl"
            >
              <div
                className={`flex items-center gap-2.5 ${
                  phase === "error" ? "text-rose-400" : "text-neutral-300"
                }`}
              >
                <AlertTriangle className="h-5 w-5 shrink-0" />
                <h2 className="text-base font-semibold text-white">
                  {phase === "error" ? t("wc.connErrorTitle") : t("wc.disconnectedTitle")}
                </h2>
              </div>
              <p className="mt-2 text-xs text-neutral-300">
                {terminalMessage || resolvedPhaseDetail}
              </p>
              <div className="mt-5 flex items-center justify-end gap-2">
                <button
                  type="button"
                  onClick={onExit}
                  className="inline-flex items-center gap-1.5 rounded-lg border border-neutral-700 bg-neutral-800 px-3.5 py-2 text-xs font-medium text-neutral-200 hover:border-amber-500/50"
                >
                  <ArrowLeft className="h-3.5 w-3.5" />
                  {t("wc.backToConsole")}
                </button>
                <button
                  type="button"
                  onClick={handleReconnect}
                  className="inline-flex items-center gap-1.5 rounded-lg bg-amber-500 px-4 py-2 text-xs font-semibold text-neutral-950 hover:bg-amber-400"
                >
                  <RefreshCw className="h-3.5 w-3.5" />
                  {t("wc.reconnect")}
                </button>
              </div>
            </div>
          </div>
        )}
      </main>
      </div>
    </div>
  );
}
