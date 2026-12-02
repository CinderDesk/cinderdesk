/**
 * Browser WebCodecs decoding & OffscreenCanvas rendering pipeline (P3-3 / P2-07 / R13).
 *
 * Key invariants:
 * - Probes real multi-profile `VideoDecoder.isConfigSupported` capabilities before login.
 * - Parses H.264 Annex-B SPS NAL units to construct exact `avc1.PPCCLL` codec strings.
 * - Monitors `VideoDecoder.decodeQueueSize > 6`, drops delta frames, sets `needsKeyframe = true`,
 *   and requests throttled `Misc::RefreshVideo` at most once every 2000ms (R13).
 * - Filters stale frames by both `activeDisplay` and monotonic `outputGeneration` across display
 *   or codec switches, and unconditionally calls `frame.close()` on every decoded frame.
 */

import {
  Chroma,
  PreferCodec,
  type SupportedDecoding,
  type VideoCodecKind,
  type VideoFrame as ProtoVideoFrame,
} from "./proto";

export const DECODE_QUEUE_DROP_THRESHOLD = 6;
export const REFRESH_VIDEO_THROTTLE_MS = 2000;

export interface VideoDecoderLike {
  readonly state: string;
  readonly decodeQueueSize: number;
  configure(config: VideoDecoderConfig): void;
  decode(chunk: EncodedVideoChunk): void;
  flush?(): Promise<void>;
  reset?(): void;
  close(): void;
}

export interface VideoFrameLike {
  readonly displayWidth: number;
  readonly displayHeight: number;
  readonly codedWidth?: number;
  readonly codedHeight?: number;
  close(): void;
}

export interface Canvas2DContextLike {
  drawImage(image: unknown, dx: number, dy: number, dWidth?: number, dHeight?: number): void;
}

export interface OffscreenCanvasLike {
  width: number;
  height: number;
  getContext(contextId: "2d", options?: { alpha?: boolean }): Canvas2DContextLike | null;
}

export type VideoDecoderFactory = (init: {
  output: (frame: VideoFrameLike) => void;
  error: (err: Error) => void;
}) => VideoDecoderLike;

export type EncodedVideoChunkFactory = (init: {
  type: "key" | "delta";
  timestamp: number;
  data: Uint8Array;
}) => EncodedVideoChunk;

export interface CodecProbeResult {
  supportedDecoding: SupportedDecoding;
  supportedCodecs: VideoCodecKind[];
  /** Exact WebCodecs codec profile string that passed `isConfigSupported` for each codec (#04). */
  preferredCodecStrings: Partial<Record<VideoCodecKind, string>>;
}

const CODEC_PROBE_PROFILES: Record<VideoCodecKind, readonly string[]> = {
  vp9: ["vp09.00.10.08", "vp09.00.31.08"],
  h264: ["avc1.42E01F", "avc1.4D401F", "avc1.640028"],
  av1: ["av01.0.04M.08"],
  vp8: ["vp8"],
  h265: ["hvc1.1.6.L93.B0", "hev1.1.6.L93.B0"],
};

export type IsConfigSupportedFn = (
  config: VideoDecoderConfig,
) => Promise<{ supported?: boolean }>;

/**
 * Probes multi-profile WebCodecs support and produces a RustDesk `SupportedDecoding` payload.
 */
export async function probeSupportedDecoding(
  isConfigSupported?: IsConfigSupportedFn,
): Promise<CodecProbeResult> {
  const probeFn: IsConfigSupportedFn | null =
    isConfigSupported ??
    (typeof VideoDecoder !== "undefined" &&
    typeof VideoDecoder.isConfigSupported === "function"
      ? (cfg) => VideoDecoder.isConfigSupported(cfg)
      : null);

  const supportedCodecs: VideoCodecKind[] = [];
  const preferredCodecStrings: Partial<Record<VideoCodecKind, string>> = {};
  if (!probeFn) {
    return {
      supportedDecoding: {
        abilityVp9: 0,
        abilityH264: 0,
        abilityH265: 0,
        abilityVp8: 0,
        abilityAv1: 0,
        prefer: PreferCodec.Auto,
        preferChroma: Chroma.I420,
      },
      supportedCodecs,
      preferredCodecStrings,
    };
  }

  for (const codec of ["vp9", "h264", "av1", "vp8", "h265"] as const) {
    let matchedProfile: string | null = null;
    for (const profile of CODEC_PROBE_PROFILES[codec]) {
      try {
        const res = await probeFn({
          codec: profile,
          codedWidth: 1280,
          codedHeight: 720,
          optimizeForLatency: true,
        });
        if (res.supported) {
          matchedProfile = profile;
          break;
        }
      } catch {
        // Unsupported profile on this browser/GPU
      }
    }
    if (matchedProfile) {
      supportedCodecs.push(codec);
      preferredCodecStrings[codec] = matchedProfile;
    }
  }

  const has = (c: VideoCodecKind) => (supportedCodecs.includes(c) ? 1 : 0);
  const prefer = supportedCodecs.includes("vp9")
    ? PreferCodec.VP9
    : supportedCodecs.includes("h264")
      ? PreferCodec.H264
      : supportedCodecs.includes("av1")
        ? PreferCodec.AV1
        : supportedCodecs.includes("vp8")
          ? PreferCodec.VP8
          : supportedCodecs.includes("h265")
            ? PreferCodec.H265
            : PreferCodec.Auto;

  return {
    supportedDecoding: {
      abilityVp9: has("vp9"),
      abilityH264: has("h264"),
      abilityH265: has("h265"),
      abilityVp8: has("vp8"),
      abilityAv1: has("av1"),
      prefer,
      preferChroma: Chroma.I420,
    },
    supportedCodecs,
    preferredCodecStrings,
  };
}

function hex2(b: number): string {
  return (b & 0xff).toString(16).padStart(2, "0");
}

/**
 * Parses an H.264 Annex-B bitstream (`00 00 01` / `00 00 00 01` start codes) to locate an SPS
 * NAL unit (`nal_unit_type === 7`) and construct the exact WebCodecs `avc1.PPCCLL` codec string.
 */
export function extractH264AvcCodecString(annexB: Uint8Array): string | null {
  const len = annexB.byteLength;
  let i = 0;
  while (i + 4 < len) {
    let nalStart = -1;
    if (
      annexB[i] === 0 &&
      annexB[i + 1] === 0 &&
      annexB[i + 2] === 1
    ) {
      nalStart = i + 3;
      i += 3;
    } else if (
      i + 5 < len &&
      annexB[i] === 0 &&
      annexB[i + 1] === 0 &&
      annexB[i + 2] === 0 &&
      annexB[i + 3] === 1
    ) {
      nalStart = i + 4;
      i += 4;
    } else {
      i++;
      continue;
    }

    if (nalStart + 3 >= len) break;
    const nalType = annexB[nalStart]! & 0x1f;
    if (nalType === 7) {
      // SPS bytes: [nalHeader, profile_idc, constraint_set_flags, level_idc]
      const profileIdc = annexB[nalStart + 1]!;
      const constraints = annexB[nalStart + 2]!;
      const levelIdc = annexB[nalStart + 3]!;
      return `avc1.${hex2(profileIdc)}${hex2(constraints)}${hex2(levelIdc)}`;
    }
  }
  return null;
}

/**
 * Converts a RustDesk `EncodedVideoFrame.pts` (milliseconds on wire) to WebCodecs microseconds,
 * ensuring strictly non-negative, monotonic timestamps.
 */
export function normalizePtsMicros(pts: bigint, fallbackMicros: number): number {
  if (pts <= 0n) {
    return fallbackMicros;
  }
  const micros = pts * 1000n;
  if (micros > BigInt(Number.MAX_SAFE_INTEGER)) {
    return fallbackMicros;
  }
  return Number(micros);
}

function resolveCodecStringFor(
  codec: VideoCodecKind,
  data: Uint8Array,
  preferred?: Partial<Record<VideoCodecKind, string>>,
): string {
  switch (codec) {
    case "h264":
      return extractH264AvcCodecString(data) ?? preferred?.h264 ?? "avc1.42e01f";
    case "vp9":
      return preferred?.vp9 ?? "vp09.00.10.08";
    case "vp8":
      return preferred?.vp8 ?? "vp8";
    case "av1":
      return preferred?.av1 ?? "av01.0.04M.08";
    case "h265":
      return preferred?.h265 ?? "hvc1.1.6.L93.B0";
  }
}

function defaultVideoDecoderFactory(init: {
  output: (frame: VideoFrameLike) => void;
  error: (err: Error) => void;
}): VideoDecoderLike {
  return new VideoDecoder({
    output: (f) => init.output(f as unknown as VideoFrameLike),
    error: (e) => init.error(e instanceof Error ? e : new Error(String(e))),
  }) as unknown as VideoDecoderLike;
}

function defaultChunkFactory(init: {
  type: "key" | "delta";
  timestamp: number;
  data: Uint8Array;
}): EncodedVideoChunk {
  return new EncodedVideoChunk(init);
}

export interface RendererStatsSnapshot {
  codec: string;
  width: number;
  height: number;
  fps: number;
  decodeQueueSize: number;
  droppedDeltaFrames: number;
  droppedStaleDisplayFrames: number;
  droppedStaleGenFrames: number;
}

export class WebCodecsRenderer {
  private readonly canvas: OffscreenCanvasLike;
  private readonly ctx: Canvas2DContextLike;
  private readonly createDecoder: VideoDecoderFactory;
  private readonly createChunk: EncodedVideoChunkFactory;
  private readonly onRequestRefreshVideo: () => void;
  private readonly onError?: (err: Error) => void;
  private readonly onFatalError?: (err: Error) => void;
  private readonly preferredCodecStrings: Partial<Record<VideoCodecKind, string>>;
  private readonly nowMs: () => number;
  private readonly setTimer: (cb: () => void, ms: number) => ReturnType<typeof setTimeout>;
  private readonly clearTimer: (id: ReturnType<typeof setTimeout>) => void;

  private decoder: VideoDecoderLike | null = null;
  private activeConfigKey: string | null = null;
  private activeCodec: VideoCodecKind | null = null;
  private activeCodecString = "";
  private activeCodecLabel = "";
  private activeDisplay = 0;
  private outputGeneration = 0;
  private needsKeyframe = true;
  private consecutiveDecodeErrors = 0;
  private keyframeAttemptGen = 0;
  private lastFailureAttemptGen = -1;
  private lastRefreshRequestMs = 0;
  private refreshRetryTimer: ReturnType<typeof setTimeout> | null = null;
  private syntheticTimestampUs = 0;
  private lastDecodedTsUs = -1;

  private renderedWidth = 0;
  private renderedHeight = 0;
  private framesSinceSample = 0;
  private droppedDeltaFrames = 0;
  private droppedStaleDisplayFrames = 0;
  private droppedStaleGenFrames = 0;
  private closed = false;

  constructor(opts: {
    canvas: OffscreenCanvasLike;
    initialDisplay?: number;
    preferredCodecStrings?: Partial<Record<VideoCodecKind, string>>;
    onRequestRefreshVideo: () => void;
    onError?: (err: Error) => void;
    onFatalError?: (err: Error) => void;
    createDecoder?: VideoDecoderFactory;
    createChunk?: EncodedVideoChunkFactory;
    nowMs?: () => number;
    setTimer?: (cb: () => void, ms: number) => ReturnType<typeof setTimeout>;
    clearTimer?: (id: ReturnType<typeof setTimeout>) => void;
  }) {
    const ctx = opts.canvas.getContext("2d", { alpha: false });
    if (!ctx) {
      throw new Error("Failed to acquire 2D context on OffscreenCanvas");
    }
    this.canvas = opts.canvas;
    this.ctx = ctx;
    this.activeDisplay = opts.initialDisplay ?? 0;
    this.preferredCodecStrings = opts.preferredCodecStrings ?? {};
    this.onRequestRefreshVideo = opts.onRequestRefreshVideo;
    this.onError = opts.onError;
    this.onFatalError = opts.onFatalError;
    this.createDecoder = opts.createDecoder ?? defaultVideoDecoderFactory;
    this.createChunk = opts.createChunk ?? defaultChunkFactory;
    this.nowMs = opts.nowMs ?? (() => Date.now());
    this.setTimer = opts.setTimer ?? ((cb, ms) => globalThis.setTimeout(cb, ms));
    this.clearTimer = opts.clearTimer ?? ((id) => globalThis.clearTimeout(id));
  }

  getActiveDisplay(): number {
    return this.activeDisplay;
  }

  getOutputGeneration(): number {
    return this.outputGeneration;
  }

  isAwaitingKeyframe(): boolean {
    return this.needsKeyframe;
  }

  /**
   * Switches active display, invalidates all in-flight async outputs via `outputGeneration++`,
   * resets the decoder, and requires a fresh keyframe for the new display.
   */
  switchDisplay(displayIndex: number): void {
    this.activeDisplay = displayIndex;
    this.outputGeneration += 1;
    this.needsKeyframe = true;
    this.clearRefreshRetryTimer();
    this.closeCurrentDecoder();
  }

  decodeVideoFrame(vf: ProtoVideoFrame): void {
    if (this.closed) return;
    if (vf.codec === "unsupported" || vf.frames.length === 0) return;

    // Filter out residual frames belonging to a previously active display (P2-07).
    if (vf.display !== this.activeDisplay) {
      this.droppedStaleDisplayFrames += vf.frames.length;
      return;
    }

    for (const frame of vf.frames) {
      if (frame.data.byteLength === 0) continue;

      // Congestion control (R13): if WebCodecs decode queue exceeds 6 frames, drop delta frames,
      // latch `needsKeyframe = true`, and request a throttled `Misc::RefreshVideo` every 2s.
      const queueSize = this.decoder?.decodeQueueSize ?? 0;
      if (!frame.key && queueSize > DECODE_QUEUE_DROP_THRESHOLD) {
        this.droppedDeltaFrames += 1;
        this.needsKeyframe = true;
        this.maybeRequestRefreshVideo();
        continue;
      }

      if (this.needsKeyframe && !frame.key) {
        this.droppedDeltaFrames += 1;
        this.maybeRequestRefreshVideo();
        continue;
      }

      if (frame.key) {
        this.keyframeAttemptGen += 1;
        if (!this.ensureConfigured(vf.codec, frame.data)) {
          return;
        }
      } else if (
        !this.decoder ||
        this.decoder.state === "closed" ||
        (this.activeCodec !== null && this.activeCodec !== vf.codec)
      ) {
        // R4-P2-02: Drop cross-codec delta frames (e.g. H.264 delta arriving while VP9 decoder
        // is active during a live codec switch) and wait for a fresh keyframe for the new codec.
        this.droppedDeltaFrames += 1;
        this.needsKeyframe = true;
        this.maybeRequestRefreshVideo();
        continue;
      }

      if (!this.decoder || this.decoder.state === "closed") {
        continue;
      }

      this.syntheticTimestampUs += 16_667;
      let tsUs = normalizePtsMicros(frame.pts, this.syntheticTimestampUs);
      if (tsUs <= this.lastDecodedTsUs) {
        tsUs = this.lastDecodedTsUs + 1;
      }
      this.lastDecodedTsUs = tsUs;
      try {
        const chunk = this.createChunk({
          type: frame.key ? "key" : "delta",
          timestamp: tsUs,
          data: frame.data,
        });
        if (frame.key) {
          // Clear before `decode()` so any synchronous `error` callback or throw inside
          // `decode()` cleanly re-latches `needsKeyframe = true` via `handleDecodeFailure`.
          this.needsKeyframe = false;
        }
        this.decoder.decode(chunk);
      } catch (err) {
        const error = err instanceof Error ? err : new Error(String(err));
        this.handleDecodeFailure(error, this.activeCodecString || vf.codec);
        if (this.consecutiveDecodeErrors >= 3) {
          return;
        }
      }
    }
  }

  sampleTelemetryAndResetFps(): RendererStatsSnapshot {
    const fps = this.framesSinceSample;
    this.framesSinceSample = 0;
    return {
      codec: this.activeCodecLabel,
      width: this.renderedWidth,
      height: this.renderedHeight,
      fps,
      decodeQueueSize: this.decoder?.decodeQueueSize ?? 0,
      droppedDeltaFrames: this.droppedDeltaFrames,
      droppedStaleDisplayFrames: this.droppedStaleDisplayFrames,
      droppedStaleGenFrames: this.droppedStaleGenFrames,
    };
  }

  close(): void {
    this.closed = true;
    this.outputGeneration += 1;
    this.clearRefreshRetryTimer();
    this.closeCurrentDecoder();
  }

  private clearRefreshRetryTimer(): void {
    if (this.refreshRetryTimer !== null) {
      this.clearTimer(this.refreshRetryTimer);
      this.refreshRetryTimer = null;
    }
  }

  private scheduleRefreshRetry(delayMs: number): void {
    if (this.closed || !this.needsKeyframe || this.refreshRetryTimer !== null) return;
    this.refreshRetryTimer = this.setTimer(() => {
      this.refreshRetryTimer = null;
      if (this.closed || !this.needsKeyframe) return;
      this.lastRefreshRequestMs = this.nowMs();
      this.onRequestRefreshVideo();
      // R2-P1-12: Re-arm continuous retry until a valid keyframe is decoded and output() clears it.
      this.scheduleRefreshRetry(REFRESH_VIDEO_THROTTLE_MS);
    }, Math.max(1, delayMs));
  }

  private maybeRequestRefreshVideo(): void {
    if (this.closed) return;
    const now = this.nowMs();
    const elapsed = now - this.lastRefreshRequestMs;
    if (elapsed >= REFRESH_VIDEO_THROTTLE_MS) {
      this.clearRefreshRetryTimer();
      this.lastRefreshRequestMs = now;
      this.onRequestRefreshVideo();
      // R2-P1-12: Always arm a retry timer while needsKeyframe is true so a dropped
      // RefreshVideo or idle static desktop recovers automatically without waiting for traffic.
      this.scheduleRefreshRetry(REFRESH_VIDEO_THROTTLE_MS);
      return;
    }
    this.scheduleRefreshRetry(REFRESH_VIDEO_THROTTLE_MS - elapsed);
  }

  private handleDecodeFailure(err: Error, codecString: string): void {
    // P1-20: Close the faulted decoder immediately so trailing delta frames in the same batch
    // do not cascade into extra synchronous failures, and count at most 1 error per keyframe attempt.
    this.closeCurrentDecoder();
    this.needsKeyframe = true;
    if (this.lastFailureAttemptGen !== this.keyframeAttemptGen) {
      this.lastFailureAttemptGen = this.keyframeAttemptGen;
      this.consecutiveDecodeErrors += 1;
    }
    this.onError?.(err);
    if (this.consecutiveDecodeErrors >= 3) {
      this.clearRefreshRetryTimer();
      this.onFatalError?.(
        new Error(`Video decoder failed for ${codecString}: ${err.message}`),
      );
      return;
    }
    this.maybeRequestRefreshVideo();
  }

  private closeCurrentDecoder(): void {
    const prev = this.decoder;
    this.decoder = null;
    this.activeConfigKey = null;
    this.activeCodec = null;
    this.activeCodecString = "";
    this.lastDecodedTsUs = -1;
    if (prev && prev.state !== "closed") {
      try {
        prev.close();
      } catch {
        // ignore
      }
    }
  }

  private ensureConfigured(codec: VideoCodecKind, keyframeData: Uint8Array): boolean {
    const codecString = resolveCodecStringFor(
      codec,
      keyframeData,
      this.preferredCodecStrings,
    );
    const configKey = `${codec}:${codecString}`;

    if (
      this.decoder &&
      this.decoder.state === "configured" &&
      this.activeConfigKey === configKey
    ) {
      return true;
    }

    // Recreate decoder on codec/profile switch with incremented outputGeneration so late
    // outputs from the old decoder instance are discarded safely.
    this.outputGeneration += 1;
    this.closeCurrentDecoder();

    const myGen = this.outputGeneration;
    const decoder = this.createDecoder({
      output: (videoFrame) => {
        try {
          if (this.closed || myGen !== this.outputGeneration) {
            this.droppedStaleGenFrames += 1;
            return;
          }
          const w = videoFrame.displayWidth || videoFrame.codedWidth || 0;
          const h = videoFrame.displayHeight || videoFrame.codedHeight || 0;
          if (w > 0 && h > 0) {
            if (this.canvas.width !== w || this.canvas.height !== h) {
              this.canvas.width = w;
              this.canvas.height = h;
            }
            this.renderedWidth = w;
            this.renderedHeight = h;
            this.ctx.drawImage(videoFrame, 0, 0, w, h);
            this.framesSinceSample += 1;
            this.consecutiveDecodeErrors = 0;
            this.lastFailureAttemptGen = -1;
            if (!this.needsKeyframe) {
              this.clearRefreshRetryTimer();
            }
          }
        } finally {
          videoFrame.close();
        }
      },
      error: (err) => {
        if (this.closed || myGen !== this.outputGeneration) return;
        this.handleDecodeFailure(err, codecString);
      },
    });

    const config: VideoDecoderConfig = {
      codec: codecString,
      optimizeForLatency: true,
    };
    if (codec === "h264") {
      // Annex-B start-code stream (no AVCC description box)
      (config as VideoDecoderConfig & { avc?: { format: string } }).avc = {
        format: "annexb",
      };
    } else if (codec === "h265") {
      // Annex-B start-code stream (no HVCC description box)
      (config as VideoDecoderConfig & { hevc?: { format: string } }).hevc = {
        format: "annexb",
      };
    }

    let effectiveCodecString = codecString;
    try {
      decoder.configure(config);
    } catch (err) {
      const fallbackH264 = this.preferredCodecStrings.h264 ?? "avc1.42e01f";
      let configuredWithFallback = false;
      if (codec === "h264" && codecString.toLowerCase() !== fallbackH264.toLowerCase()) {
        try {
          decoder.configure({
            ...config,
            codec: fallbackH264,
          });
          effectiveCodecString = fallbackH264;
          configuredWithFallback = true;
        } catch {
          // Fall through to fatal error reporting below
        }
      }
      if (!configuredWithFallback) {
        try {
          decoder.close();
        } catch {
          // ignore
        }
        const fatal =
          err instanceof Error
            ? new Error(`Failed to configure video decoder (${codecString}): ${err.message}`)
            : new Error(`Failed to configure video decoder (${codecString}): ${String(err)}`);
        this.onFatalError?.(fatal);
        return false;
      }
    }
    this.decoder = decoder;
    this.activeConfigKey = configKey;
    this.activeCodec = codec;
    this.activeCodecString = effectiveCodecString;
    this.activeCodecLabel = codec.toUpperCase();
    return true;
  }
}
