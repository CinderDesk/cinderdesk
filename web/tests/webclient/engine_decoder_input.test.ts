import nacl from "tweetnacl";
import { describe, expect, it, vi } from "vitest";
import { deriveWebClientSessionId } from "../../src/lib/webclientSessionId";
import {
  KX_VERSION_LATEST,
  StreamCipher,
  computeLoginPasswordHash,
  encodeBase64,
} from "../../src/webclient/crypto";
import {
  WebCodecsRenderer,
  extractH264AvcCodecString,
  probeSupportedDecoding,
  type VideoDecoderLike,
  type VideoFrameLike,
} from "../../src/webclient/decoder";
import {
  ClipboardSyncController,
} from "../../src/webclient/clipboard";
import {
  InputSessionController,
  MOUSE_BTN_LEFT,
  MOUSE_TYPE_DOWN,
  MOUSE_TYPE_MOVE,
  MOUSE_TYPE_UP,
  makeMouseMask,
  mapClientPointToDisplay,
  mapDomKey,
} from "../../src/webclient/input";
import {
  BlockInputState,
  BoolOption,
  ClipboardFormat,
  ControlKey,
  ImageQuality,
  KeyboardMode,
  Permission,
  PreferCodec,
  PrivacyModeState,
  decodePeerMessage,
  decodeRendezvousMessage,
  encodeIdPk,
  type KeyEventMsg,
  type MouseEventMsg,
  encodePeerMessage,
  encodeRendezvousMessage,
} from "../../src/webclient/proto";
import type { WorkerToMainMessage } from "../../src/webclient/protocol";
import {
  type BinaryWebSocketLike,
  performWebClientSignaling,
} from "../../src/webclient/signaling";
import {
  WebClientSessionEngine,
  decodeCursorColors,
  truncateUtf8Bytes,
} from "../../src/webclient/sessionEngine";
import { precheckAllZstdFrames } from "../../src/webclient/zstd";

class FakeWebSocket implements BinaryWebSocketLike {
  binaryType = "arraybuffer";
  readyState = 1;
  onopen: ((ev: unknown) => void) | null = null;
  onmessage: ((ev: { data: unknown }) => void) | null = null;
  onerror: ((ev: unknown) => void) | null = null;
  onclose: ((ev: { code?: number; reason?: string }) => void) | null = null;
  sent: Uint8Array[] = [];
  closed = false;

  send(data: Uint8Array | ArrayBuffer): void {
    const bytes = data instanceof Uint8Array ? data.slice() : new Uint8Array(data).slice();
    this.sent.push(bytes);
    this.onSend?.(bytes);
  }

  close(code = 1000, reason = ""): void {
    if (this.closed) return;
    this.closed = true;
    this.readyState = 3;
    this.onclose?.({ code, reason });
  }

  emitOpen(): void {
    this.onopen?.({});
  }

  emitBinary(bytes: Uint8Array): void {
    this.onmessage?.({ data: bytes.buffer.slice(bytes.byteOffset, bytes.byteOffset + bytes.byteLength) });
  }

  onSend?: (bytes: Uint8Array) => void;
}

function makeServerKeyExchangeFrame(
  serverSignKp: nacl.SignKeyPair,
  srvBoxKp: nacl.BoxKeyPair,
  version = 1,
): { frame: Uint8Array; advertisedPk: Uint8Array } {
  const advPk = srvBoxKp.publicKey.slice();
  if (version > 0) advPk[31] = (advPk[31] ?? 0) | 0x80;
  else advPk[31] = (advPk[31] ?? 0) & 0x7f;

  const signedPk = nacl.sign(advPk, serverSignKp.secretKey);
  let signedParams: Uint8Array = new Uint8Array(0);
  if (version > 0) {
    // KxParams { pk: 1, version: 2 } prefixed with "rdkx-params"
    const domain = new TextEncoder().encode("rdkx-params");
    const paramsWire = new Uint8Array(2 + advPk.byteLength + 2);
    paramsWire[0] = 0x0a;
    paramsWire[1] = advPk.byteLength;
    paramsWire.set(advPk, 2);
    paramsWire[2 + advPk.byteLength] = 0x10;
    paramsWire[3 + advPk.byteLength] = version;
    const payload = new Uint8Array(domain.byteLength + paramsWire.byteLength);
    payload.set(domain, 0);
    payload.set(paramsWire, domain.byteLength);
    signedParams = nacl.sign(payload, serverSignKp.secretKey);
  }
  const frame = encodeRendezvousMessage({
    type: "key_exchange",
    value: { keys: [signedPk], version, signedParams },
  });
  return { frame, advertisedPk: advPk };
}

function completeServerSideKx(
  clientReplyBytes: Uint8Array,
  srvBoxKp: nacl.BoxKeyPair,
  advertisedPk: Uint8Array,
  advertisedVersion: number,
): StreamCipher {
  const msg = decodeRendezvousMessage(clientReplyBytes);
  if (msg.type !== "key_exchange") throw new Error("expected key_exchange");
  const cliPk = msg.value.keys[0]!;
  const sealed = msg.value.keys[1]!;
  const sym = nacl.box.open(sealed, new Uint8Array(24), cliPk, srvBoxKp.secretKey);
  if (!sym) throw new Error("server box open failed");
  return msg.value.version === 0
    ? StreamCipher.newV0(sym)
    : StreamCipher.newV1Split(sym, false, {
        initiatorPk: cliPk,
        responderPk: advertisedPk,
        advertised: advertisedVersion,
        picked: msg.value.version,
      });
}

describe("P3-3 Signaling, WebCodecs Decoder, Session Engine & Input Controller", () => {
  it("extracts exact H.264 avc1.PPCCLL from 3-byte and 4-byte Annex-B SPS NAL units", () => {
    // 4-byte start code + High profile 100 (0x64), constraint 0x00, level 4.0 (0x28)
    const high40 = new Uint8Array([0, 0, 0, 1, 0x67, 0x64, 0x00, 0x28, 0xac, 0xd9]);
    expect(extractH264AvcCodecString(high40)).toBe("avc1.640028");

    // AUD NAL followed by 3-byte start code + Baseline profile 66 (0x42), 0xe0, level 3.1 (0x1f)
    const baseline31 = new Uint8Array([0, 0, 1, 0x09, 0x10, 0, 0, 1, 0x67, 0x42, 0xe0, 0x1f, 0x99]);
    expect(extractH264AvcCodecString(baseline31)).toBe("avc1.42e01f");

    // IDR-only slice with no SPS returns null
    const noSps = new Uint8Array([0, 0, 0, 1, 0x65, 0x88, 0x84, 0x00]);
    expect(extractH264AvcCodecString(noSps)).toBeNull();
  });

  it("enforces decodeQueueSize > 6 delta drop + throttled RefreshVideo, display filter, outputGeneration guard, and frame.close()", async () => {
    const probeEmpty = await probeSupportedDecoding(async () => ({ supported: false }));
    expect(probeEmpty.supportedCodecs).toEqual([]);

    const probeSome = await probeSupportedDecoding(async (cfg) => ({
      supported: cfg.codec.startsWith("vp09") || cfg.codec.startsWith("avc1.64"),
    }));
    expect(probeSome.supportedCodecs).toEqual(["vp9", "h264"]);

    let now = 10_000;
    let refreshCalls = 0;
    const drawnFrames: unknown[] = [];
    const createdDecoders: {
      decoder: VideoDecoderLike & { queueSize: number };
      output: (f: VideoFrameLike) => void;
      configuredWith: VideoDecoderConfig[];
      decodedChunks: { type: string; timestamp: number }[];
    }[] = [];

    const canvas = {
      width: 0,
      height: 0,
      getContext: () => ({
        drawImage: (img: unknown) => drawnFrames.push(img),
      }),
    };

    const renderer = new WebCodecsRenderer({
      canvas,
      initialDisplay: 0,
      onRequestRefreshVideo: () => {
        refreshCalls += 1;
      },
      nowMs: () => now,
      createChunk: (init) => init as unknown as EncodedVideoChunk,
      createDecoder: (init) => {
        const rec = {
          output: init.output,
          configuredWith: [] as VideoDecoderConfig[],
          decodedChunks: [] as { type: string; timestamp: number }[],
          decoder: {
            state: "unconfigured",
            queueSize: 0,
            get decodeQueueSize() {
              return this.queueSize;
            },
            configure(cfg: VideoDecoderConfig) {
              this.state = "configured";
              rec.configuredWith.push(cfg);
            },
            decode(chunk: EncodedVideoChunk) {
              const c = chunk as unknown as { type: string; timestamp: number };
              rec.decodedChunks.push(c);
            },
            close() {
              this.state = "closed";
            },
          },
        };
        createdDecoders.push(rec);
        return rec.decoder;
      },
    });

    // 1. Stale display frame (display=1 while active=0) is dropped immediately
    renderer.decodeVideoFrame({
      codec: "h264",
      display: 1,
      frames: [{ data: new Uint8Array([0, 0, 0, 1, 0x67, 0x64, 0x00, 0x28]), key: true, pts: 10n }],
    });
    expect(createdDecoders).toHaveLength(0);

    // 2. Valid H.264 keyframe configures exact avc1.640028 and decodes
    renderer.decodeVideoFrame({
      codec: "h264",
      display: 0,
      frames: [{ data: new Uint8Array([0, 0, 0, 1, 0x67, 0x64, 0x00, 0x28]), key: true, pts: 100n }],
    });
    expect(createdDecoders).toHaveLength(1);
    expect(createdDecoders[0]!.configuredWith[0]?.codec).toBe("avc1.640028");
    expect(createdDecoders[0]!.decodedChunks).toHaveLength(1);

    // Output frame draws and ALWAYS calls frame.close()
    let closedCount = 0;
    createdDecoders[0]!.output({
      displayWidth: 1920,
      displayHeight: 1080,
      close: () => {
        closedCount += 1;
      },
    });
    expect(drawnFrames).toHaveLength(1);
    expect(closedCount).toBe(1);

    // 3. Congestion: decodeQueueSize = 7 -> drops delta, sets needsKeyframe, throttles RefreshVideo (2s)
    createdDecoders[0]!.decoder.queueSize = 7;
    renderer.decodeVideoFrame({
      codec: "h264",
      display: 0,
      frames: [{ data: new Uint8Array([1, 2, 3]), key: false, pts: 116n }],
    });
    expect(renderer.isAwaitingKeyframe()).toBe(true);
    expect(refreshCalls).toBe(1);
    expect(createdDecoders[0]!.decodedChunks).toHaveLength(1);

    // Second delta 500ms later is STILL dropped (needsKeyframe) and throttled (no 2nd refresh yet)
    now += 500;
    createdDecoders[0]!.decoder.queueSize = 0;
    renderer.decodeVideoFrame({
      codec: "h264",
      display: 0,
      frames: [{ data: new Uint8Array([1, 2, 4]), key: false, pts: 132n }],
    });
    expect(refreshCalls).toBe(1);
    expect(createdDecoders[0]!.decodedChunks).toHaveLength(1);

    // Next keyframe recovers cleanly!
    renderer.decodeVideoFrame({
      codec: "h264",
      display: 0,
      frames: [{ data: new Uint8Array([0, 0, 0, 1, 0x67, 0x64, 0x00, 0x28]), key: true, pts: 150n }],
    });
    expect(renderer.isAwaitingKeyframe()).toBe(false);
    expect(createdDecoders[0]!.decodedChunks).toHaveLength(2);

    // 4. SwitchDisplay increments outputGeneration -> late async output from OLD decoder closes without drawing!
    const oldDecoderRec = createdDecoders[0]!;
    renderer.switchDisplay(1);
    let staleClosed = 0;
    oldDecoderRec.output({
      displayWidth: 1920,
      displayHeight: 1080,
      close: () => {
        staleClosed += 1;
      },
    });
    expect(staleClosed).toBe(1);
    expect(drawnFrames).toHaveLength(1); // still 1 (stale frame NOT drawn!)

    const stats = renderer.sampleTelemetryAndResetFps();
    expect(stats.droppedStaleDisplayFrames).toBe(1);
    expect(stats.droppedStaleGenFrames).toBe(1);
    expect(stats.droppedDeltaFrames).toBe(2);
    renderer.close();
  });

  it("signaling fails closed when server-signed RelayResponse Pk mismatches HTTPS target_public_key", async () => {
    const serverSignKp = nacl.sign.keyPair();
    const srvBoxKp = nacl.box.keyPair();
    const realHostKp = nacl.sign.keyPair();
    const wrongHostKp = nacl.sign.keyPair();
    const ws = new FakeWebSocket();

    const sigPromise = performWebClientSignaling({
      wsBaseUrl: "wss://desk.example.com",
      wsSignalPath: "/ws/id",
      wsSignalTicket: "sig-t1",
      relayAuthToken: "rel-tok",
      serverPublicKey: encodeBase64(serverSignKp.publicKey),
      targetPeerId: "185669937",
      targetPublicKey: encodeBase64(realHostKp.publicKey),
      createWebSocket: () => ws,
    });

    const { frame: srvKx, advertisedPk } = makeServerKeyExchangeFrame(serverSignKp, srvBoxKp, 1);
    ws.emitBinary(srvKx);
    expect(ws.sent.length).toBe(2);
    const srvCipher = completeServerSideKx(ws.sent[0]!, srvBoxKp, advertisedPk, 1);

    // Server signs WRONG host public key -> browser MUST reject!
    const forgedIdPk = encodeIdPk({
      id: "185669937",
      pk: wrongHostKp.publicKey,
      dtlsFingerprint: "",
      kxVersion: 0,
    });
    const rrWire = encodeRendezvousMessage({
      type: "relay_response",
      value: {
        socketAddr: new Uint8Array(0),
        uuid: "",
        relayServer: "127.0.0.1:21117",
        pk: nacl.sign(forgedIdPk, serverSignKp.secretKey),
        refuseReason: "",
        version: "1.5.0",
        feedback: 0,
      },
    });
    ws.emitBinary(srvCipher.encryptFrame(rrWire));

    await expect(sigPromise).rejects.toThrow(/public key does not match/i);
  });

  it("SessionEngine drives full password retry, 0-byte manual approval, SignedId R15 rejection, Auth2FA abort, and zero-common-codec abort", async () => {
    const serverSignKp = nacl.sign.keyPair();
    const hostSignKp = nacl.sign.keyPair();

    async function bootSession(opts: {
      signedIdPeer?: string;
      wrongHostKey?: boolean;
      browserCodecs?: string[];
    }) {
      const srvBoxKp = nacl.box.keyPair();
      const hostBoxKp = nacl.box.keyPair();
      const events: WorkerToMainMessage[] = [];
      let sigWs: FakeWebSocket | null = null;
      let relWs: FakeWebSocket | null = null;
      let hostCipher: StreamCipher | null = null;
      const hostReceived: ReturnType<typeof decodePeerMessage>[] = [];

      const engine = new WebClientSessionEngine({
        postMessage: (m) => events.push(m),
        isConfigSupported: async (cfg) => ({
          supported: (opts.browserCodecs ?? ["vp9", "h264"]).some((c) =>
            c === "vp9" ? cfg.codec.startsWith("vp09") : cfg.codec.startsWith("avc1"),
          ),
        }),
        createWebSocket: (url) => {
          const ws = new FakeWebSocket();
          if (url.includes("/ws/id")) {
            sigWs = ws;
            const { frame: srvKx, advertisedPk } = makeServerKeyExchangeFrame(
              serverSignKp,
              srvBoxKp,
              1,
            );
            queueMicrotask(() => {
              ws.emitOpen();
              ws.emitBinary(srvKx);
              const srvCipher = completeServerSideKx(ws.sent[0]!, srvBoxKp, advertisedPk, 1);
              const rr = encodeRendezvousMessage({
                type: "relay_response",
                value: {
                  socketAddr: new Uint8Array(0),
                  uuid: "",
                  relayServer: "127.0.0.1:21117",
                  refuseReason: "",
                  version: "1.5.0",
                  feedback: 0,
                },
              });
              ws.emitBinary(srvCipher.encryptFrame(rr));
            });
          } else {
            relWs = ws;
            ws.onSend = (raw) => {
              if (!hostCipher && ws.sent.length === 2) {
                const msg = decodePeerMessage(raw);
                if (msg.type === "public_key") {
                  const sym = nacl.box.open(
                    msg.value.symmetricValue,
                    new Uint8Array(24),
                    msg.value.asymmetricValue,
                    hostBoxKp.secretKey,
                  )!;
                  hostCipher = StreamCipher.newV1Split(sym, false, {
                    initiatorPk: msg.value.asymmetricValue,
                    responderPk: hostBoxKp.publicKey,
                    advertised: KX_VERSION_LATEST,
                    picked: msg.value.kxVersion,
                  });
                }
              } else if (hostCipher) {
                hostReceived.push(decodePeerMessage(hostCipher.decryptFrame(raw)));
              }
            };
            queueMicrotask(() => {
              ws.emitOpen();
              const signer = opts.wrongHostKey ? nacl.sign.keyPair() : hostSignKp;
              const idPkWire = encodeIdPk({
                id: opts.signedIdPeer ?? "185669937",
                pk: hostBoxKp.publicKey,
                dtlsFingerprint: "",
                kxVersion: 1,
              });
              ws.emitBinary(
                encodePeerMessage({
                  type: "signed_id",
                  value: { id: nacl.sign(idPkWire, signer.secretKey) },
                }),
              );
            });
          }
          return ws;
        },
      });

      const fakeCanvas = {
        width: 0,
        height: 0,
        getContext: () => ({ drawImage: vi.fn() }),
      };

      await engine.start(
        {
          wsBaseUrl: "wss://desk.example.com",
          wsSignalPath: "/ws/id",
          wsRelayPath: "/ws/relay",
          wsSignalTicket: "s-1",
          wsRelayTicket: "r-1",
          relayAuthToken: "tok-1",
          serverPublicKey: encodeBase64(serverSignKp.publicKey),
          targetPeerId: "185669937",
          targetPublicKey: encodeBase64(hostSignKp.publicKey),
          myName: "Operator",
        },
        fakeCanvas,
      );
      await new Promise((r) => setTimeout(r, 15));
      return {
        engine,
        events,
        sigWs: sigWs as FakeWebSocket | null,
        relWs: relWs as FakeWebSocket | null,
        getHostCipher: () => hostCipher,
        hostReceived,
      };
    }

    // Case A: SignedId signature mismatch -> fails closed immediately
    const badSig = await bootSession({ wrongHostKey: true });
    expect(badSig.engine.getPhase()).toBe("error");
    expect(badSig.events.some((e) => e.type === "error" && /signature/i.test(e.message))).toBe(true);

    // Case B: SignedId inner peer ID mismatch (R15) -> fails closed immediately
    const badPeer = await bootSession({ signedIdPeer: "999999999" });
    expect(badPeer.engine.getPhase()).toBe("error");
    expect(badPeer.events.some((e) => e.type === "error" && /mismatch/i.test(e.message))).toBe(true);

    // Case C: Wrong password retry -> 0-byte manual approval -> PeerInfo connected -> PermissionInfo lock
    const ok = await bootSession({});
    const hc = ok.getHostCipher()!;
    ok.relWs!.emitBinary(
      hc.encryptFrame(
        encodePeerMessage({ type: "hash", value: { salt: "s1", challenge: "c1" } }),
      ),
    );
    expect(ok.engine.getPhase()).toBe("awaiting_password");

    // Submit wrong password
    ok.engine.submitPassword("wrong-pw", false);
    const lr1 = ok.hostReceived[0]!;
    expect(lr1.type).toBe("login_request");
    if (lr1.type === "login_request") {
      expect(lr1.value.password).toEqual(computeLoginPasswordHash("wrong-pw", "s1", "c1"));
    }
    ok.relWs!.emitBinary(
      hc.encryptFrame(
        encodePeerMessage({
          type: "login_response",
          value: { error: "Wrong Password", enableTrustedDevices: false },
        }),
      ),
    );
    expect(ok.engine.getPhase()).toBe("awaiting_password");
    expect(ok.events.some((e) => e.type === "password_error")).toBe(true);

    // Submit 0-byte manual approval -> host sends official "No Password Access" wait notice (#01)!
    ok.engine.submitPassword("", true);
    expect(ok.engine.getPhase()).toBe("awaiting_approval");
    const lr2 = ok.hostReceived[1]!;
    expect(lr2.type).toBe("login_request");
    if (lr2.type === "login_request") {
      expect(lr2.value.password.byteLength).toBe(0);
    }
    ok.relWs!.emitBinary(
      hc.encryptFrame(
        encodePeerMessage({
          type: "login_response",
          value: { error: "No Password Access", enableTrustedDevices: false },
        }),
      ),
    );
    expect(ok.engine.getPhase()).toBe("awaiting_approval");
    expect(ok.relWs!.closed).toBe(false);

    // Host approves -> PeerInfo
    ok.relWs!.emitBinary(
      hc.encryptFrame(
        encodePeerMessage({
          type: "login_response",
          value: {
            enableTrustedDevices: false,
            peerInfo: {
              username: "alice",
              hostname: "workstation-1",
              platform: "macOS",
              displays: [
                { x: 0, y: 0, width: 1920, height: 1080, name: "Main", online: true, cursorEmbedded: true, scale: 1 },
              ],
              currentDisplay: 0,
              sasEnabled: true,
              version: "1.5.0",
              platformAdditions: "",
            },
          },
        }),
      ),
    );
    expect(ok.engine.getPhase()).toBe("connected");

    // Host revokes clipboard permission -> outbound clipboard blocked!
    ok.relWs!.emitBinary(
      hc.encryptFrame(
        encodePeerMessage({
          type: "misc",
          value: {
            type: "permission_info",
            value: { permission: Permission.Clipboard, enabled: false },
          },
        }),
      ),
    );
    const beforeLen = ok.hostReceived.length;
    ok.engine.sendClipboardText("blocked text");
    expect(ok.hostReceived.length).toBe(beforeLen);
    ok.engine.disconnect();

    // Case D: Zero common codec with host encoding -> explicit error & close
    const noCodec = await bootSession({ browserCodecs: ["h264"] });
    const nhc = noCodec.getHostCipher()!;
    noCodec.relWs!.emitBinary(
      nhc.encryptFrame(encodePeerMessage({ type: "hash", value: { salt: "s", challenge: "c" } })),
    );
    noCodec.engine.submitPassword("pw", false);
    noCodec.relWs!.emitBinary(
      nhc.encryptFrame(
        encodePeerMessage({
          type: "login_response",
          value: {
            enableTrustedDevices: false,
            peerInfo: {
              username: "u",
              hostname: "h",
              platform: "Linux",
              displays: [],
              currentDisplay: 0,
              sasEnabled: false,
              version: "1.5.0",
              encoding: { h264: false, h265: false, vp8: false, av1: false },
              platformAdditions: "",
            },
          },
        }),
      ),
    );
    expect(noCodec.engine.getPhase()).toBe("error");
    expect(noCodec.events.some((e) => e.type === "error" && /codec/i.test(e.message))).toBe(true);

    // Case E: Unsupported 2FA error -> explicit error & close
    const twoFa = await bootSession({});
    const thc = twoFa.getHostCipher()!;
    twoFa.relWs!.emitBinary(
      thc.encryptFrame(encodePeerMessage({ type: "hash", value: { salt: "s", challenge: "c" } })),
    );
    twoFa.engine.submitPassword("pw", false);
    twoFa.relWs!.emitBinary(
      thc.encryptFrame(
        encodePeerMessage({
          type: "login_response",
          value: { error: "2FA verification required", enableTrustedDevices: false },
        }),
      ),
    );
    expect(twoFa.engine.getPhase()).toBe("error");

    // Case F (#01): "No Password Access" followed by explicit host rejection -> error
    const rejected = await bootSession({});
    const rhc = rejected.getHostCipher()!;
    rejected.relWs!.emitBinary(
      rhc.encryptFrame(encodePeerMessage({ type: "hash", value: { salt: "s", challenge: "c" } })),
    );
    rejected.engine.submitPassword("", true);
    rejected.relWs!.emitBinary(
      rhc.encryptFrame(
        encodePeerMessage({
          type: "login_response",
          value: { error: "No Password Access", enableTrustedDevices: false },
        }),
      ),
    );
    expect(rejected.engine.getPhase()).toBe("awaiting_approval");
    rejected.relWs!.emitBinary(
      rhc.encryptFrame(
        encodePeerMessage({
          type: "login_response",
          value: { error: "Connection rejected by remote user", enableTrustedDevices: false },
        }),
      ),
    );
    expect(rejected.engine.getPhase()).toBe("error");

    // Case G (#05): Failed OffscreenCanvas 2D context & throwing relay WebSocket constructor
    // cleanly transition to terminal `error` phase without unhandled rejection!
    const ctxFailEvents: WorkerToMainMessage[] = [];
    const ctxFailEngine = new WebClientSessionEngine({
      postMessage: (m) => ctxFailEvents.push(m),
      isConfigSupported: async () => ({ supported: true }),
    });
    await ctxFailEngine.start(
      {
        wsBaseUrl: "wss://desk.example.com",
        wsSignalPath: "/ws/id",
        wsRelayPath: "/ws/relay",
        wsSignalTicket: "s",
        wsRelayTicket: "r",
        relayAuthToken: "tok",
        serverPublicKey: encodeBase64(serverSignKp.publicKey),
        targetPeerId: "185669937",
        targetPublicKey: encodeBase64(hostSignKp.publicKey),
        myName: "Op",
      },
      { width: 0, height: 0, getContext: () => null },
    );
    expect(ctxFailEngine.getPhase()).toBe("error");
    expect(ctxFailEvents.some((e) => e.type === "error" && /2D context/i.test(e.message))).toBe(true);

    // Case H (#15): Multi-byte localized close reason is truncated safely <= 120 UTF-8 bytes
    const longZh = "远程会话已被管理员强制终止：连接超时或权限已变更。".repeat(6);
    const truncated = truncateUtf8Bytes(longZh, 120);
    expect(new TextEncoder().encode(truncated).byteLength).toBeLessThanOrEqual(120);
    expect(truncated.includes("\uFFFD")).toBe(false);
  });

  it("#03 enforces mandatory KeyExchange v1 & explicit empty Pk rejection on Leg A while keeping Leg B v0 compatible, and #04 uses exact probed profile + surfaces configure errors", async () => {
    const serverSignKp = nacl.sign.keyPair();
    const srvBoxKp = nacl.box.keyPair();
    const hostSignKp = nacl.sign.keyPair();

    // #03A: Server attempting v0 downgrade on /ws/id MUST fail closed
    const wsV0 = new FakeWebSocket();
    const v0Promise = performWebClientSignaling({
      wsBaseUrl: "wss://desk.example.com",
      wsSignalPath: "/ws/id",
      wsSignalTicket: "sig-v0",
      relayAuthToken: "tok",
      serverPublicKey: encodeBase64(serverSignKp.publicKey),
      targetPeerId: "185669937",
      targetPublicKey: encodeBase64(hostSignKp.publicKey),
      createWebSocket: () => wsV0,
    });
    const { frame: srvKxV0 } = makeServerKeyExchangeFrame(serverSignKp, srvBoxKp, 0);
    wsV0.emitBinary(srvKxV0);
    await expect(v0Promise).rejects.toThrow(/mandatory signed KeyExchange v1/i);

    // #03B: Explicit empty `Pk` oneof on RelayResponse MUST fail closed (NOT silently fall back!)
    const wsEmptyPk = new FakeWebSocket();
    const emptyPkPromise = performWebClientSignaling({
      wsBaseUrl: "wss://desk.example.com",
      wsSignalPath: "/ws/id",
      wsSignalTicket: "sig-epk",
      relayAuthToken: "tok",
      serverPublicKey: encodeBase64(serverSignKp.publicKey),
      targetPeerId: "185669937",
      targetPublicKey: encodeBase64(hostSignKp.publicKey),
      createWebSocket: () => wsEmptyPk,
    });
    const { frame: srvKxV1, advertisedPk } = makeServerKeyExchangeFrame(serverSignKp, srvBoxKp, 1);
    wsEmptyPk.emitBinary(srvKxV1);
    const srvCipher = completeServerSideKx(wsEmptyPk.sent[0]!, srvBoxKp, advertisedPk, 1);
    const emptyPkRr = encodeRendezvousMessage({
      type: "relay_response",
      value: {
        socketAddr: new Uint8Array(0),
        uuid: "",
        relayServer: "127.0.0.1:21117",
        pk: new Uint8Array(0), // explicit empty oneof!
        refuseReason: "",
        version: "1.5.0",
        feedback: 0,
      },
    });
    wsEmptyPk.emitBinary(srvCipher.encryptFrame(emptyPkRr));
    await expect(emptyPkPromise).rejects.toThrow(/64-byte Ed25519 signature/i);

    // #04: Probing passes ONLY 2nd H.265 candidate `hev1.1.6.L93.B0` -> renderer MUST configure with `hev1.1.6.L93.B0`
    const probeHev1 = await probeSupportedDecoding(async (cfg) => ({
      supported: cfg.codec === "hev1.1.6.L93.B0",
    }));
    expect(probeHev1.supportedCodecs).toEqual(["h265"]);
    expect(probeHev1.preferredCodecStrings.h265).toBe("hev1.1.6.L93.B0");

    const configuredCodecs: string[] = [];
    let fatalMsg: string | null = null;
    const renderer = new WebCodecsRenderer({
      canvas: { width: 0, height: 0, getContext: () => ({ drawImage: vi.fn() }) },
      preferredCodecStrings: probeHev1.preferredCodecStrings,
      onRequestRefreshVideo: vi.fn(),
      onFatalError: (err) => {
        fatalMsg = err.message;
      },
      createChunk: (init) => init as unknown as EncodedVideoChunk,
      createDecoder: () => ({
        state: "unconfigured",
        decodeQueueSize: 0,
        configure(cfg) {
          configuredCodecs.push(cfg.codec);
          if (cfg.codec === "vp8") {
            throw new Error("Unsupported VP8 runtime config");
          }
          (this as { state: string }).state = "configured";
        },
        decode() {},
        close() {},
      }),
    });
    renderer.decodeVideoFrame({
      codec: "h265",
      display: 0,
      frames: [{ data: new Uint8Array([0, 0, 0, 1, 0x40, 0x01]), key: true, pts: 10n }],
    });
    expect(configuredCodecs).toEqual(["hev1.1.6.L93.B0"]);
    expect(fatalMsg).toBeNull();

    // Configure exception surfaces fatal error instead of silent loop
    renderer.decodeVideoFrame({
      codec: "vp8",
      display: 0,
      frames: [{ data: new Uint8Array([0x10, 0x20]), key: true, pts: 20n }],
    });
    expect(fatalMsg).toMatch(/Failed to configure video decoder/i);
    renderer.close();
  });

  it("uses Legacy keyboard payloads (#02), pre-click MOVE (#06), outside mouseup release, blur key/drag release, and A->B->A clipboard dedup (#09)", async () => {
    const ptCenter = mapClientPointToDisplay(
      500,
      500,
      { left: 0, top: 0, width: 1000, height: 1000 },
      { x: -1920, y: 0, width: 1920, height: 1080 },
      "fit",
    );
    expect(ptCenter).toEqual({ x: -1920 + 960, y: 540 });

    const mouseSent: unknown[] = [];
    const keySent: unknown[] = [];
    const ctrl = new InputSessionController(
      {
        sendMouse: (e) => mouseSent.push(e),
        sendKey: (e) => keySent.push(e),
      },
      { requestFrame: (cb) => { cb(); return 1; }, cancelFrame: () => {} },
    );

    // #06: Very first click without prior mouseMove MUST emit MOVE(100, 200) BEFORE DOWN(100, 200)
    ctrl.handleMouseDown(0, 100, 200, []);
    expect(mouseSent[0]).toEqual({
      mask: makeMouseMask(0, MOUSE_TYPE_MOVE),
      x: 100,
      y: 200,
      modifiers: [],
    });
    expect(mouseSent[1]).toEqual({
      mask: makeMouseMask(MOUSE_BTN_LEFT, MOUSE_TYPE_DOWN),
      x: 100,
      y: 200,
      modifiers: [],
    });
    ctrl.handleMouseMove(150, 250, []);
    // #06: Outside window mouseup releases drag at (150, 250) strictly once
    ctrl.handleWindowMouseUp(0);
    ctrl.handleWindowMouseUp(0);
    expect(
      mouseSent.filter(
        (m) => (m as { mask: number }).mask === makeMouseMask(MOUSE_BTN_LEFT, MOUSE_TYPE_UP),
      ),
    ).toHaveLength(1);

    // #02 (P1) & Fix #2: Press Shift + 'A' (plain uppercase), CapsLock 'A', lowercase 'a',
    // release Shift BEFORE 'A' (physical code pairing!), and Ctrl+Shift+C (shortcut lowercase).
    ctrl.handleKeyDown({ key: "Shift", code: "ShiftLeft", shiftKey: true });
    ctrl.handleKeyDown({ key: "A", code: "KeyA", shiftKey: true });
    ctrl.handleKeyDown({ key: "Enter", code: "Enter" });
    ctrl.handleKeyUp({ key: "Enter", code: "Enter" });
    ctrl.handleMouseDown(0, 160, 260, []);

    expect(keySent[0]).toEqual({
      down: true,
      controlKey: ControlKey.Shift,
      modifiers: undefined,
      mode: KeyboardMode.Legacy,
    });
    expect(keySent[1]).toEqual({
      down: true,
      chr: "A".charCodeAt(0),
      modifiers: [ControlKey.Shift],
      mode: KeyboardMode.Legacy,
    });
    expect(keySent[2]).toEqual({
      down: true,
      controlKey: ControlKey.Return,
      modifiers: [],
      mode: KeyboardMode.Legacy,
    });
    expect(keySent[3]).toEqual({
      down: false,
      controlKey: ControlKey.Return,
      modifiers: [],
      mode: KeyboardMode.Legacy,
    });

    // Release Shift BEFORE KeyA (keyup reports lowercase `a`): physical `code` pairing MUST still
    // release `chr: 65 ('A')` so no uppercase key stays stuck!
    const preShiftEarly = keySent.length;
    ctrl.handleKeyUp({ key: "Shift", code: "ShiftLeft", shiftKey: false });
    ctrl.handleKeyUp({ key: "a", code: "KeyA", shiftKey: false });
    expect(keySent.slice(preShiftEarly)).toEqual([
      { down: false, controlKey: ControlKey.Shift, modifiers: undefined, mode: KeyboardMode.Legacy },
      { down: false, chr: "A".charCodeAt(0), modifiers: undefined, mode: KeyboardMode.Legacy },
    ]);

    // Caps Lock uppercase 'A' (no Shift held) preserves 'A' (65); plain 'a' sends 97;
    // Ctrl+Shift+C normalizes shortcut letter to 'c' (99).
    const preCaseChecks = keySent.length;
    ctrl.handleKeyDown({ key: "A", code: "KeyA", shiftKey: false });
    ctrl.handleKeyUp({ key: "A", code: "KeyA", shiftKey: false });
    ctrl.handleKeyDown({ key: "a", code: "KeyA", shiftKey: false });
    ctrl.handleKeyUp({ key: "a", code: "KeyA", shiftKey: false });
    ctrl.handleKeyDown({ key: "C", code: "KeyC", ctrlKey: true, shiftKey: true });
    ctrl.handleKeyUp({ key: "C", code: "KeyC", ctrlKey: true, shiftKey: true });
    expect(keySent.slice(preCaseChecks)).toEqual([
      { down: true, chr: 65, modifiers: undefined, mode: KeyboardMode.Legacy },
      { down: false, chr: 65, modifiers: undefined, mode: KeyboardMode.Legacy },
      { down: true, chr: 97, modifiers: undefined, mode: KeyboardMode.Legacy },
      { down: false, chr: 97, modifiers: undefined, mode: KeyboardMode.Legacy },
      { down: true, chr: 99, modifiers: [ControlKey.Control, ControlKey.Shift], mode: KeyboardMode.Legacy },
      { down: false, chr: 99, modifiers: [ControlKey.Control, ControlKey.Shift], mode: KeyboardMode.Legacy },
    ]);

    // Hold Shift + 'A' again before IME + blur test
    ctrl.handleKeyDown({ key: "Shift", code: "ShiftLeft", shiftKey: true });
    ctrl.handleKeyDown({ key: "A", code: "KeyA", shiftKey: true });

    // IME composition commits once via `seq` under `KeyboardMode.Legacy`; cancel emits 0
    ctrl.handleCompositionStart();
    ctrl.handleKeyDown({ key: "Process", code: "KeyZ", isComposing: true, keyCode: 229 });
    ctrl.handleCompositionEnd("中文");
    ctrl.handleCompositionStart();
    ctrl.handleCompositionEnd("");
    const preBlurKeyLen = keySent.length;
    expect(keySent[preBlurKeyLen - 1]).toEqual({
      press: true,
      seq: "中文",
      mode: KeyboardMode.Legacy,
    });

    // Online blur releases drag + regular `chr: 65` + modifier `Shift` in Legacy mode!
    ctrl.releaseAll({ sendToRemote: true });
    expect(mouseSent[mouseSent.length - 1]).toEqual({
      mask: makeMouseMask(MOUSE_BTN_LEFT, MOUSE_TYPE_UP),
      x: 160,
      y: 260,
    });
    expect(keySent.slice(preBlurKeyLen)).toEqual([
      { down: false, chr: "A".charCodeAt(0), mode: KeyboardMode.Legacy },
      { down: false, controlKey: ControlKey.Shift, mode: KeyboardMode.Legacy },
    ]);

    // Disconnected cleanup clears local state WITHOUT emitting anything!
    ctrl.handleKeyDown({ key: "b", code: "KeyB" });
    const countBeforeDisconnect = keySent.length;
    ctrl.releaseAll({ sendToRemote: false });
    expect(keySent.length).toBe(countBeforeDisconnect);
    expect(ctrl.hasPressedState()).toBe(false);

    // #09 + Fix #6: Clipboard A -> B -> A re-copy works AND async readAndPrepareOutbound does NOT
    // mutate `lastSyncedText` until `markSent` is explicitly called after passing final checks!
    const clip = new ClipboardSyncController();
    const prep1 = await clip.readAndPrepareOutbound(
      { viewOnly: false, remoteClipboardAllowed: true },
      { readText: async () => "marker-text" },
    );
    expect(prep1).toEqual({ text: "marker-text", permissionDenied: false });
    // Simulate viewOnly flipping before send -> `markSent` NOT called -> next read STILL returns marker-text!
    const prep2 = await clip.readAndPrepareOutbound(
      { viewOnly: false, remoteClipboardAllowed: true },
      { readText: async () => "marker-text" },
    );
    expect(prep2).toEqual({ text: "marker-text", permissionDenied: false });
    clip.markSent("marker-text");
    const prep3 = await clip.readAndPrepareOutbound(
      { viewOnly: false, remoteClipboardAllowed: true },
      { readText: async () => "marker-text" },
    );
    expect(prep3).toEqual({ text: null, permissionDenied: false });

    const clip2 = new ClipboardSyncController();
    expect(
      clip2.shouldSendLocalText("A", { viewOnly: false, remoteClipboardAllowed: true }),
    ).toBe(true);
    expect(
      clip2.shouldSendLocalText("A", { viewOnly: false, remoteClipboardAllowed: true }),
    ).toBe(false);
    const res = await clip2.applyRemoteText("B", {
      writeText: async () => {
        throw new Error("Permission denied");
      },
    });
    expect(res.writtenToSystem).toBe(false);
    expect(
      clip2.shouldSendLocalText("B", { viewOnly: false, remoteClipboardAllowed: true }),
    ).toBe(false);
    expect(
      clip2.shouldSendLocalText("A", { viewOnly: false, remoteClipboardAllowed: true }),
    ).toBe(true);
  });

  it("Fix #3/#4/#7/#9: SwitchDisplay proto3 zero/false defaults, Zstd CursorData decompression, pre-connect clipboard gate, and 3x sync decode fatal error", async () => {
    // Fix #3: Proto3 SwitchDisplay omitting x=0, y=0, cursorEmbedded=false materializes 0/false
    const zeroWire = encodePeerMessage({
      type: "misc",
      value: { type: "switch_display", value: { display: 0 } },
    });
    const decodedZero = decodePeerMessage(zeroWire);
    expect(decodedZero).toEqual({
      type: "misc",
      value: {
        type: "switch_display",
        value: { display: 0, x: 0, y: 0, width: 0, height: 0, cursorEmbedded: false },
      },
    });
    const negWire = encodePeerMessage({
      type: "misc",
      value: {
        type: "switch_display",
        value: { display: 1, x: -300, y: 120, width: 1920, height: 1080, cursorEmbedded: true },
      },
    });
    const decodedNeg = decodePeerMessage(negWire);
    expect(decodedNeg).toEqual({
      type: "misc",
      value: {
        type: "switch_display",
        value: { display: 1, x: -300, y: 120, width: 1920, height: 1080, cursorEmbedded: true },
      },
    });

    // Fix #4: Official RustDesk Zstd-compressed CursorData.colors (16x16 RGBA = 1024 bytes via Zstd RLE)
    const zstdRle1024 = new Uint8Array([
      0x28, 0xb5, 0x2f, 0xfd, // Zstd magic
      0x60, // FHD: fcsFlag=1 (2B), singleSegment=1
      0x00, 0x03, // FCS = 768 + 256 = 1024 bytes
      0x03, 0x20, 0x00, // Block header: last=1, type=1 (RLE), size=1024
      0x7f, // repeated pixel byte
    ]);
    const decodedCursor = decodeCursorColors(16, 16, zstdRle1024);
    expect(decodedCursor).not.toBeNull();
    expect(decodedCursor!.byteLength).toBe(1024);
    expect(decodedCursor![0]).toBe(0x7f);
    expect(decodedCursor![1023]).toBe(0x7f);
    // Reject wrong dimension / oversize Zstd output (> 8x8*4 = 256 bytes)
    expect(decodeCursorColors(8, 8, zstdRle1024)).toBeNull();
    expect(decodeCursorColors(257, 16, new Uint8Array(257 * 16 * 4))).toBeNull();

    // Fix #9: Sync decode() errors share consecutive failure counter (1 recovers after output; 3 -> fatal)
    let outputCb: ((f: VideoFrameLike) => void) | null = null;
    let shouldThrowSync = true;
    const fatalErrors: string[] = [];
    const renderer = new WebCodecsRenderer({
      canvas: { width: 0, height: 0, getContext: () => ({ drawImage: vi.fn() }) },
      onRequestRefreshVideo: vi.fn(),
      onFatalError: (err) => fatalErrors.push(err.message),
      createChunk: (init) => init as unknown as EncodedVideoChunk,
      createDecoder: (init) => {
        outputCb = init.output;
        return {
          state: "unconfigured",
          decodeQueueSize: 0,
          configure() {
            (this as { state: string }).state = "configured";
          },
          decode() {
            if (shouldThrowSync) {
              throw new Error("DataError: key frame required");
            }
          },
          close() {},
        };
      },
    });
    const keyFrame = {
      codec: "vp8" as const,
      display: 0,
      frames: [{ data: new Uint8Array([1, 2, 3, 4]), key: true, pts: 1n }],
    };
    // 2 sync errors followed by a successful output resets counter to 0 (recoverable!)
    renderer.decodeVideoFrame(keyFrame);
    renderer.decodeVideoFrame(keyFrame);
    expect(fatalErrors).toHaveLength(0);
    shouldThrowSync = false;
    renderer.decodeVideoFrame(keyFrame);
    outputCb!({ displayWidth: 64, displayHeight: 48, close: vi.fn() });
    // Now 3 consecutive sync errors MUST trigger fatal error!
    shouldThrowSync = true;
    renderer.decodeVideoFrame(keyFrame);
    renderer.decodeVideoFrame(keyFrame);
    expect(fatalErrors).toHaveLength(0);
    renderer.decodeVideoFrame(keyFrame);
    expect(fatalErrors).toHaveLength(1);
    expect(fatalErrors[0]).toMatch(/DataError/i);
    renderer.close();

    // Fix #7 + #4 end-to-end in WebClientSessionEngine:
    // Inbound clipboard during awaiting_password & awaiting_approval MUST be dropped;
    // once connected, inbound clipboard & Zstd-compressed CursorData succeed; PermissionInfo(false) blocks again.
    const serverKp = nacl.sign.keyPair();
    const hostKp = nacl.sign.keyPair();
    const relaySockets: FakeWebSocket[] = [];
    const posted: WorkerToMainMessage[] = [];
    const engine = new WebClientSessionEngine({
      postMessage: (m) => posted.push(m),
      createWebSocket: () => {
        const ws = new FakeWebSocket();
        relaySockets.push(ws);
        return ws;
      },
      isConfigSupported: async () => ({ supported: true }),
      createDecoder: () => ({
        state: "unconfigured",
        decodeQueueSize: 0,
        configure() {
          (this as { state: string }).state = "configured";
        },
        decode() {},
        close() {},
      }),
      createChunk: (init) => init as unknown as EncodedVideoChunk,
    });

    const startPromise = engine.start(
      {
        wsBaseUrl: "wss://cinder.example.com",
        wsSignalPath: "/ws/id",
        wsRelayPath: "/ws/relay",
        wsSignalTicket: "sig-tkt",
        wsRelayTicket: "rel-tkt",
        relayAuthToken: "rel-tok",
        serverPublicKey: encodeBase64(serverKp.publicKey),
        targetPeerId: "185669937",
        targetPublicKey: encodeBase64(hostKp.publicKey),
        myName: "auditor",
      },
      { width: 0, height: 0, getContext: () => ({ drawImage: vi.fn() }) },
    );

    // Leg A signaling
    await new Promise((r) => setTimeout(r, 10));
    const wsSig = relaySockets[0]!;
    wsSig.emitOpen();
    await new Promise((r) => setTimeout(r, 10));
    const sigEph = nacl.box.keyPair();
    const { frame: srvKxFrame, advertisedPk } = makeServerKeyExchangeFrame(
      serverKp,
      sigEph,
      KX_VERSION_LATEST,
    );
    wsSig.emitBinary(srvKxFrame);
    await new Promise((r) => setTimeout(r, 10));
    const sigCipher = completeServerSideKx(
      wsSig.sent[0]!,
      sigEph,
      advertisedPk,
      KX_VERSION_LATEST,
    );
    wsSig.emitBinary(
      sigCipher.encryptFrame(
        encodeRendezvousMessage({
          type: "relay_response",
          value: {
            socketAddr: new Uint8Array(0),
            uuid: "u-gate",
            relayServer: "relay.local:21117",
            refuseReason: "",
            version: "1.5.0",
            feedback: 0,
          },
        }),
      ),
    );

    // Leg B relay handshake -> awaiting_password
    await new Promise((r) => setTimeout(r, 15));
    const wsRel = relaySockets[1]!;
    wsRel.emitOpen();
    await new Promise((r) => setTimeout(r, 10));
    const hostEph = nacl.box.keyPair();
    const hostSignedId = nacl.sign(
      encodeIdPk({
        id: "185669937",
        pk: hostEph.publicKey,
        dtlsFingerprint: "",
        kxVersion: 0,
      }),
      hostKp.secretKey,
    );
    wsRel.emitBinary(
      encodePeerMessage({
        type: "signed_id",
        value: { id: hostSignedId },
      }),
    );
    await new Promise((r) => setTimeout(r, 10));
    const pkMsg = decodePeerMessage(wsRel.sent[1]!);
    expect(pkMsg.type).toBe("public_key");
    const peerKey =
      pkMsg.type === "public_key"
        ? nacl.box.open(
            new Uint8Array(pkMsg.value.symmetricValue),
            new Uint8Array(24),
            new Uint8Array(pkMsg.value.asymmetricValue),
            hostEph.secretKey,
          )!
        : new Uint8Array(32);
    const hostCipher = StreamCipher.newV0(peerKey);
    wsRel.emitBinary(
      hostCipher.encryptFrame(
        encodePeerMessage({
          type: "hash",
          value: { salt: "s", challenge: "c" },
        }),
      ),
    );
    await startPromise;
    await new Promise((r) => setTimeout(r, 10));

    // Pre-login (awaiting_password): inbound clipboard & cursor MUST be dropped!
    wsRel.emitBinary(
      hostCipher.encryptFrame(
        encodePeerMessage({
          type: "clipboard",
          value: {
            compress: false,
            content: new TextEncoder().encode("pre-auth-secret"),
            format: ClipboardFormat.Text,
          },
        }),
      ),
    );
    wsRel.emitBinary(
      hostCipher.encryptFrame(
        encodePeerMessage({
          type: "cursor_data",
          value: { id: "1", hotx: 0, hoty: 0, width: 16, height: 16, colors: zstdRle1024 },
        }),
      ),
    );
    expect(posted.some((m) => m.type === "clipboard_text")).toBe(false);
    expect(posted.some((m) => m.type === "cursor_data")).toBe(false);

    // Move to awaiting_approval: inbound clipboard STILL MUST be dropped!
    engine.submitPassword("", true);
    wsRel.emitBinary(
      hostCipher.encryptFrame(
        encodePeerMessage({
          type: "clipboard",
          value: {
            compress: false,
            content: new TextEncoder().encode("during-approval-secret"),
            format: ClipboardFormat.Text,
          },
        }),
      ),
    );
    expect(posted.some((m) => m.type === "clipboard_text")).toBe(false);

    // Host approves with PeerInfo -> now connected: clipboard & Zstd CursorData MUST deliver!
    wsRel.emitBinary(
      hostCipher.encryptFrame(
        encodePeerMessage({
          type: "login_response",
          value: {
            enableTrustedDevices: false,
            peerInfo: {
              username: "bob",
              hostname: "host",
              platform: "Linux",
              version: "1.5.0",
              currentDisplay: 0,
              sasEnabled: false,
              platformAdditions: "",
              displays: [
                { x: 0, y: 0, width: 1920, height: 1080, name: "D1", online: true, cursorEmbedded: false, scale: 1 },
              ],
            },
          },
        }),
      ),
    );
    wsRel.emitBinary(
      hostCipher.encryptFrame(
        encodePeerMessage({
          type: "clipboard",
          value: {
            compress: false,
            content: new TextEncoder().encode("connected-text"),
            format: ClipboardFormat.Text,
          },
        }),
      ),
    );
    wsRel.emitBinary(
      hostCipher.encryptFrame(
        encodePeerMessage({
          type: "cursor_data",
          value: { id: "77", hotx: 3, hoty: 4, width: 16, height: 16, colors: zstdRle1024 },
        }),
      ),
    );
    expect(posted.filter((m) => m.type === "clipboard_text")).toEqual([
      { type: "clipboard_text", text: "connected-text" },
    ]);
    const cursorMsg = posted.find((m) => m.type === "cursor_data");
    expect(cursorMsg).toBeDefined();
    if (cursorMsg && cursorMsg.type === "cursor_data") {
      expect(cursorMsg.cursor.id).toBe("77");
      expect(cursorMsg.cursor.colors.byteLength).toBe(1024);
      expect(cursorMsg.cursor.colors[0]).toBe(0x7f);
    }

    // Host disables clipboard permission -> subsequent clipboard dropped again
    wsRel.emitBinary(
      hostCipher.encryptFrame(
        encodePeerMessage({
          type: "misc",
          value: {
            type: "permission_info",
            value: { permission: Permission.Clipboard, enabled: false },
          },
        }),
      ),
    );
    wsRel.emitBinary(
      hostCipher.encryptFrame(
        encodePeerMessage({
          type: "clipboard",
          value: {
            compress: false,
            content: new TextEncoder().encode("blocked-after-perm-off"),
            format: ClipboardFormat.Text,
          },
        }),
      ),
    );
    expect(posted.filter((m) => m.type === "clipboard_text")).toHaveLength(1);
    engine.disconnect();
  });

  it("Wave 3 (P1-17/18/19/21): macOS Meta keyup compensation, unpaired IME keyup drop, wheel accumulation, AltGr, and dead-key Space", () => {
    const sentKeys: KeyEventMsg[] = [];
    const sentMouse: MouseEventMsg[] = [];
    const ctrl = new InputSessionController({
      sendKey: (e) => sentKeys.push(e),
      sendMouse: (e) => sentMouse.push(e),
    });

    // P1-17: macOS Cmd+C where Cocoa suppresses KeyC keyup -> releasing MetaLeft releases 'c' first!
    ctrl.handleKeyDown({ key: "Meta", code: "MetaLeft", metaKey: true });
    ctrl.handleKeyDown({ key: "c", code: "KeyC", metaKey: true });
    ctrl.handleKeyUp({ key: "Meta", code: "MetaLeft", metaKey: false });
    expect(ctrl.hasPressedState()).toBe(false);
    expect(sentKeys.slice(-2)).toEqual([
      { down: false, chr: "c".charCodeAt(0), mode: 0 },
      { down: false, controlKey: ControlKey.Meta, modifiers: undefined, mode: 0 },
    ]);

    // P1-18: Unpaired keyup after compositionend (Enter/Space) MUST NOT leak down:false
    const beforeIme = sentKeys.length;
    ctrl.handleCompositionStart();
    ctrl.handleKeyDown({ key: "Enter", code: "Enter", isComposing: true });
    ctrl.handleCompositionEnd("你好");
    ctrl.handleKeyUp({ key: "Enter", code: "Enter", isComposing: false });
    ctrl.handleKeyUp({ key: " ", code: "Space", isComposing: false });
    expect(sentKeys.slice(beforeIme)).toEqual([
      { press: true, seq: "你好", mode: 0 },
    ]);

    // P1-21: European AltGr ('@' from KeyQ, '{' from Digit7) injects via `seq` without Ctrl/Alt modifiers
    const beforeAltGr = sentKeys.length;
    ctrl.handleKeyDown({
      key: "@",
      code: "KeyQ",
      ctrlKey: true,
      altKey: true,
      getModifierState: (k) => k === "AltGraph",
    });
    ctrl.handleKeyDown({
      key: "{",
      code: "Digit7",
      ctrlKey: true,
      altKey: true,
    });
    // Dead-key + Space (`code: "Space", key: "^"`) sends '^', while plain Space sends ControlKey.Space
    ctrl.handleKeyDown({ key: "^", code: "Space" });
    ctrl.handleKeyUp({ key: "^", code: "Space" });
    ctrl.handleKeyDown({ key: " ", code: "Space" });
    ctrl.handleKeyUp({ key: " ", code: "Space" });
    expect(sentKeys.slice(beforeAltGr)).toEqual([
      { press: true, seq: "@", mode: 0 },
      { press: true, seq: "{", mode: 0 },
      { down: true, chr: "^".charCodeAt(0), modifiers: undefined, mode: 0 },
      { down: false, chr: "^".charCodeAt(0), modifiers: undefined, mode: 0 },
      { down: true, controlKey: ControlKey.Space, modifiers: [], mode: 0 },
      { down: false, controlKey: ControlKey.Space, modifiers: [], mode: 0 },
    ]);

    // P1-19: Trackpad pixel accumulation (threshold 100px) + direction reversal + line deltaMode
    for (let i = 0; i < 9; i++) {
      ctrl.handleWheel(0, 10, [], 0);
    }
    expect(sentMouse).toHaveLength(0); // 90px < 100px
    ctrl.handleWheel(0, 10, [], 0); // 100px -> emits 1 step (-1)
    expect(sentMouse).toHaveLength(1);
    expect(sentMouse[0]).toMatchObject({ x: 0, y: -1 });
    // Reverse direction resets accumulator cleanly and fires after -100px
    ctrl.handleWheel(0, 50, [], 0);
    ctrl.handleWheel(0, -100, [], 0);
    expect(sentMouse).toHaveLength(2);
    expect(sentMouse[1]).toMatchObject({ x: 0, y: 1 });
    // Line deltaMode (3 lines * 40px = 120px) emits 1 step immediately
    ctrl.handleWheel(0, 3, [], 1);
    expect(sentMouse).toHaveLength(3);
    expect(sentMouse[2]).toMatchObject({ x: 0, y: -1 });
  });

  it("Wave 3 (P1-20): throttled RefreshVideo schedules trailing retry timer and bad keyframe counts at most once per attempt", () => {
    let now = 5_000;
    let refreshCalls = 0;
    let fatalCalls = 0;
    let scheduledCb: (() => void) | null = null;
    let scheduledMs = 0;

    const fakeCanvas = {
      width: 0,
      height: 0,
      getContext: () => ({ drawImage: vi.fn() }),
    };

    const renderer = new WebCodecsRenderer({
      canvas: fakeCanvas,
      nowMs: () => now,
      setTimer: (cb, ms) => {
        scheduledCb = cb;
        scheduledMs = ms;
        return 1 as unknown as ReturnType<typeof setTimeout>;
      },
      clearTimer: () => {
        scheduledCb = null;
      },
      onRequestRefreshVideo: () => {
        refreshCalls += 1;
      },
      onFatalError: () => {
        fatalCalls += 1;
      },
      createDecoder: (init) => ({
        state: "unconfigured",
        decodeQueueSize: 0,
        configure() {
          (this as { state: string }).state = "configured";
        },
        decode(chunk) {
          if (chunk.type === "key") {
            // Simulate async decode failure on a bad keyframe while delta frames follow in same batch
            init.error(new Error("corrupt keyframe"));
          } else {
            throw new Error("delta decode on closed decoder");
          }
        },
        close() {
          (this as { state: string }).state = "closed";
        },
      }),
      createChunk: (init) => init as unknown as EncodedVideoChunk,
    });

    // Batch with 1 bad keyframe + 2 trailing deltas MUST close decoder immediately,
    // count as ONLY 1 consecutive error (fatalCalls === 0), and emit initial RefreshVideo.
    renderer.decodeVideoFrame({
      codec: "h264",
      display: 0,
      frames: [
        { data: new Uint8Array([0, 0, 0, 1, 0x67, 0x64, 0x00, 0x28]), key: true, pts: 1n },
        { data: new Uint8Array([1, 2, 3]), key: false, pts: 2n },
        { data: new Uint8Array([4, 5, 6]), key: false, pts: 3n },
      ],
    });
    expect(fatalCalls).toBe(0);
    expect(refreshCalls).toBe(1);

    // 500ms later (inside 2s throttle window), a second failure schedules the trailing retry timer!
    now += 500;
    renderer.decodeVideoFrame({
      codec: "h264",
      display: 0,
      frames: [
        { data: new Uint8Array([0, 0, 0, 1, 0x67, 0x64, 0x00, 0x28]), key: true, pts: 4n },
      ],
    });
    expect(fatalCalls).toBe(0);
    expect(refreshCalls).toBe(1);
    expect(scheduledCb).not.toBeNull();
    expect(scheduledMs).toBe(2000);

    // Trailing timer fires on static desktop -> emits RefreshVideo without needing another frame!
    now += 1500;
    const cb = scheduledCb as unknown as () => void;
    cb();
    expect(refreshCalls).toBe(2);
    // R2-P1-12: Continuous retry timer re-arms itself while needsKeyframe remains true!
    expect(scheduledCb).not.toBeNull();
    now += 2000;
    (scheduledCb as unknown as () => void)();
    expect(refreshCalls).toBe(3);
    renderer.close();
  });

  it("Round 2 (R2-P1-10/11/12 & tail): AltGr modifier release before seq, macOS Option, Cmd+C->Cmd+V atomic chords, NumLock nav, Zstd skippable frame, and mid-session PeerInfo display sync", async () => {
    const sentKeys: KeyEventMsg[] = [];
    const ctrl = new InputSessionController({
      sendKey: (e) => sentKeys.push(e),
      sendMouse: () => {},
    });

    // R2-P1-10: Windows AltGr sends ControlLeft + AltRight down before Backslash (`\`).
    // Before emitting `seq: "\\"`, remote Control & RAlt MUST be released so host doesn't see Ctrl+\ (SIGQUIT)!
    ctrl.handleKeyDown({ key: "Control", code: "ControlLeft", ctrlKey: true });
    ctrl.handleKeyDown({ key: "Alt", code: "AltRight", ctrlKey: true, altKey: true });
    ctrl.handleKeyDown({ key: "\\", code: "Minus", ctrlKey: true, altKey: true });
    expect(sentKeys).toEqual([
      { down: true, controlKey: ControlKey.Control, modifiers: undefined, mode: 0 },
      { down: true, controlKey: ControlKey.RAlt, modifiers: undefined, mode: 0 },
      { down: false, controlKey: ControlKey.Control, mode: 0 },
      { down: false, controlKey: ControlKey.RAlt, mode: 0 },
      { press: true, seq: "\\", mode: 0 },
    ]);
    // Releasing physical AltRight/ControlLeft afterwards emits no duplicate up events
    const afterAltGr = sentKeys.length;
    ctrl.handleKeyUp({ key: "Alt", code: "AltRight" });
    ctrl.handleKeyUp({ key: "Control", code: "ControlLeft" });
    expect(sentKeys.length).toBe(afterAltGr);

    // R2-P1-10: macOS Option+L (`@` on German layout) releases Alt and emits `seq: "@"`
    const beforeOpt = sentKeys.length;
    ctrl.handleKeyDown({ key: "Alt", code: "AltLeft", altKey: true });
    ctrl.handleKeyDown({ key: "@", code: "KeyL", altKey: true });
    expect(sentKeys.slice(beforeOpt)).toEqual([
      { down: true, controlKey: ControlKey.Alt, modifiers: undefined, mode: 0 },
      { down: false, controlKey: ControlKey.Alt, mode: 0 },
      { press: true, seq: "@", mode: 0 },
    ]);

    // R2-P1-11: Holding Meta across Cmd+C -> Cmd+V -> Cmd+Backspace emits atomic down+up per chord (zero sticky keys)
    const beforeMeta = sentKeys.length;
    ctrl.handleKeyDown({ key: "Meta", code: "MetaLeft", metaKey: true });
    ctrl.handleKeyDown({ key: "c", code: "KeyC", metaKey: true });
    ctrl.handleKeyDown({ key: "v", code: "KeyV", metaKey: true });
    ctrl.handleKeyDown({ key: "Backspace", code: "Backspace", metaKey: true });
    ctrl.handleKeyUp({ key: "Meta", code: "MetaLeft", metaKey: false });
    expect(ctrl.hasPressedState()).toBe(false);
    expect(sentKeys.slice(beforeMeta)).toEqual([
      { down: true, controlKey: ControlKey.Meta, modifiers: undefined, mode: 0 },
      { down: true, chr: "c".charCodeAt(0), modifiers: [ControlKey.Meta], mode: 0 },
      { down: false, chr: "c".charCodeAt(0), mode: 0 },
      { down: true, chr: "v".charCodeAt(0), modifiers: [ControlKey.Meta], mode: 0 },
      { down: false, chr: "v".charCodeAt(0), mode: 0 },
      { down: true, controlKey: ControlKey.Backspace, modifiers: [ControlKey.Meta], mode: 0 },
      { down: false, controlKey: ControlKey.Backspace, mode: 0 },
      { down: false, controlKey: ControlKey.Meta, modifiers: undefined, mode: 0 },
    ]);

    // NumLock OFF: Numpad2 with key "ArrowDown" maps to ControlKey.DownArrow (not Numpad2)
    const beforeNum = sentKeys.length;
    ctrl.handleKeyDown({ key: "ArrowDown", code: "Numpad2" });
    ctrl.handleKeyUp({ key: "ArrowDown", code: "Numpad2" });
    expect(sentKeys.slice(beforeNum)).toEqual([
      { down: true, controlKey: ControlKey.DownArrow, modifiers: [], mode: 0 },
      { down: false, controlKey: ControlKey.DownArrow, modifiers: [], mode: 0 },
    ]);

    // Zstd skippable frame (RFC 8878 §3.1.2) followed by valid RLE frame passes precheck
    const skippablePlusRle = new Uint8Array([
      0x50, 0x2a, 0x4d, 0x18, 0x02, 0x00, 0x00, 0x00, 0xaa, 0xbb, // skippable frame (2B payload)
      0x28, 0xb5, 0x2f, 0xfd, 0x20, 0x04, 0x23, 0x00, 0x00, 0x41, // 4-byte RLE frame ('AAAA')
    ]);
    expect(() => precheckAllZstdFrames(skippablePlusRle)).not.toThrow();

    // R2-P1-12: Mid-session standalone PeerInfo changing `currentDisplay` syncs renderer display
    const serverSignKp = nacl.sign.keyPair();
    const srvBoxKp = nacl.box.keyPair();
    const hostSignKp = nacl.sign.keyPair();
    const hostBoxKp = nacl.box.keyPair();
    let hostCipher: StreamCipher | null = null;
    let relWs: FakeWebSocket | null = null;
    const decodedChunks: { type: string; data: Uint8Array }[] = [];

    const engine = new WebClientSessionEngine({
      postMessage: () => {},
      isConfigSupported: async () => ({ supported: true }),
      createDecoder: () => ({
        state: "unconfigured",
        decodeQueueSize: 0,
        configure() {
          (this as { state: string }).state = "configured";
        },
        decode(chunk) {
          decodedChunks.push(chunk as unknown as { type: string; data: Uint8Array });
        },
        close() {
          (this as { state: string }).state = "closed";
        },
      }),
      createChunk: (init) => init as unknown as EncodedVideoChunk,
      createWebSocket: (url) => {
        const ws = new FakeWebSocket();
        if (url.includes("/ws/id")) {
          const { frame: srvKx, advertisedPk } = makeServerKeyExchangeFrame(serverSignKp, srvBoxKp, 1);
          queueMicrotask(() => {
            ws.emitOpen();
            ws.emitBinary(srvKx);
            const srvCipher = completeServerSideKx(ws.sent[0]!, srvBoxKp, advertisedPk, 1);
            ws.emitBinary(
              srvCipher.encryptFrame(
                encodeRendezvousMessage({
                  type: "relay_response",
                  value: {
                    socketAddr: new Uint8Array(0),
                    uuid: "",
                    relayServer: "127.0.0.1:21117",
                    refuseReason: "",
                    version: "1.5.0",
                    feedback: 0,
                  },
                }),
              ),
            );
          });
        } else {
          relWs = ws;
          ws.onSend = (raw) => {
            if (!hostCipher && ws.sent.length === 2) {
              const msg = decodePeerMessage(raw);
              if (msg.type === "public_key") {
                const sym = nacl.box.open(
                  msg.value.symmetricValue,
                  new Uint8Array(24),
                  msg.value.asymmetricValue,
                  hostBoxKp.secretKey,
                )!;
                hostCipher = StreamCipher.newV1Split(sym, false, {
                  initiatorPk: msg.value.asymmetricValue,
                  responderPk: hostBoxKp.publicKey,
                  advertised: KX_VERSION_LATEST,
                  picked: msg.value.kxVersion,
                });
              }
            }
          };
          queueMicrotask(() => {
            ws.emitOpen();
            const idPkWire = encodeIdPk({
              id: "185669937",
              pk: hostBoxKp.publicKey,
              dtlsFingerprint: "",
              kxVersion: 1,
            });
            ws.emitBinary(
              encodePeerMessage({
                type: "signed_id",
                value: { id: nacl.sign(idPkWire, hostSignKp.secretKey) },
              }),
            );
          });
        }
        return ws;
      },
    });

    await engine.start(
      {
        wsBaseUrl: "wss://desk.example.com",
        wsSignalPath: "/ws/id",
        wsRelayPath: "/ws/relay",
        wsSignalTicket: "s-r2",
        wsRelayTicket: "r-r2",
        relayAuthToken: "tok-r2",
        serverPublicKey: encodeBase64(serverSignKp.publicKey),
        targetPeerId: "185669937",
        targetPublicKey: encodeBase64(hostSignKp.publicKey),
        myName: "Operator",
      },
      { width: 0, height: 0, getContext: () => ({ drawImage: vi.fn() }) },
    );
    await new Promise((r) => setTimeout(r, 15));
    const wsRel = relWs!;
    const hc = hostCipher!;

    // Connect on display 0
    wsRel.emitBinary(
      hc.encryptFrame(
        encodePeerMessage({
          type: "login_response",
          value: {
            enableTrustedDevices: false,
            peerInfo: {
              username: "bob",
              hostname: "host",
              platform: "Linux",
              version: "1.5.0",
              currentDisplay: 0,
              sasEnabled: false,
              platformAdditions: "",
              displays: [
                { x: 0, y: 0, width: 1920, height: 1080, name: "D0", online: true, cursorEmbedded: true, scale: 1 },
                { x: 1920, y: 0, width: 1920, height: 1080, name: "D1", online: true, cursorEmbedded: true, scale: 1 },
              ],
            },
          },
        }),
      ),
    );
    // Host pushes standalone PeerInfo switching active display to 1 -> display-1 keyframes MUST decode!
    wsRel.emitBinary(
      hc.encryptFrame(
        encodePeerMessage({
          type: "peer_info",
          value: {
            username: "bob",
            hostname: "host",
            platform: "Linux",
            version: "1.5.0",
            currentDisplay: 1,
            sasEnabled: false,
            platformAdditions: "",
            displays: [
              { x: 0, y: 0, width: 1920, height: 1080, name: "D0", online: true, cursorEmbedded: true, scale: 1 },
              { x: 1920, y: 0, width: 1920, height: 1080, name: "D1", online: true, cursorEmbedded: true, scale: 1 },
            ],
          },
        }),
      ),
    );
    wsRel.emitBinary(
      hc.encryptFrame(
        encodePeerMessage({
          type: "video_frame",
          value: {
            codec: "vp9",
            display: 1,
            frames: [{ data: new Uint8Array([9, 8, 7, 6]), key: true, pts: 10n }],
          },
        }),
      ),
    );
    expect(decodedChunks).toHaveLength(1);
    expect(decodedChunks[0]!.type).toBe("key");
    engine.disconnect();
  });

  it("supports invertWheel, wheelSpeed scaling, swapCtrlMeta without sticky keys, and sendLockScreen in InputSessionController", () => {
    const mouseEvents: MouseEventMsg[] = [];
    const keyEvents: KeyEventMsg[] = [];
    const ctrl = new InputSessionController({
      sendMouse: (ev) => mouseEvents.push(ev),
      sendKey: (ev) => keyEvents.push(ev),
    });

    // Normal wheel down (+100px) -> RustDesk stepY = -1
    ctrl.handleWheel(0, 100, []);
    expect(mouseEvents[mouseEvents.length - 1]).toMatchObject({ x: 0, y: -1 });

    // Enable invertWheel -> wheel down (+100px) becomes stepY = +1, horizontal flips too
    ctrl.setInvertWheel(true);
    ctrl.handleWheel(100, 100, []);
    expect(mouseEvents[mouseEvents.length - 1]).toMatchObject({ x: 1, y: 1 });

    // Wheel speed 2x -> 50px reaches 100px threshold immediately
    ctrl.setWheelSpeed(2);
    ctrl.handleWheel(0, 50, []);
    expect(mouseEvents[mouseEvents.length - 1]).toMatchObject({ x: 0, y: 1 });

    // Wheel speed 0.5x -> 100px accumulates only 50px (no emit), second 100px emits 1 step
    const beforeSlow = mouseEvents.length;
    ctrl.setWheelSpeed(0.5);
    ctrl.handleWheel(0, 100, []);
    expect(mouseEvents.length).toBe(beforeSlow);
    ctrl.handleWheel(0, 100, []);
    expect(mouseEvents.length).toBe(beforeSlow + 1);
    expect(mouseEvents[mouseEvents.length - 1]).toMatchObject({ x: 0, y: 1 });

    // Swap Ctrl/Cmd: MetaLeft maps to ControlKey.Control, ControlLeft maps to ControlKey.Meta;
    // macOS Cmd+C (physical metaKey=true) still sends atomic down+up so key 'c' never sticks!
    ctrl.setSwapCtrlMeta(true, { sendToRemote: true });
    ctrl.handleKeyDown({ key: "Meta", code: "MetaLeft", metaKey: true });
    ctrl.handleKeyDown({ key: "c", code: "KeyC", metaKey: true });
    ctrl.handleKeyUp({ key: "Meta", code: "MetaLeft", metaKey: false });
    expect(keyEvents).toEqual([
      { down: true, controlKey: ControlKey.Control, modifiers: undefined, mode: KeyboardMode.Legacy },
      { down: true, chr: 99, modifiers: [ControlKey.Control], mode: KeyboardMode.Legacy },
      { down: false, chr: 99, mode: KeyboardMode.Legacy },
      { down: false, controlKey: ControlKey.Control, modifiers: undefined, mode: KeyboardMode.Legacy },
    ]);
    expect(ctrl.hasPressedState()).toBe(false);

    // Toggling swapCtrlMeta while ControlLeft is held releases old remote key cleanly
    keyEvents.length = 0;
    ctrl.handleKeyDown({ key: "Control", code: "ControlLeft", ctrlKey: true });
    expect(keyEvents[0]).toMatchObject({ down: true, controlKey: ControlKey.Meta });
    ctrl.setSwapCtrlMeta(false, { sendToRemote: true });
    expect(keyEvents[1]).toMatchObject({ down: false, controlKey: ControlKey.Meta });
    expect(ctrl.hasPressedState()).toBe(false);

    // sendLockScreen emits ControlKey.LockScreen (101)
    keyEvents.length = 0;
    ctrl.sendLockScreen();
    expect(keyEvents).toEqual([
      { press: true, controlKey: ControlKey.LockScreen, mode: KeyboardMode.Legacy },
    ]);
  });

  it("applies initialOptions in LoginRequest, sends minimal live Misc::Option deltas, and surfaces BackNotification feedback", async () => {
    const serverSignKp = nacl.sign.keyPair();
    const serverBoxKp = nacl.box.keyPair();
    const hostSignKp = nacl.sign.keyPair();
    const hostBoxKp = nacl.box.keyPair();
    const posted: WorkerToMainMessage[] = [];

    let relWs: FakeWebSocket | null = null;
    let hostCipher: StreamCipher | null = null;
    const hostReceivedMsgs: ReturnType<typeof decodePeerMessage>[] = [];

    const engine = new WebClientSessionEngine({
      postMessage: (m) => posted.push(m),
      isConfigSupported: async (cfg) => ({
        supported: cfg.codec.startsWith("vp09") || cfg.codec.startsWith("avc1.42"),
      }),
      createWebSocket: (url) => {
        const ws = new FakeWebSocket();
        if (url.includes("/ws/id")) {
          const { frame, advertisedPk } = makeServerKeyExchangeFrame(serverSignKp, serverBoxKp, 1);
          let sigCipher: StreamCipher | null = null;
          ws.onSend = (bytes) => {
            if (!sigCipher) {
              sigCipher = completeServerSideKx(bytes, serverBoxKp, advertisedPk, 1);
              return;
            }
            const plain = sigCipher.decryptFrame(bytes);
            const req = decodeRendezvousMessage(plain);
            if (req.type === "request_relay") {
              ws.emitBinary(
                sigCipher.encryptFrame(
                  encodeRendezvousMessage({
                    type: "relay_response",
                    value: {
                      socketAddr: new Uint8Array(0),
                      uuid: req.value.uuid,
                      relayServer: "relay.local",
                      refuseReason: "",
                      version: "1.5.0",
                      feedback: 0,
                    },
                  }),
                ),
              );
            }
          };
          queueMicrotask(() => {
            ws.emitOpen();
            ws.emitBinary(frame);
          });
        } else {
          relWs = ws;
          let step = 0;
          ws.onSend = (bytes) => {
            step += 1;
            if (step === 1) return;
            if (step === 2) {
              const pkMsg = decodePeerMessage(bytes);
              if (pkMsg.type !== "public_key") throw new Error("expected public_key");
              const sym = nacl.box.open(
                pkMsg.value.symmetricValue,
                new Uint8Array(24),
                pkMsg.value.asymmetricValue,
                hostBoxKp.secretKey,
              )!;
              hostCipher = StreamCipher.newV1Split(sym, false, {
                initiatorPk: pkMsg.value.asymmetricValue,
                responderPk: hostBoxKp.publicKey,
                advertised: 1,
                picked: pkMsg.value.kxVersion,
              });
              ws.emitBinary(
                hostCipher.encryptFrame(
                  encodePeerMessage({
                    type: "hash",
                    value: { salt: "s1", challenge: "c1" },
                  }),
                ),
              );
              return;
            }
            if (hostCipher) {
              const plain = hostCipher.decryptFrame(bytes);
              if (plain.byteLength > 0) {
                hostReceivedMsgs.push(decodePeerMessage(plain));
              }
            }
          };
          queueMicrotask(() => {
            ws.emitOpen();
            const idPkWire = encodeIdPk({
              id: "185669937",
              pk: hostBoxKp.publicKey,
              dtlsFingerprint: "",
              kxVersion: 1,
            });
            ws.emitBinary(
              encodePeerMessage({
                type: "signed_id",
                value: { id: nacl.sign(idPkWire, hostSignKp.secretKey) },
              }),
            );
          });
        }
        return ws;
      },
    });

    const testCorrelationId = "01950000-0000-7000-8000-000000000042";
    await engine.start(
      {
        sessionCorrelationId: testCorrelationId,
        wsBaseUrl: "wss://desk.example.com",
        wsSignalPath: "/ws/id",
        wsRelayPath: "/ws/relay",
        wsSignalTicket: "s-opt",
        wsRelayTicket: "r-opt",
        relayAuthToken: "tok-opt",
        serverPublicKey: encodeBase64(serverSignKp.publicKey),
        targetPeerId: "185669937",
        targetPublicKey: encodeBase64(hostSignKp.publicKey),
        myName: "Operator",
        initialOptions: {
          imageQuality: "best",
          customFps: 60,
          preferCodec: "h264",
          showRemoteCursor: false,
          clipboardSync: false,
          lockAfterSessionEnd: true,
          // Safety invariant: even if passed true, start() must never auto-enable these!
          blockInput: true,
          privacyMode: true,
        },
      },
      { width: 0, height: 0, getContext: () => ({ drawImage: vi.fn() }) },
    );
    await new Promise((r) => setTimeout(r, 15));

    // Capabilities posted after codec probe
    expect(posted).toContainEqual({
      type: "capabilities",
      supportedCodecs: ["vp9", "h264"],
    });

    // Submit password -> inspect decoded LoginRequest.option & deterministic sessionId (R4-P1-03 / R4-P1-06)
    engine.submitPassword("secret", false);
    const loginMsg = hostReceivedMsgs.find((m) => m.type === "login_request");
    expect(loginMsg?.type).toBe("login_request");
    if (loginMsg?.type === "login_request") {
      expect(loginMsg.value.sessionId).toBe(BigInt(deriveWebClientSessionId(testCorrelationId)));
      expect(loginMsg.value.option).toMatchObject({
        imageQuality: ImageQuality.Best,
        customFps: 60,
        showRemoteCursor: BoolOption.No,
        // R4-P1-06: Host clipboard channel stays enabled even when browser auto-sync is unchecked
        disableClipboard: BoolOption.No,
        lockAfterSessionEnd: BoolOption.Yes,
      });
      expect(loginMsg.value.option?.supportedDecoding?.prefer).toBe(PreferCodec.H264);
      expect(loginMsg.value.option?.blockInput).toBeUndefined();
      expect(loginMsg.value.option?.privacyMode).toBeUndefined();
    }

    // Complete login -> connected
    const wsRel = relWs!;
    const hc = hostCipher!;
    wsRel.emitBinary(
      hc.encryptFrame(
        encodePeerMessage({
          type: "login_response",
          value: {
            enableTrustedDevices: false,
            peerInfo: {
              username: "bob",
              hostname: "host",
              platform: "Windows",
              version: "1.5.0",
              currentDisplay: 0,
              sasEnabled: true,
              platformAdditions: "",
              displays: [
                { x: 0, y: 0, width: 1920, height: 1080, name: "D0", online: true, cursorEmbedded: true, scale: 1 },
              ],
            },
          },
        }),
      ),
    );

    // Live option update: toggling clipboardSync OFF must NOT send disableClipboard=Yes (R4-P1-06)
    hostReceivedMsgs.length = 0;
    engine.updateOptions({ clipboardSync: false });
    expect(hostReceivedMsgs).toHaveLength(0);

    // Live option update: change ONLY imageQuality -> minimal Misc::Option delta!
    hostReceivedMsgs.length = 0;
    engine.updateOptions({ imageQuality: "low" });
    expect(hostReceivedMsgs).toHaveLength(1);
    expect(hostReceivedMsgs[0]).toEqual({
      type: "misc",
      value: {
        type: "option",
        value: { imageQuality: ImageQuality.Low },
      },
    });

    // Live codec switch -> sends supportedDecoding + refresh_video
    hostReceivedMsgs.length = 0;
    engine.updateOptions({ preferCodec: "vp9" });
    expect(hostReceivedMsgs).toHaveLength(2);
    expect(hostReceivedMsgs[0]?.type).toBe("misc");
    if (hostReceivedMsgs[0]?.type === "misc" && hostReceivedMsgs[0].value.type === "option") {
      expect(hostReceivedMsgs[0].value.value.supportedDecoding?.prefer).toBe(PreferCodec.VP9);
    }
    expect(hostReceivedMsgs[1]).toEqual({
      type: "misc",
      value: { type: "refresh_video", value: true },
    });

    // Host replies with BackNotification for BlockInput & PrivacyMode
    wsRel.emitBinary(
      hc.encryptFrame(
        encodePeerMessage({
          type: "misc",
          value: {
            type: "back_notification",
            value: {
              blockInputState: BlockInputState.BlkOnSucceeded,
              details: "",
              implKey: "",
            },
          },
        }),
      ),
    );
    wsRel.emitBinary(
      hc.encryptFrame(
        encodePeerMessage({
          type: "misc",
          value: {
            type: "back_notification",
            value: {
              privacyModeState: PrivacyModeState.PrvNotSupported,
              details: "",
              implKey: "",
            },
          },
        }),
      ),
    );

    expect(posted).toContainEqual({
      type: "option_feedback",
      kind: "block_input",
      active: true,
      message: "Remote keyboard & mouse input blocked.",
      isError: false,
    });
    expect(posted).toContainEqual({
      type: "option_feedback",
      kind: "privacy_mode",
      active: false,
      message: "Privacy mode is not supported on this remote host.",
      isError: true,
    });

    engine.disconnect();
  });

  it("R4-P1-07: maps macOS Cmd+Option+<Key> non-ASCII symbols and Dead keys via physical ev.code", () => {
    expect(
      mapDomKey({ key: "¬", code: "KeyL", metaKey: true, altKey: true }),
    ).toEqual({ kind: "chr", charCode: "l".charCodeAt(0) });
    expect(
      mapDomKey({ key: "Dead", code: "KeyI", metaKey: true, altKey: true }),
    ).toEqual({ kind: "chr", charCode: "i".charCodeAt(0) });
    expect(
      mapDomKey({ key: "™", code: "Digit2", metaKey: true, altKey: true }),
    ).toEqual({ kind: "chr", charCode: "2".charCodeAt(0) });
    expect(
      mapDomKey({ key: "“", code: "BracketLeft", metaKey: true, altKey: true }),
    ).toEqual({ kind: "chr", charCode: "[".charCodeAt(0) });

    // With Swap Ctrl/Cmd enabled, macOS Cmd+Option+L and Cmd+Option+I send Ctrl+Alt+l / Ctrl+Alt+i
    const keyEvents: KeyEventMsg[] = [];
    const ctrl = new InputSessionController(
      {
        sendMouse: () => {},
        sendKey: (ev) => keyEvents.push(ev),
      },
      { swapCtrlMeta: true },
    );

    ctrl.handleKeyDown({ key: "Meta", code: "MetaLeft", metaKey: true });
    ctrl.handleKeyDown({ key: "Alt", code: "AltLeft", metaKey: true, altKey: true });
    ctrl.handleKeyDown({ key: "¬", code: "KeyL", metaKey: true, altKey: true });
    ctrl.handleKeyDown({ key: "Dead", code: "KeyI", metaKey: true, altKey: true });
    ctrl.handleKeyUp({ key: "Alt", code: "AltLeft", metaKey: true, altKey: false });
    ctrl.handleKeyUp({ key: "Meta", code: "MetaLeft", metaKey: false, altKey: false });

    expect(keyEvents).toEqual([
      { down: true, controlKey: ControlKey.Control, modifiers: undefined, mode: KeyboardMode.Legacy },
      { down: true, controlKey: ControlKey.Alt, modifiers: undefined, mode: KeyboardMode.Legacy },
      {
        down: true,
        chr: "l".charCodeAt(0),
        modifiers: [ControlKey.Control, ControlKey.Alt],
        mode: KeyboardMode.Legacy,
      },
      { down: false, chr: "l".charCodeAt(0), mode: KeyboardMode.Legacy },
      {
        down: true,
        chr: "i".charCodeAt(0),
        modifiers: [ControlKey.Control, ControlKey.Alt],
        mode: KeyboardMode.Legacy,
      },
      { down: false, chr: "i".charCodeAt(0), mode: KeyboardMode.Legacy },
      { down: false, controlKey: ControlKey.Alt, modifiers: undefined, mode: KeyboardMode.Legacy },
      { down: false, controlKey: ControlKey.Control, modifiers: undefined, mode: KeyboardMode.Legacy },
    ]);
    expect(keyEvents.some((e) => e.seq !== undefined)).toBe(false);
    expect(ctrl.hasPressedState()).toBe(false);
  });

  it("R4-P2-02: drops cross-codec delta frames without throwing and recovers on new-codec keyframe", () => {
    let now = 20_000;
    let refreshCalls = 0;
    const decodeErrors: Error[] = [];
    const decoders: { codec: string; decodedTypes: string[] }[] = [];

    const renderer = new WebCodecsRenderer({
      canvas: { width: 0, height: 0, getContext: () => ({ drawImage: vi.fn() }) },
      onRequestRefreshVideo: () => {
        refreshCalls += 1;
      },
      onError: (err) => decodeErrors.push(err),
      onFatalError: (err) => decodeErrors.push(err),
      nowMs: () => now,
      createChunk: (init) => init as unknown as EncodedVideoChunk,
      createDecoder: () => {
        const rec = { codec: "", decodedTypes: [] as string[] };
        decoders.push(rec);
        return {
          state: "unconfigured",
          decodeQueueSize: 0,
          configure(cfg) {
            rec.codec = cfg.codec;
            (this as { state: string }).state = "configured";
          },
          decode(chunk) {
            const c = chunk as unknown as { type: string; data: Uint8Array };
            // Simulate WebCodecs throwing if H.264 Annex-B data is fed to a VP9 decoder
            if (rec.codec.startsWith("vp09") && c.data[0] === 0 && c.data[1] === 0) {
              throw new Error("Cross-codec bitstream fed to VP9 decoder!");
            }
            rec.decodedTypes.push(c.type);
          },
          close() {
            (this as { state: string }).state = "closed";
          },
        };
      },
    });

    // 1. Configure VP9 decoder via keyframe
    renderer.decodeVideoFrame({
      codec: "vp9",
      display: 0,
      frames: [{ data: new Uint8Array([0x82, 0x49, 0x83, 0x42]), key: true, pts: 10n }],
    });
    expect(decoders).toHaveLength(1);
    expect(decoders[0]!.decodedTypes).toEqual(["key"]);
    expect(renderer.isAwaitingKeyframe()).toBe(false);

    // 2. Cross-codec H.264 delta arrives before keyframe -> MUST drop safely & request RefreshVideo!
    renderer.decodeVideoFrame({
      codec: "h264",
      display: 0,
      frames: [{ data: new Uint8Array([0, 0, 0, 1, 0x41, 0x9a]), key: false, pts: 26n }],
    });
    expect(decodeErrors).toHaveLength(0);
    expect(decoders[0]!.decodedTypes).toEqual(["key"]);
    expect(renderer.isAwaitingKeyframe()).toBe(true);
    expect(refreshCalls).toBe(1);

    // 3. Fresh H.264 keyframe reconfigures cleanly to avc1.* and decodes
    now += 100;
    renderer.decodeVideoFrame({
      codec: "h264",
      display: 0,
      frames: [
        { data: new Uint8Array([0, 0, 0, 1, 0x67, 0x64, 0x00, 0x28]), key: true, pts: 42n },
      ],
    });
    expect(decoders).toHaveLength(2);
    expect(decoders[1]!.codec).toBe("avc1.640028");
    expect(decoders[1]!.decodedTypes).toEqual(["key"]);
    expect(renderer.isAwaitingKeyframe()).toBe(false);
    expect(renderer.sampleTelemetryAndResetFps().droppedDeltaFrames).toBe(1);
    renderer.close();
  });

  it("v1.1.0: KeyboardMode.Map sends platform hardware keycodes for macOS/Windows/Linux IMEs, honors swapCtrlMeta, and releases cleanly", () => {
    const keys: KeyEventMsg[] = [];
    const ctrl = new InputSessionController(
      {
        sendMouse: () => {},
        sendKey: (ev) => keys.push(ev),
      },
      {
        keyboardMode: "map",
        targetPlatform: "macos",
      },
    );

    // macOS: KeyN (kVK_ANSI_N = 0x2d), Space (0x31) -> KeyboardMode.Map
    ctrl.handleKeyDown({ key: "n", code: "KeyN" });
    ctrl.handleKeyUp({ key: "n", code: "KeyN" });
    ctrl.handleKeyDown({ key: " ", code: "Space" });
    ctrl.handleKeyUp({ key: " ", code: "Space" });
    expect(keys).toEqual([
      { down: true, chr: 0x2d, mode: KeyboardMode.Map },
      { down: false, chr: 0x2d, mode: KeyboardMode.Map },
      { down: true, chr: 0x31, mode: KeyboardMode.Map },
      { down: false, chr: 0x31, mode: KeyboardMode.Map },
    ]);

    // Windows: ArrowUp (extended 0xE048), KeyA (0x1e), swapCtrlMeta MetaLeft -> ControlLeft (0x1d)
    keys.length = 0;
    ctrl.setTargetPlatform("windows", { sendToRemote: true });
    ctrl.setSwapCtrlMeta(true, { sendToRemote: true });
    ctrl.handleKeyDown({ key: "ArrowUp", code: "ArrowUp" });
    ctrl.handleKeyUp({ key: "ArrowUp", code: "ArrowUp" });
    ctrl.handleKeyDown({ key: "Meta", code: "MetaLeft", metaKey: true });
    ctrl.handleKeyDown({ key: "c", code: "KeyC", metaKey: true });
    ctrl.handleKeyUp({ key: "Meta", code: "MetaLeft", metaKey: false });
    expect(keys).toEqual([
      { down: true, chr: 0xe048, mode: KeyboardMode.Map },
      { down: false, chr: 0xe048, mode: KeyboardMode.Map },
      { down: true, chr: 0x1d, mode: KeyboardMode.Map },
      // Atomic Meta+C non-modifier chord prevents macOS Cocoa stuck keys
      { down: true, chr: 0x2e, mode: KeyboardMode.Map },
      { down: false, chr: 0x2e, mode: KeyboardMode.Map },
      { down: false, chr: 0x1d, mode: KeyboardMode.Map },
    ]);

    // Linux + releaseAll releases non-modifiers BEFORE modifiers
    keys.length = 0;
    ctrl.setTargetPlatform("linux", { sendToRemote: true });
    ctrl.setSwapCtrlMeta(false, { sendToRemote: true });
    ctrl.handleKeyDown({ key: "Shift", code: "ShiftLeft", shiftKey: true });
    ctrl.handleKeyDown({ key: "A", code: "KeyA", shiftKey: true });
    ctrl.releaseAll({ sendToRemote: true });
    expect(keys).toEqual([
      { down: true, chr: 50, mode: KeyboardMode.Map },
      { down: true, chr: 38, mode: KeyboardMode.Map },
      { down: false, chr: 38, mode: KeyboardMode.Map },
      { down: false, chr: 50, mode: KeyboardMode.Map },
    ]);
  });
});
