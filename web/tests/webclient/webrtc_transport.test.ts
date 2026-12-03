import nacl from "tweetnacl";
import { describe, expect, it } from "vitest";
import {
  KX_VERSION_LATEST,
  StreamCipher,
  encodeBase64,
  respondWebRtcPeerSignedId,
} from "../../src/webclient/crypto";
import {
  decodePeerMessage,
  decodeRendezvousMessage,
  encodeIdPk,
  encodePeerMessage,
  encodeRendezvousMessage,
} from "../../src/webclient/proto";
import type { WorkerToMainMessage } from "../../src/webclient/protocol";
import { WebClientSessionEngine } from "../../src/webclient/sessionEngine";
import type { BinaryWebSocketLike } from "../../src/webclient/signaling";
import {
  WEBRTC_FRAG_END,
  WEBRTC_FRAG_MORE,
  WebRtcFrameReassembler,
  decodeWebRtcEndpoint,
  encodeWebRtcEndpoint,
  extractSdpDtlsFingerprint,
  fragmentWebRtcMessage,
} from "../../src/webclient/webrtcTransport";

function signAttached(msg: Uint8Array, sk: Uint8Array): Uint8Array {
  return nacl.sign(msg, sk);
}

function encodeKxParamsProto(pk: Uint8Array, version: number): Uint8Array {
  const prefix = new TextEncoder().encode("rdkx-params");
  const out = new Uint8Array(prefix.byteLength + 2 + pk.byteLength + 2);
  let off = 0;
  out.set(prefix, off);
  off += prefix.byteLength;
  out[off++] = (1 << 3) | 2;
  out[off++] = pk.byteLength;
  out.set(pk, off);
  off += pk.byteLength;
  out[off++] = (2 << 3) | 0;
  out[off++] = version;
  return out;
}

class MockSocket implements BinaryWebSocketLike {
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
  }

  close(): void {
    this.closed = true;
    this.readyState = 3;
  }

  emitOpen(): void {
    this.onopen?.({});
  }

  emitBinary(bytes: Uint8Array): void {
    this.onmessage?.({ data: bytes });
  }
}

describe("v1.1.0 WebRTC P2P transport, framing, DTLS pinning & fallback", () => {
  it("encodes and decodes RustDesk webrtc:// SDP envelopes and extracts DTLS fingerprints", () => {
    const sampleSdp = [
      "v=0",
      "o=- 12345 2 IN IP4 127.0.0.1",
      "s=-",
      "a=fingerprint:sha-256 B5:78:11:22:33:44:55:66",
      "m=application 9 UDP/DTLS/SCTP webrtc-datachannel",
    ].join("\r\n");

    const ep = encodeWebRtcEndpoint({ type: "offer", sdp: sampleSdp, icePolicy: "all" });
    expect(ep.startsWith("webrtc://")).toBe(true);

    const decoded = decodeWebRtcEndpoint(ep);
    expect(decoded.type).toBe("offer");
    expect(decoded.sdp).toBe(sampleSdp);
    expect(decoded.icePolicy).toBe("all");
    expect(extractSdpDtlsFingerprint(decoded.sdp)).toBe("sha-256 B5:78:11:22:33:44:55:66");

    expect(() => decodeWebRtcEndpoint("https://bad")).toThrow(/prefix/i);
    expect(extractSdpDtlsFingerprint("v=0\r\ns=-\r\n")).toBeNull();
  });

  it("fragments and reassembles RustDesk DataChannel packets (0x01 MORE / 0x00 END)", () => {
    // Small message -> single 0x00 packet
    const small = new Uint8Array([1, 2, 3, 4]);
    const smallPkts = fragmentWebRtcMessage(small);
    expect(smallPkts).toHaveLength(1);
    expect(smallPkts[0]![0]).toBe(WEBRTC_FRAG_END);

    const reassembler = new WebRtcFrameReassembler();
    expect(reassembler.push(smallPkts[0]!)).toEqual(small);

    // Large 150 KiB keyframe -> 3 chunks (0x01, 0x01, 0x00)
    const big = new Uint8Array(150_000);
    for (let i = 0; i < big.length; i++) big[i] = i & 0xff;
    const bigPkts = fragmentWebRtcMessage(big, 60_000);
    expect(bigPkts).toHaveLength(3);
    expect(bigPkts[0]![0]).toBe(WEBRTC_FRAG_MORE);
    expect(bigPkts[1]![0]).toBe(WEBRTC_FRAG_MORE);
    expect(bigPkts[2]![0]).toBe(WEBRTC_FRAG_END);

    expect(reassembler.push(bigPkts[0]!)).toBeNull();
    expect(reassembler.push(bigPkts[1]!)).toBeNull();
    const out = reassembler.push(bigPkts[2]!);
    expect(out).toEqual(big);

    // Reject unknown fragment marker and oversized frames fail-closed
    expect(() => reassembler.push(new Uint8Array([0x02, 0xaa]))).toThrow(/marker/i);
    const tinyCap = new WebRtcFrameReassembler(10);
    expect(() => tinyCap.push(new Uint8Array([WEBRTC_FRAG_END, ...new Uint8Array(11)]))).toThrow(
      /maximum/i,
    );
  });

  it("enforces fail-closed DTLS fingerprint pinning in respondWebRtcPeerSignedId", () => {
    const hostEd = nacl.sign.keyPair();
    const hostBox = nacl.box.keyPair();
    const fp = "sha-256 AA:BB:CC:DD:EE:FF";

    const validIdPk = encodeIdPk({
      id: "185669937",
      pk: hostBox.publicKey,
      dtlsFingerprint: fp,
      kxVersion: 1,
    });
    const signedValid = { id: signAttached(validIdPk, hostEd.secretKey) };

    // Case-insensitive match succeeds with kxVersion=0
    const res = respondWebRtcPeerSignedId(
      signedValid,
      "185669937",
      hostEd.publicKey,
      "SHA-256 aa:bb:cc:dd:ee:ff",
    );
    expect(res.reply.type).toBe("public_key");
    if (res.reply.type === "public_key") {
      expect(res.reply.value.kxVersion).toBe(0);
    }

    // Mismatched DTLS fingerprint MUST fail closed
    expect(() =>
      respondWebRtcPeerSignedId(signedValid, "185669937", hostEd.publicKey, "sha-256 00:00:00"),
    ).toThrow(/DTLS fingerprint mismatch/i);

    // Empty signed DTLS fingerprint MUST fail closed (blocks downgrade / MITM)
    const emptyFpSigned = {
      id: signAttached(
        encodeIdPk({
          id: "185669937",
          pk: hostBox.publicKey,
          dtlsFingerprint: "",
          kxVersion: 1,
        }),
        hostEd.secretKey,
      ),
    };
    expect(() =>
      respondWebRtcPeerSignedId(emptyFpSigned, "185669937", hostEd.publicKey, fp),
    ).toThrow(/DTLS fingerprint mismatch/i);
  });

  it("completes full WebRTC P2P negotiation, DTLS-pinned SignedId, and auto-submits savedPassword", async () => {
    const serverEd = nacl.sign.keyPair();
    const serverBox = nacl.box.keyPair();
    const hostEd = nacl.sign.keyPair();
    const hostBox = nacl.box.keyPair();

    const sockets: MockSocket[] = [];
    const posted: WorkerToMainMessage[] = [];
    const engine = new WebClientSessionEngine({
      postMessage: (msg) => posted.push(msg),
      createWebSocket: () => {
        const ws = new MockSocket();
        sockets.push(ws);
        return ws;
      },
      isConfigSupported: async () => ({ supported: true }),
      nowMs: () => 1_700_000_000_000,
    });

    const fakeCanvas = {
      width: 0,
      height: 0,
      getContext: () => ({ drawImage: () => {} }),
    };

    const startPromise = engine.start(
      {
        wsBaseUrl: "wss://desk.example.com",
        wsSignalPath: "/ws/id",
        wsRelayPath: "/ws/relay",
        wsSignalTicket: "sig-t",
        wsRelayTicket: "rel-t",
        relayAuthToken: "auth-tok",
        serverPublicKey: encodeBase64(serverEd.publicKey),
        targetPeerId: "185669937",
        targetPublicKey: encodeBase64(hostEd.publicKey),
        myName: "Tester",
        webrtcEnabled: true,
        iceServers: [{ urls: "stun:desk.example.com:21116" }],
        transportMode: "auto",
        savedPassword: "my-fixed-password",
      },
      fakeCanvas,
    );

    // Wait for /ws/id to open
    await new Promise((r) => setTimeout(r, 15));
    expect(sockets).toHaveLength(1);
    const sigWs = sockets[0]!;

    // 1. Server sends KeyExchange v1
    const srvPubWithBit255 = serverBox.publicKey.slice();
    srvPubWithBit255[31]! |= 0x80;
    const srvKx = encodeRendezvousMessage({
      type: "key_exchange",
      value: {
        keys: [signAttached(srvPubWithBit255, serverEd.secretKey)],
        version: KX_VERSION_LATEST,
        signedParams: signAttached(
          encodeKxParamsProto(srvPubWithBit255, KX_VERSION_LATEST),
          serverEd.secretKey,
        ),
      },
    });
    sigWs.emitBinary(srvKx);

    await new Promise((r) => setTimeout(r, 10));
    // Client replied with KeyExchange and asked main thread to create WebRTC offer
    expect(sigWs.sent.length).toBeGreaterThanOrEqual(1);
    const clientKx = decodeRendezvousMessage(sigWs.sent[0]!);
    expect(clientKx.type).toBe("key_exchange");
    if (clientKx.type !== "key_exchange") throw new Error("expected key_exchange");
    const symKey = nacl.box.open(
      clientKx.value.keys[1]!,
      new Uint8Array(24),
      clientKx.value.keys[0]!,
      serverBox.secretKey,
    )!;
    const serverSigCipher = StreamCipher.newV1Split(symKey, false, {
      initiatorPk: clientKx.value.keys[0]!,
      responderPk: srvPubWithBit255,
      advertised: KX_VERSION_LATEST,
      picked: KX_VERSION_LATEST,
    });

    expect(posted.some((m) => m.type === "webrtc_create_offer")).toBe(true);

    // 2. Main thread supplies SDP offer + local ICE candidate
    const localFp = "sha-256 11:22:33:44";
    const remoteFp = "sha-256 55:66:77:88";
    const offerEp = encodeWebRtcEndpoint({
      type: "offer",
      sdp: `v=0\r\na=fingerprint:${localFp}\r\n`,
      icePolicy: "all",
    });
    engine.handleWebRtcOfferReady(offerEp, localFp);
    await new Promise((r) => setTimeout(r, 10));

    // Engine sent PunchHoleRequest over /ws/id
    const phPlain = serverSigCipher.decryptFrame(sigWs.sent[1]!);
    const phMsg = decodeRendezvousMessage(phPlain);
    expect(phMsg.type).toBe("punch_hole_request");

    // 3. Server forwards PunchHoleResponse with SDP answer -> engine forwards to main thread
    const answerEp = encodeWebRtcEndpoint({
      type: "answer",
      sdp: `v=0\r\na=fingerprint:${remoteFp}\r\n`,
    });
    const phrWire = encodeRendezvousMessage({
      type: "punch_hole_response",
      value: {
        socketAddr: new Uint8Array(0),
        pk: signAttached(
          encodeIdPk({
            id: "185669937",
            pk: hostEd.publicKey,
            dtlsFingerprint: "",
            kxVersion: 0,
          }),
          serverEd.secretKey,
        ),
        failure: 0,
        relayServer: "",
        otherFailure: "",
        feedback: 0,
        isUdp: false,
        webrtcSdpAnswer: answerEp,
      },
    });
    sigWs.emitBinary(serverSigCipher.encryptFrame(phrWire));
    expect(posted).toContainEqual({ type: "webrtc_set_answer", answerEndpoint: answerEp });

    // 4. WebRTC DataChannel opens!
    engine.handleWebRtcOpen(remoteFp);
    await startPromise;

    expect(posted).toContainEqual({
      type: "transport",
      transport: "webrtc",
      iceCandidateType: null,
    });
    // /ws/relay was NEVER opened!
    expect(sockets).toHaveLength(1);

    // 5. Host sends SignedId over WebRTC DataChannel (pinned to remoteFp)
    const hostSignedId = encodePeerMessage({
      type: "signed_id",
      value: {
        id: signAttached(
          encodeIdPk({
            id: "185669937",
            pk: hostBox.publicKey,
            dtlsFingerprint: remoteFp,
            kxVersion: 1,
          }),
          hostEd.secretKey,
        ),
      },
    });
    engine.handleWebRtcRxFrame(hostSignedId);
    const txFrames = posted.filter((m) => m.type === "webrtc_tx_frame");
    expect(txFrames).toHaveLength(1);
    const pubKeyReply = decodePeerMessage(new Uint8Array(txFrames[0]!.frame));
    expect(pubKeyReply.type).toBe("public_key");

    // 6. Host sends Hash -> engine AUTOMATICALLY submits savedPassword!
    engine.handleWebRtcRxFrame(
      encodePeerMessage({
        type: "hash",
        value: { salt: "s1", challenge: "c1" },
      }),
    );
    const txFramesAfterHash = posted.filter((m) => m.type === "webrtc_tx_frame");
    expect(txFramesAfterHash).toHaveLength(2);
    const autoLoginMsg = decodePeerMessage(new Uint8Array(txFramesAfterHash[1]!.frame));
    expect(autoLoginMsg.type).toBe("login_request");
    if (autoLoginMsg.type === "login_request") {
      expect(autoLoginMsg.value.password.byteLength).toBe(32);
    }

    // 7. If host rejects savedPassword -> emits password_error with savedPasswordInvalid: true
    engine.handleWebRtcRxFrame(
      encodePeerMessage({
        type: "login_response",
        value: { error: "Wrong Password", enableTrustedDevices: false },
      }),
    );
    expect(posted).toContainEqual({
      type: "password_error",
      message: "Wrong Password",
      savedPasswordInvalid: true,
    });

    engine.disconnect("done");
  });

  it("seamlessly falls back to /ws/relay on the same /ws/id when host returns no WebRTC answer (1.4.x)", async () => {
    const serverEd = nacl.sign.keyPair();
    const serverBox = nacl.box.keyPair();
    const hostEd = nacl.sign.keyPair();

    const sockets: MockSocket[] = [];
    const posted: WorkerToMainMessage[] = [];
    const engine = new WebClientSessionEngine({
      postMessage: (msg) => posted.push(msg),
      createWebSocket: () => {
        const ws = new MockSocket();
        sockets.push(ws);
        return ws;
      },
      isConfigSupported: async () => ({ supported: true }),
    });

    const startPromise = engine.start(
      {
        wsBaseUrl: "wss://desk.example.com",
        wsSignalPath: "/ws/id",
        wsRelayPath: "/ws/relay",
        wsSignalTicket: "sig-t",
        wsRelayTicket: "rel-t",
        relayAuthToken: "auth-tok",
        serverPublicKey: encodeBase64(serverEd.publicKey),
        targetPeerId: "185669937",
        targetPublicKey: encodeBase64(hostEd.publicKey),
        myName: "Tester",
        webrtcEnabled: true,
        iceServers: [{ urls: "stun:desk.example.com:21116" }],
        transportMode: "auto",
      },
      { width: 0, height: 0, getContext: () => ({ drawImage: () => {} }) },
    );

    await new Promise((r) => setTimeout(r, 15));
    const sigWs = sockets[0]!;
    const srvPubWithBit255 = serverBox.publicKey.slice();
    srvPubWithBit255[31]! |= 0x80;
    sigWs.emitBinary(
      encodeRendezvousMessage({
        type: "key_exchange",
        value: {
          keys: [signAttached(srvPubWithBit255, serverEd.secretKey)],
          version: KX_VERSION_LATEST,
          signedParams: signAttached(
            encodeKxParamsProto(srvPubWithBit255, KX_VERSION_LATEST),
            serverEd.secretKey,
          ),
        },
      }),
    );

    await new Promise((r) => setTimeout(r, 10));
    const clientKx = decodeRendezvousMessage(sigWs.sent[0]!);
    if (clientKx.type !== "key_exchange") throw new Error("expected kx");
    const symKey = nacl.box.open(
      clientKx.value.keys[1]!,
      new Uint8Array(24),
      clientKx.value.keys[0]!,
      serverBox.secretKey,
    )!;
    const serverSigCipher = StreamCipher.newV1Split(symKey, false, {
      initiatorPk: clientKx.value.keys[0]!,
      responderPk: srvPubWithBit255,
      advertised: KX_VERSION_LATEST,
      picked: KX_VERSION_LATEST,
    });

    // Main thread creates offer -> PunchHoleRequest sent
    engine.handleWebRtcOfferReady(
      encodeWebRtcEndpoint({ type: "offer", sdp: "v=0\r\na=fingerprint:sha-256 AA\r\n" }),
      "sha-256 AA",
    );
    await new Promise((r) => setTimeout(r, 10));
    expect(decodeRendezvousMessage(serverSigCipher.decryptFrame(sigWs.sent[1]!)).type).toBe(
      "punch_hole_request",
    );

    // 1.4.x host replies with PunchHoleResponse with EMPTY webrtcSdpAnswer
    sigWs.emitBinary(
      serverSigCipher.encryptFrame(
        encodeRendezvousMessage({
          type: "punch_hole_response",
          value: {
            socketAddr: new Uint8Array(0),
            pk: new Uint8Array(0),
            failure: 0,
            relayServer: "",
            otherFailure: "",
            feedback: 0,
            isUdp: false,
            webrtcSdpAnswer: "",
          },
        }),
      ),
    );

    // Engine immediately closes WebRTC and sends RequestRelay on the SAME /ws/id!
    expect(posted).toContainEqual({ type: "webrtc_close" });
    const reqRelayMsg = decodeRendezvousMessage(serverSigCipher.decryptFrame(sigWs.sent[2]!));
    expect(reqRelayMsg.type).toBe("request_relay");

    // Server sends RelayResponse -> engine opens /ws/relay and reports transport: "relay"
    sigWs.emitBinary(
      serverSigCipher.encryptFrame(
        encodeRendezvousMessage({
          type: "relay_response",
          value: {
            socketAddr: new Uint8Array(0),
            uuid: "relay-uuid-fallback",
            relayServer: "",
            refuseReason: "",
            version: "1.4.1",
            feedback: 0,
          },
        }),
      ),
    );
    await startPromise;

    expect(sockets).toHaveLength(2);
    expect(
      posted.some((m) => m.type === "transport" && m.transport === "relay"),
    ).toBe(true);

    engine.disconnect("done");
  });
});
