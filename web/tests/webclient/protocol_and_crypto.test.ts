import { describe, expect, it } from "vitest";
import {
  KX_VERSION_LATEST,
  StreamCipher,
  bytesEqual,
  computeLoginPasswordHash,
  respondPeerSignedId,
  respondServerKeyExchange,
  verifyIdPk,
} from "../../src/webclient/crypto";
import {
  ClipboardFormat,
  ControlKey,
  KeyboardMode,
  Permission,
  decodePeerMessage,
  decodeRendezvousMessage,
  encodePeerMessage,
  encodeRendezvousMessage,
} from "../../src/webclient/proto";
import {
  MAX_CLIPBOARD_DECOMPRESSED_BYTES,
  decompressZstdBounded,
} from "../../src/webclient/zstd";

function fromHex(hex: string): Uint8Array {
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = Number.parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

function toHex(bytes: Uint8Array): string {
  return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
}

// Exact golden wire bytes produced by `crates/cinder-proto/src/crypto.rs::rust_to_ts_cross_language_golden_vectors`
const VECTORS = {
  SERVER_PK: "2152f8d19b791d24453242e15f2eab6cb7cffa7b6a5ed30097960e069881db12",
  HOST_PK: "c6822637c7d310ec57627be00ba259d253749f4aaf644470cffbe53a35f73242",
  SRV_KX_V1:
    "ca01d5010a60358876426b87b42aa69b783634d6d889a3ad78f8bc3d2fc7a8fc83192829325ba98bace471ab12fc69092aecbe5f7dcfed4aad2c9547bea58c1eb364584db50c7b4e909bbe7ffe44c465a220037d608ee35897d31ef972f07f74892cb0f73f9310011a6f3b5ce9628e6d26a76fcb0fc961089afe9b32abe7a598a05a256e3f231de6ee3a5b913854f20e4db1e80ea8130ca96a793b1359baf8407ed95f8dc30552044f0572646b782d706172616d730a207b4e909bbe7ffe44c465a220037d608ee35897d31ef972f07f74892cb0f73f931001",
  RELAY_RESP:
    "9a0187011a0f3132372e302e302e313a32313131372a6d396d084d7290b3a7722f321acb6dea8fd6202a6766e4270913597f74be8c3c6f3d5304a311b94086b6f21cab45917cd1896bb5b6cf4b18ade4abbbc621463f0a0a093138353636393933371220c6822637c7d310ec57627be00ba259d253749f4aaf644470cffbe53a35f732423a05312e352e30",
  REQ_RELAY:
    "92013f0a09313835363639393337122430313935303030302d303030302d373030302d383030302d3030303030303030303030312801420a77632d746f6b2d616263",
  HOST_SIGNED_ID:
    "1a710a6f1e9cc5f36f527867b802f7d470f9645c64230bfa26d90afacb95d9251273093e1e37ba02c2479f6af9a9a6a4d466dd772a5f5797807a1d3101939ce5d6eb40020a0931383536363939333712200faa684ed28867b97f4a6a2dee5df8ce974e76b7018e3f22a1c4cf2678570f202001",
  MOUSE: "520c080910ef011884072202041d",
  KEY: "7a090801284142011d4802",
  VFRAME: "321552110a0f0a080000000167640028100118b9607002",
  MULTI_CLIP:
    "e201290a12120e3c623e69676e6f7265643c2f623e28020a131211e4bda0e5a5bd2043696e6465724465736b",
  MISC_SW: "9a010f2a0d080110ff1d20800f28b8083001",
  MISC_PERM: "9a010432020802",
  TEST_DELAY: "2a0b08fbe68b90ad331001180e",
  HASH_MSG: "4a100a0673616c742d3112066368616c2d31",
};

/** Builds a valid RFC 8878 Zstd single-segment Raw block frame. */
function makeZstdRawFrame(payload: Uint8Array): Uint8Array {
  // Magic (4) + FHD (1: single-segment, 4-byte FCS -> 0xA0) + FCS (4) + BlockHeader (3: last=1, type=0 Raw, size=len) + payload
  const out = new Uint8Array(4 + 1 + 4 + 3 + payload.byteLength);
  const dv = new DataView(out.buffer);
  dv.setUint32(0, 0xfd2fb528, true);
  out[4] = 0xa0; // fcsFlag=2 (4 bytes), singleSegment=1
  dv.setUint32(5, payload.byteLength, true);
  const bh = (payload.byteLength << 3) | 1; // last_block=1, type=0 (Raw)
  out[9] = bh & 0xff;
  out[10] = (bh >>> 8) & 0xff;
  out[11] = (bh >>> 16) & 0xff;
  out.set(payload, 12);
  return out;
}

/** Builds a valid RFC 8878 Zstd RLE compression bomb (repeated blocks of 128 KiB each). */
function makeZstdRleBomb(numBlocks: number, includeFcs: boolean): Uint8Array {
  const blockSize = 128 * 1024 - 1; // max zstd block size (128 KiB - 1)
  const totalExpanded = numBlocks * blockSize;
  const headerLen = includeFcs ? 4 + 1 + 4 : 4 + 1 + 1;
  const out = new Uint8Array(headerLen + numBlocks * 4);
  const dv = new DataView(out.buffer);
  dv.setUint32(0, 0xfd2fb528, true);
  let off = 4;
  if (includeFcs) {
    out[off++] = 0xa0; // fcsFlag=2 (4B), singleSegment=1
    dv.setUint32(off, totalExpanded, true);
    off += 4;
  } else {
    out[off++] = 0x00; // fcsFlag=0, singleSegment=0 -> Window_Descriptor follows, NO FCS!
    out[off++] = 0x50; // 128 KiB window
  }
  for (let i = 0; i < numBlocks; i++) {
    const isLast = i === numBlocks - 1 ? 1 : 0;
    const bh = (blockSize << 3) | (1 << 1) | isLast; // block_type = 1 (RLE)
    out[off++] = bh & 0xff;
    out[off++] = (bh >>> 8) & 0xff;
    out[off++] = (bh >>> 16) & 0xff;
    out[off++] = 0x41; // 'A'
  }
  return out;
}

describe("P3-3 Rust <-> TypeScript Crypto & Protobuf Golden Vectors", () => {
  it("matches upstream hbb_common v0/v1 StreamCipher & password hash vectors bit-for-bit", () => {
    const key = new Uint8Array(32).fill(0x11);
    const encV0 = StreamCipher.newV0(key);
    const sealed = encV0.encryptFrame(new TextEncoder().encode("hello"));
    expect(toHex(sealed)).toBe("3b768f827fdcc4af555b9e42533be6611e2c333481");

    // Decrypting 0- and 1-byte heartbeats must NOT advance recvSeq
    const decV0 = StreamCipher.newV0(key);
    expect(decV0.decryptFrame(new Uint8Array(0)).byteLength).toBe(0);
    expect(decV0.decryptFrame(new Uint8Array([0x00])).byteLength).toBe(1);
    expect(new TextDecoder().decode(decV0.decryptFrame(sealed))).toBe("hello");

    const initPk = new Uint8Array(32).fill(0x22);
    const respPk = new Uint8Array(32).fill(0x33);
    const split1 = StreamCipher.newV1Split(key, true, {
      initiatorPk: initPk,
      responderPk: respPk,
      advertised: 1,
      picked: 1,
    });
    const keys1 = split1.debugKeys();
    expect(toHex(keys1.sendKey)).toBe(
      "c189ec6e1935c0751cfc85a0f075405cae507d7925bb19687caf56cbb54e0ecf",
    );
    expect(toHex(keys1.recvKey!)).toBe(
      "8a62648e9195cb10ea900c0a24d2a166c1e982347a2dc6833c3e756bf5715d36",
    );

    const split3 = StreamCipher.newV1Split(key, true, {
      initiatorPk: initPk,
      responderPk: respPk,
      advertised: 3,
      picked: 1,
    });
    const keys3 = split3.debugKeys();
    expect(toHex(keys3.sendKey)).toBe(
      "25b0778ae600f9731c7fa457d1cc5d40071b0aa3d34c90b53e1d5344b0e7123a",
    );
    expect(toHex(keys3.recvKey!)).toBe(
      "5bbde0ac6a708d4cd1ff807125d79cb6030bde62f7a66b6cc1a79e31bd657756",
    );

    const digest = computeLoginPasswordHash("s3cr3t!", "salt-1", "chal-1");
    expect(toHex(digest)).toBe(
      "7bb0a30015a35a8c98cc2992cda8e9df7e5579a81f6d00b5cda5d4449e153ecf",
    );
  });

  it("verifies Leg A Rust KeyExchange v1, RequestRelay, and signed RelayResponse bit-for-bit", () => {
    const serverPk = fromHex(VECTORS.SERVER_PK);
    const hostPk = fromHex(VECTORS.HOST_PK);

    const srvMsg = decodeRendezvousMessage(fromHex(VECTORS.SRV_KX_V1));
    expect(srvMsg.type).toBe("key_exchange");
    if (srvMsg.type !== "key_exchange") throw new Error("unreachable");

    const res = respondServerKeyExchange(srvMsg.value, serverPk, KX_VERSION_LATEST);
    expect(res.negotiatedVersion).toBe(1);
    expect(res.reply.type).toBe("key_exchange");

    // Tampered signed_params MUST fail closed!
    const badKx = {
      ...srvMsg.value,
      signedParams: srvMsg.value.signedParams.slice(),
    };
    badKx.signedParams[0] = (badKx.signedParams[0] ?? 0) ^ 0xff;
    expect(() => respondServerKeyExchange(badKx, serverPk, KX_VERSION_LATEST)).toThrow();

    // RequestRelay exact wire encoding parity with Rust `prost`
    const encodedReq = encodeRendezvousMessage({
      type: "request_relay",
      value: {
        id: "185669937",
        uuid: "01950000-0000-7000-8000-000000000001",
        secure: true,
        connType: 0,
        token: "wc-tok-abc",
      },
    });
    expect(toHex(encodedReq)).toBe(VECTORS.REQ_RELAY);

    // Server-signed RelayResponse Pk(IdPk) verification
    const rrMsg = decodeRendezvousMessage(fromHex(VECTORS.RELAY_RESP));
    expect(rrMsg.type).toBe("relay_response");
    if (rrMsg.type !== "relay_response") throw new Error("unreachable");
    expect(rrMsg.value.version).toBe("1.5.0");
    expect(rrMsg.value.pk).toBeDefined();
    const idPk = verifyIdPk(rrMsg.value.pk!, serverPk);
    expect(idPk.id).toBe("185669937");
    expect(bytesEqual(idPk.pk, hostPk)).toBe(true);
  });

  it("verifies Leg B Rust SignedId v1, rejects peer ID mismatch (R15), and matches message.proto wire bytes", () => {
    const hostPk = fromHex(VECTORS.HOST_PK);
    const signedMsg = decodePeerMessage(fromHex(VECTORS.HOST_SIGNED_ID));
    expect(signedMsg.type).toBe("signed_id");
    if (signedMsg.type !== "signed_id") throw new Error("unreachable");

    // R15: Valid signature with mismatched target peer ID MUST fail closed
    expect(() =>
      respondPeerSignedId(signedMsg.value, "999999999", hostPk, KX_VERSION_LATEST),
    ).toThrow(/mismatch/i);

    const ok = respondPeerSignedId(signedMsg.value, "185669937", hostPk, KX_VERSION_LATEST);
    expect(ok.negotiatedVersion).toBe(1);
    expect(ok.reply.type).toBe("public_key");

    // Byte-exact parity on MouseEvent (negative ZigZag x=-120 + packed modifiers), KeyEvent,
    // VideoFrame, MultiClipboards, Misc(SwitchDisplay, PermissionInfo), TestDelay, Hash
    expect(
      toHex(
        encodePeerMessage({
          type: "mouse_event",
          value: {
            mask: (1 << 3) | 1,
            x: -120,
            y: 450,
            modifiers: [ControlKey.Control, ControlKey.Shift],
          },
        }),
      ),
    ).toBe(VECTORS.MOUSE);
    const decMouse = decodePeerMessage(fromHex(VECTORS.MOUSE));
    expect(decMouse).toEqual({
      type: "mouse_event",
      value: {
        mask: 9,
        x: -120,
        y: 450,
        modifiers: [ControlKey.Control, ControlKey.Shift],
      },
    });

    expect(
      toHex(
        encodePeerMessage({
          type: "key_event",
          value: {
            down: true,
            press: false,
            unicode: "A".codePointAt(0),
            modifiers: [ControlKey.Shift],
            mode: KeyboardMode.Translate,
          },
        }),
      ),
    ).toBe(VECTORS.KEY);

    const decVf = decodePeerMessage(fromHex(VECTORS.VFRAME));
    expect(decVf.type).toBe("video_frame");
    if (decVf.type === "video_frame") {
      expect(decVf.value.codec).toBe("h264");
      expect(decVf.value.display).toBe(2);
      expect(decVf.value.frames[0]?.key).toBe(true);
      expect(decVf.value.frames[0]?.pts).toBe(12345n);
    }

    const decClip = decodePeerMessage(fromHex(VECTORS.MULTI_CLIP));
    expect(decClip.type).toBe("multi_clipboards");
    if (decClip.type === "multi_clipboards") {
      expect(decClip.value).toHaveLength(2);
      expect(decClip.value[0]?.format).toBe(ClipboardFormat.Html);
      expect(decClip.value[1]?.format).toBe(ClipboardFormat.Text);
      expect(new TextDecoder().decode(decClip.value[1]!.content)).toBe("你好 CinderDesk");
    }

    const decSw = decodePeerMessage(fromHex(VECTORS.MISC_SW));
    expect(decSw).toEqual({
      type: "misc",
      value: {
        type: "switch_display",
        value: {
          display: 1,
          x: -1920,
          y: 0,
          width: 1920,
          height: 1080,
          cursorEmbedded: true,
        },
      },
    });

    const decPerm = decodePeerMessage(fromHex(VECTORS.MISC_PERM));
    expect(decPerm).toEqual({
      type: "misc",
      value: {
        type: "permission_info",
        value: { permission: Permission.Clipboard, enabled: false },
      },
    });

    const decTd = decodePeerMessage(fromHex(VECTORS.TEST_DELAY));
    expect(decTd).toEqual({
      type: "test_delay",
      value: { time: 1_764_460_000_123n, fromClient: true, lastDelay: 14 },
    });

    const decHash = decodePeerMessage(fromHex(VECTORS.HASH_MSG));
    expect(decHash).toEqual({
      type: "hash",
      value: { salt: "salt-1", challenge: "chal-1" },
    });
  });

  it("decompresses valid Zstd clipboard payloads and rejects >1 MiB compression bombs (with or without FCS)", () => {
    const sample = new TextEncoder().encode("CinderDesk 剪贴板压缩文本测试 — ".repeat(64));
    const zstdFrame = makeZstdRawFrame(sample);
    const out = decompressZstdBounded(zstdFrame, MAX_CLIPBOARD_DECOMPRESSED_BYTES);
    expect(new TextDecoder().decode(out)).toBe(new TextDecoder().decode(sample));

    // 10 blocks × ~128 KiB = ~1.28 MiB > 1 MiB limit: rejected with FCS header
    const bombWithFcs = makeZstdRleBomb(10, true);
    expect(() =>
      decompressZstdBounded(bombWithFcs, MAX_CLIPBOARD_DECOMPRESSED_BYTES),
    ).toThrow(/exceeding 1048576-byte limit/i);

    // Same ~1.28 MiB RLE bomb WITHOUT FCS header: aborted mid-stream at > 1 MiB
    const bombNoFcs = makeZstdRleBomb(10, false);
    expect(() =>
      decompressZstdBounded(bombNoFcs, MAX_CLIPBOARD_DECOMPRESSED_BYTES),
    ).toThrow(/exceeded 1048576-byte safety limit/i);

    // #10: Concatenated 2-frame Zstd where Frame 1 has small window and Frame 2 declares a 16 MiB
    // window MUST be rejected upfront by precheckAllZstdFrames before fzstd allocates frame 2!
    const frame1 = makeZstdRawFrame(new TextEncoder().encode("ok-frame-1"));
    // Frame 2: non-single-segment (FHD=0x00), Window_Descriptor=0x70 => exponent=14 => 2^(10+14)=16 MiB!
    const frame2HugeWin = new Uint8Array([
      0x28, 0xb5, 0x2f, 0xfd, 0x00, 0x70, 0x01, 0x00, 0x00,
    ]);
    const concatBomb = new Uint8Array(frame1.byteLength + frame2HugeWin.byteLength);
    concatBomb.set(frame1, 0);
    concatBomb.set(frame2HugeWin, frame1.byteLength);
    expect(() =>
      decompressZstdBounded(concatBomb, MAX_CLIPBOARD_DECOMPRESSED_BYTES),
    ).toThrow(/frame #2 window size .* exceeds/i);

    // Valid concatenated 2-frame Zstd within bounds decompresses cleanly
    const frame2Ok = makeZstdRawFrame(new TextEncoder().encode("+frame-2"));
    const concatOk = new Uint8Array(frame1.byteLength + frame2Ok.byteLength);
    concatOk.set(frame1, 0);
    concatOk.set(frame2Ok, frame1.byteLength);
    expect(
      new TextDecoder().decode(
        decompressZstdBounded(concatOk, MAX_CLIPBOARD_DECOMPRESSED_BYTES),
      ),
    ).toBe("ok-frame-1+frame-2");
  });
});
