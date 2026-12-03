/**
 * Zero-dependency Proto3 wire encoder/decoder strictly aligned with CinderDesk's vendored
 * RustDesk `rendezvous.proto` and `message.proto` (compatible with 1.4.1 & 1.5.x).
 *
 * Strictly confined to the lazy-loaded `web/src/webclient/` tree (never imported by initial UI).
 */

const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder("utf-8", { fatal: false });

const WIRE_VARINT = 0;
const WIRE_FIXED64 = 1;
const WIRE_BYTES = 2;
const WIRE_FIXED32 = 5;

const MAX_PROTO_RECURSION = 16;

// ---------------------------------------------------------------------------
// Low-level Protobuf Binary Reader / Writer
// ---------------------------------------------------------------------------

class ProtoWriter {
  private buf: Uint8Array;
  private len = 0;

  constructor(initialCapacity = 128) {
    this.buf = new Uint8Array(initialCapacity);
  }

  private ensure(extra: number): void {
    const needed = this.len + extra;
    if (needed <= this.buf.length) return;
    let cap = this.buf.length;
    while (cap < needed) cap *= 2;
    const next = new Uint8Array(cap);
    next.set(this.buf.subarray(0, this.len), 0);
    this.buf = next;
  }

  writeByte(b: number): void {
    this.ensure(1);
    this.buf[this.len++] = b & 0xff;
  }

  writeRaw(bytes: Uint8Array): void {
    if (bytes.byteLength === 0) return;
    this.ensure(bytes.byteLength);
    this.buf.set(bytes, this.len);
    this.len += bytes.byteLength;
  }

  writeTag(field: number, wireType: number): void {
    this.writeVarint32(((field << 3) | wireType) >>> 0);
  }

  writeVarint32(value: number): void {
    let v = value >>> 0;
    while (v >= 0x80) {
      this.writeByte((v & 0x7f) | 0x80);
      v >>>= 7;
    }
    this.writeByte(v);
  }

  writeInt32(value: number): void {
    if (value >= 0) {
      this.writeVarint32(value);
    } else {
      // Negative int32 in proto3 is sign-extended to 64-bit two's complement (10 bytes).
      this.writeVarint64(BigInt.asUintN(64, BigInt(value | 0)));
    }
  }

  writeSint32(value: number): void {
    const n = value | 0;
    const zigzag = ((n << 1) ^ (n >> 31)) >>> 0;
    this.writeVarint32(zigzag);
  }

  writeVarint64(value: bigint): void {
    let v = BigInt.asUintN(64, value);
    while (v >= 0x80n) {
      this.writeByte(Number((v & 0x7fn) | 0x80n));
      v >>= 7n;
    }
    this.writeByte(Number(v));
  }

  writeBool(field: number, value: boolean | undefined): void {
    if (!value) return;
    this.writeTag(field, WIRE_VARINT);
    this.writeByte(1);
  }

  writeUint32Field(field: number, value: number | undefined): void {
    if (!value) return;
    this.writeTag(field, WIRE_VARINT);
    this.writeVarint32(value);
  }

  writeInt32Field(field: number, value: number | undefined): void {
    if (!value) return;
    this.writeTag(field, WIRE_VARINT);
    this.writeInt32(value);
  }

  writeSint32Field(field: number, value: number | undefined): void {
    if (!value) return;
    this.writeTag(field, WIRE_VARINT);
    this.writeSint32(value);
  }

  writeInt64Field(field: number, value: bigint | number | undefined): void {
    if (value === undefined) return;
    const b = typeof value === "bigint" ? value : BigInt(Math.trunc(value));
    if (b === 0n) return;
    this.writeTag(field, WIRE_VARINT);
    this.writeVarint64(b);
  }

  writeUint64Field(field: number, value: bigint | number | undefined): void {
    if (value === undefined) return;
    const b = typeof value === "bigint" ? value : BigInt(Math.trunc(value));
    if (b === 0n) return;
    this.writeTag(field, WIRE_VARINT);
    this.writeVarint64(b);
  }

  writeStringField(field: number, value: string | undefined): void {
    if (!value) return;
    const encoded = textEncoder.encode(value);
    this.writeTag(field, WIRE_BYTES);
    this.writeVarint32(encoded.byteLength);
    this.writeRaw(encoded);
  }

  writeBytesField(field: number, value: Uint8Array | undefined): void {
    if (!value || value.byteLength === 0) return;
    this.writeTag(field, WIRE_BYTES);
    this.writeVarint32(value.byteLength);
    this.writeRaw(value);
  }

  /** Writes a bytes/message field even when empty (used for oneof presence). */
  writeEmbeddedMessage(field: number, bytes: Uint8Array): void {
    this.writeTag(field, WIRE_BYTES);
    this.writeVarint32(bytes.byteLength);
    this.writeRaw(bytes);
  }

  writePackedVarint32Field(field: number, values: readonly number[] | undefined): void {
    if (!values || values.length === 0) return;
    const sub = new ProtoWriter(values.length * 2);
    for (const v of values) {
      sub.writeInt32(v);
    }
    const payload = sub.finish();
    this.writeTag(field, WIRE_BYTES);
    this.writeVarint32(payload.byteLength);
    this.writeRaw(payload);
  }

  writeDoubleField(field: number, value: number | undefined): void {
    if (!value) return;
    this.writeTag(field, WIRE_FIXED64);
    this.ensure(8);
    const dv = new DataView(this.buf.buffer, this.buf.byteOffset + this.len, 8);
    dv.setFloat64(0, value, true);
    this.len += 8;
  }

  finish(): Uint8Array {
    return this.buf.slice(0, this.len);
  }
}

class ProtoReader {
  readonly buf: Uint8Array;
  pos = 0;
  readonly end: number;
  readonly depth: number;

  constructor(buf: Uint8Array, start = 0, end = buf.byteLength, depth = 0) {
    if (depth > MAX_PROTO_RECURSION) {
      throw new Error("Protobuf recursion limit exceeded");
    }
    this.buf = buf;
    this.pos = start;
    this.end = end;
    this.depth = depth;
  }

  eof(): boolean {
    return this.pos >= this.end;
  }

  readVarintBigInt(): bigint {
    let result = 0n;
    let shift = 0n;
    for (let i = 0; i < 10; i++) {
      if (this.pos >= this.end) {
        throw new Error("Truncated protobuf varint");
      }
      const b = this.buf[this.pos++]!;
      result |= BigInt(b & 0x7f) << shift;
      if ((b & 0x80) === 0) {
        return result;
      }
      shift += 7n;
    }
    throw new Error("Malformed protobuf varint (>10 bytes)");
  }

  readTag(): { field: number; wireType: number } {
    const rawTag = this.readVarintBigInt();
    if (rawTag > 0xffffffffn) {
      throw new Error(`Protobuf tag overflows uint32: ${rawTag.toString()}`);
    }
    const tag = Number(rawTag);
    const field = tag >>> 3;
    const wireType = tag & 0x07;
    if (field <= 0) {
      throw new Error(`Invalid protobuf field number: ${field}`);
    }
    return { field, wireType };
  }

  readUint32(): number {
    const v = this.readVarintBigInt();
    if (v > 0xffffffffn) {
      throw new Error(`Protobuf uint32 overflows 32 bits: ${v.toString()}`);
    }
    return Number(v) >>> 0;
  }

  readInt32(): number {
    const v = this.readVarintBigInt();
    if (v > 0xffffffffn && v < 0xffffffff80000000n) {
      throw new Error(`Protobuf int32 overflows 32 bits: ${v.toString()}`);
    }
    return Number(v & 0xffffffffn) | 0;
  }

  readSint32(): number {
    const u = this.readUint32();
    return (u >>> 1) ^ -(u & 1);
  }

  readInt64(): bigint {
    return BigInt.asIntN(64, this.readVarintBigInt());
  }

  readUint64(): bigint {
    return BigInt.asUintN(64, this.readVarintBigInt());
  }

  readBool(): boolean {
    return this.readVarintBigInt() !== 0n;
  }

  readDouble(): number {
    if (this.pos + 8 > this.end) {
      throw new Error("Truncated protobuf fixed64");
    }
    const dv = new DataView(this.buf.buffer, this.buf.byteOffset + this.pos, 8);
    const v = dv.getFloat64(0, true);
    this.pos += 8;
    return v;
  }

  readBytes(): Uint8Array {
    const len = this.readUint32();
    if (len < 0 || this.pos + len > this.end) {
      throw new Error(`Truncated protobuf length-delimited field (len=${len})`);
    }
    const slice = this.buf.subarray(this.pos, this.pos + len);
    this.pos += len;
    return slice;
  }

  readSubReader(): ProtoReader {
    const len = this.readUint32();
    if (len < 0 || this.pos + len > this.end) {
      throw new Error(`Truncated protobuf embedded message (len=${len})`);
    }
    const start = this.pos;
    this.pos += len;
    return new ProtoReader(this.buf, start, start + len, this.depth + 1);
  }

  readString(): string {
    const len = this.readUint32();
    if (len < 0 || this.pos + len > this.end) {
      throw new Error(`Truncated protobuf string (len=${len})`);
    }
    const s = textDecoder.decode(this.buf.subarray(this.pos, this.pos + len));
    this.pos += len;
    return s;
  }

  readPackedOrUnpackedInt32(wireType: number, out: number[]): void {
    if (wireType === WIRE_BYTES) {
      const sub = this.readSubReader();
      while (!sub.eof()) {
        out.push(sub.readInt32());
      }
    } else if (wireType === WIRE_VARINT) {
      out.push(this.readInt32());
    } else {
      this.skip(wireType);
    }
  }

  skip(wireType: number): void {
    switch (wireType) {
      case WIRE_VARINT:
        this.readVarintBigInt();
        return;
      case WIRE_FIXED64:
        if (this.pos + 8 > this.end) throw new Error("Truncated fixed64");
        this.pos += 8;
        return;
      case WIRE_BYTES: {
        const len = this.readUint32();
        if (this.pos + len > this.end) throw new Error("Truncated bytes");
        this.pos += len;
        return;
      }
      case WIRE_FIXED32:
        if (this.pos + 4 > this.end) throw new Error("Truncated fixed32");
        this.pos += 4;
        return;
      default:
        throw new Error(`Unsupported protobuf wire type: ${wireType}`);
    }
  }
}

// ---------------------------------------------------------------------------
// Enums (matching rendezvous.proto & message.proto)
// ---------------------------------------------------------------------------

export const ConnType = {
  DEFAULT_CONN: 0,
  FILE_TRANSFER: 1,
  PORT_FORWARD: 2,
  RDP: 3,
  VIEW_CAMERA: 4,
  TERMINAL: 5,
} as const;

export const ImageQuality = {
  NotSet: 0,
  Low: 2,
  Balanced: 3,
  Best: 4,
} as const;

export const BoolOption = {
  NotSet: 0,
  No: 1,
  Yes: 2,
} as const;

export const PreferCodec = {
  Auto: 0,
  VP9: 1,
  H264: 2,
  H265: 3,
  VP8: 4,
  AV1: 5,
} as const;

export const Chroma = {
  I420: 0,
  I444: 1,
} as const;

export const KeyboardMode = {
  Legacy: 0,
  Map: 1,
  Translate: 2,
  Auto: 3,
} as const;

export const ClipboardFormat = {
  Text: 0,
  Rtf: 1,
  Html: 2,
  ImageRgba: 21,
  ImagePng: 22,
  ImageSvg: 23,
  Special: 31,
} as const;

export const Permission = {
  Keyboard: 0,
  Clipboard: 2,
  Audio: 3,
  File: 4,
  Restart: 5,
  Recording: 6,
  BlockInput: 7,
  PrivacyMode: 8,
} as const;

export const BlockInputState = {
  BlkStateUnknown: 0,
  BlkOnSucceeded: 2,
  BlkOnFailed: 3,
  BlkOffSucceeded: 4,
  BlkOffFailed: 5,
} as const;

export const PrivacyModeState = {
  PrvStateUnknown: 0,
  PrvOnByOther: 2,
  PrvNotSupported: 3,
  PrvOnSucceeded: 4,
  PrvOnFailedDenied: 5,
  PrvOnFailedPlugin: 6,
  PrvOnFailed: 7,
  PrvOffSucceeded: 8,
  PrvOffByPeer: 9,
  PrvOffFailed: 10,
  PrvOffUnknown: 11,
} as const;

export const ControlKey = {
  Unknown: 0,
  Alt: 1,
  Backspace: 2,
  CapsLock: 3,
  Control: 4,
  Delete: 5,
  DownArrow: 6,
  End: 7,
  Escape: 8,
  F1: 9,
  F10: 10,
  F11: 11,
  F12: 12,
  F2: 13,
  F3: 14,
  F4: 15,
  F5: 16,
  F6: 17,
  F7: 18,
  F8: 19,
  F9: 20,
  Home: 21,
  LeftArrow: 22,
  Meta: 23,
  Option: 24,
  PageDown: 25,
  PageUp: 26,
  Return: 27,
  RightArrow: 28,
  Shift: 29,
  Space: 30,
  Tab: 31,
  UpArrow: 32,
  Numpad0: 33,
  Numpad1: 34,
  Numpad2: 35,
  Numpad3: 36,
  Numpad4: 37,
  Numpad5: 38,
  Numpad6: 39,
  Numpad7: 40,
  Numpad8: 41,
  Numpad9: 42,
  Pause: 46,
  Insert: 58,
  Scroll: 62,
  NumLock: 63,
  RWin: 64,
  Apps: 65,
  Multiply: 66,
  Add: 67,
  Subtract: 68,
  Decimal: 69,
  Divide: 70,
  Equals: 71,
  NumpadEnter: 72,
  RShift: 73,
  RControl: 74,
  RAlt: 75,
  CtrlAltDel: 100,
  LockScreen: 101,
} as const;

// ---------------------------------------------------------------------------
// RendezvousMessage Types & Codecs
// ---------------------------------------------------------------------------

export interface IdPk {
  id: string;
  pk: Uint8Array;
  dtlsFingerprint: string;
  kxVersion: number;
}

export interface KxParams {
  pk: Uint8Array;
  version: number;
}

export interface KeyExchange {
  keys: Uint8Array[];
  version: number;
  signedParams: Uint8Array;
}

export interface RequestRelay {
  id: string;
  uuid: string;
  socketAddr?: Uint8Array;
  relayServer?: string;
  secure?: boolean;
  licenceKey?: string;
  connType?: number;
  token?: string;
}

export interface RelayResponse {
  socketAddr: Uint8Array;
  uuid: string;
  relayServer: string;
  id?: string;
  pk?: Uint8Array;
  refuseReason: string;
  version: string;
  feedback: number;
}

export interface PunchHoleRequest {
  id: string;
  natType?: number;
  licenceKey?: string;
  connType?: number;
  token?: string;
  version?: string;
  forceRelay?: boolean;
  webrtcSdpOffer?: string;
}

export interface PunchHoleResponse {
  socketAddr: Uint8Array;
  pk: Uint8Array;
  failure: number;
  relayServer: string;
  natType?: number;
  isLocal?: boolean;
  otherFailure: string;
  feedback: number;
  isUdp: boolean;
  webrtcSdpAnswer: string;
}

export interface IceCandidateMsg {
  id: string;
  socketAddr?: Uint8Array;
  sessionKey: string;
  candidate: string;
}

export type RendezvousMessage =
  | { type: "key_exchange"; value: KeyExchange }
  | { type: "punch_hole_request"; value: PunchHoleRequest }
  | { type: "punch_hole_response"; value: PunchHoleResponse }
  | { type: "request_relay"; value: RequestRelay }
  | { type: "relay_response"; value: RelayResponse }
  | { type: "ice_candidate"; value: IceCandidateMsg }
  | { type: "unknown" };

export function encodeIdPk(msg: IdPk): Uint8Array {
  const w = new ProtoWriter();
  w.writeStringField(1, msg.id);
  w.writeBytesField(2, msg.pk);
  w.writeStringField(3, msg.dtlsFingerprint);
  w.writeUint32Field(4, msg.kxVersion);
  return w.finish();
}

export function decodeIdPk(data: Uint8Array): IdPk {
  const r = new ProtoReader(data);
  const out: IdPk = {
    id: "",
    pk: new Uint8Array(0),
    dtlsFingerprint: "",
    kxVersion: 0,
  };
  while (!r.eof()) {
    const { field, wireType } = r.readTag();
    if (field === 1 && wireType === WIRE_BYTES) out.id = r.readString();
    else if (field === 2 && wireType === WIRE_BYTES) out.pk = r.readBytes();
    else if (field === 3 && wireType === WIRE_BYTES) out.dtlsFingerprint = r.readString();
    else if (field === 4 && wireType === WIRE_VARINT) out.kxVersion = r.readUint32();
    else r.skip(wireType);
  }
  return out;
}

export function decodeKxParams(data: Uint8Array): KxParams {
  const r = new ProtoReader(data);
  const out: KxParams = { pk: new Uint8Array(0), version: 0 };
  while (!r.eof()) {
    const { field, wireType } = r.readTag();
    if (field === 1 && wireType === WIRE_BYTES) out.pk = r.readBytes();
    else if (field === 2 && wireType === WIRE_VARINT) out.version = r.readUint32();
    else r.skip(wireType);
  }
  return out;
}

export function encodeKeyExchange(msg: KeyExchange): Uint8Array {
  const w = new ProtoWriter();
  for (const k of msg.keys) {
    // Always preserve repeated element even if empty.
    w.writeEmbeddedMessage(1, k);
  }
  w.writeUint32Field(2, msg.version);
  w.writeBytesField(3, msg.signedParams);
  return w.finish();
}

function decodeKeyExchangeReader(r: ProtoReader): KeyExchange {
  const out: KeyExchange = {
    keys: [],
    version: 0,
    signedParams: new Uint8Array(0),
  };
  while (!r.eof()) {
    const { field, wireType } = r.readTag();
    if (field === 1 && wireType === WIRE_BYTES) out.keys.push(r.readBytes());
    else if (field === 2 && wireType === WIRE_VARINT) out.version = r.readUint32();
    else if (field === 3 && wireType === WIRE_BYTES) out.signedParams = r.readBytes();
    else r.skip(wireType);
  }
  return out;
}

export function encodeRequestRelay(msg: RequestRelay): Uint8Array {
  const w = new ProtoWriter();
  w.writeStringField(1, msg.id);
  w.writeStringField(2, msg.uuid);
  w.writeBytesField(3, msg.socketAddr);
  w.writeStringField(4, msg.relayServer);
  w.writeBool(5, msg.secure);
  w.writeStringField(6, msg.licenceKey);
  w.writeInt32Field(7, msg.connType);
  w.writeStringField(8, msg.token);
  return w.finish();
}

function decodeRequestRelayReader(r: ProtoReader): RequestRelay {
  const out: RequestRelay = { id: "", uuid: "" };
  while (!r.eof()) {
    const { field, wireType } = r.readTag();
    if (field === 1 && wireType === WIRE_BYTES) out.id = r.readString();
    else if (field === 2 && wireType === WIRE_BYTES) out.uuid = r.readString();
    else if (field === 3 && wireType === WIRE_BYTES) out.socketAddr = r.readBytes();
    else if (field === 4 && wireType === WIRE_BYTES) out.relayServer = r.readString();
    else if (field === 5 && wireType === WIRE_VARINT) out.secure = r.readBool();
    else if (field === 6 && wireType === WIRE_BYTES) out.licenceKey = r.readString();
    else if (field === 7 && wireType === WIRE_VARINT) out.connType = r.readInt32();
    else if (field === 8 && wireType === WIRE_BYTES) out.token = r.readString();
    else r.skip(wireType);
  }
  return out;
}

function decodeRelayResponseReader(r: ProtoReader): RelayResponse {
  const out: RelayResponse = {
    socketAddr: new Uint8Array(0),
    uuid: "",
    relayServer: "",
    refuseReason: "",
    version: "",
    feedback: 0,
  };
  while (!r.eof()) {
    const { field, wireType } = r.readTag();
    if (field === 1 && wireType === WIRE_BYTES) out.socketAddr = r.readBytes();
    else if (field === 2 && wireType === WIRE_BYTES) out.uuid = r.readString();
    else if (field === 3 && wireType === WIRE_BYTES) out.relayServer = r.readString();
    else if (field === 4 && wireType === WIRE_BYTES) {
      out.id = r.readString();
      out.pk = undefined;
    } else if (field === 5 && wireType === WIRE_BYTES) {
      out.pk = r.readBytes();
      out.id = undefined;
    } else if (field === 6 && wireType === WIRE_BYTES) out.refuseReason = r.readString();
    else if (field === 7 && wireType === WIRE_BYTES) out.version = r.readString();
    else if (field === 9 && wireType === WIRE_VARINT) out.feedback = r.readInt32();
    else r.skip(wireType);
  }
  return out;
}

function encodePunchHoleRequest(msg: PunchHoleRequest): Uint8Array {
  const w = new ProtoWriter();
  w.writeStringField(1, msg.id);
  w.writeInt32Field(2, msg.natType);
  w.writeStringField(3, msg.licenceKey);
  w.writeInt32Field(4, msg.connType);
  w.writeStringField(5, msg.token);
  w.writeStringField(6, msg.version);
  w.writeBool(8, msg.forceRelay);
  w.writeStringField(12, msg.webrtcSdpOffer);
  return w.finish();
}

function decodePunchHoleRequestReader(r: ProtoReader): PunchHoleRequest {
  const out: PunchHoleRequest = { id: "" };
  while (!r.eof()) {
    const { field, wireType } = r.readTag();
    if (field === 1 && wireType === WIRE_BYTES) out.id = r.readString();
    else if (field === 2 && wireType === WIRE_VARINT) out.natType = r.readInt32();
    else if (field === 3 && wireType === WIRE_BYTES) out.licenceKey = r.readString();
    else if (field === 4 && wireType === WIRE_VARINT) out.connType = r.readInt32();
    else if (field === 5 && wireType === WIRE_BYTES) out.token = r.readString();
    else if (field === 6 && wireType === WIRE_BYTES) out.version = r.readString();
    else if (field === 8 && wireType === WIRE_VARINT) out.forceRelay = r.readBool();
    else if (field === 12 && wireType === WIRE_BYTES) out.webrtcSdpOffer = r.readString();
    else r.skip(wireType);
  }
  return out;
}

function decodePunchHoleResponseReader(r: ProtoReader): PunchHoleResponse {
  const out: PunchHoleResponse = {
    socketAddr: new Uint8Array(0),
    pk: new Uint8Array(0),
    failure: 0,
    relayServer: "",
    otherFailure: "",
    feedback: 0,
    isUdp: false,
    webrtcSdpAnswer: "",
  };
  while (!r.eof()) {
    const { field, wireType } = r.readTag();
    if (field === 1 && wireType === WIRE_BYTES) out.socketAddr = r.readBytes();
    else if (field === 2 && wireType === WIRE_BYTES) out.pk = r.readBytes();
    else if (field === 3 && wireType === WIRE_VARINT) out.failure = r.readInt32();
    else if (field === 4 && wireType === WIRE_BYTES) out.relayServer = r.readString();
    else if (field === 5 && wireType === WIRE_VARINT) out.natType = r.readInt32();
    else if (field === 6 && wireType === WIRE_VARINT) out.isLocal = r.readBool();
    else if (field === 7 && wireType === WIRE_BYTES) out.otherFailure = r.readString();
    else if (field === 8 && wireType === WIRE_VARINT) out.feedback = r.readInt32();
    else if (field === 9 && wireType === WIRE_VARINT) out.isUdp = r.readBool();
    else if (field === 12 && wireType === WIRE_BYTES) out.webrtcSdpAnswer = r.readString();
    else r.skip(wireType);
  }
  return out;
}

function encodeIceCandidate(msg: IceCandidateMsg): Uint8Array {
  const w = new ProtoWriter();
  w.writeStringField(1, msg.id);
  w.writeBytesField(2, msg.socketAddr);
  w.writeStringField(3, msg.sessionKey);
  w.writeStringField(4, msg.candidate);
  return w.finish();
}

function decodeIceCandidateReader(r: ProtoReader): IceCandidateMsg {
  const out: IceCandidateMsg = {
    id: "",
    sessionKey: "",
    candidate: "",
  };
  while (!r.eof()) {
    const { field, wireType } = r.readTag();
    if (field === 1 && wireType === WIRE_BYTES) out.id = r.readString();
    else if (field === 2 && wireType === WIRE_BYTES) out.socketAddr = r.readBytes();
    else if (field === 3 && wireType === WIRE_BYTES) out.sessionKey = r.readString();
    else if (field === 4 && wireType === WIRE_BYTES) out.candidate = r.readString();
    else r.skip(wireType);
  }
  return out;
}

export function encodeRendezvousMessage(msg: RendezvousMessage): Uint8Array {
  const w = new ProtoWriter();
  switch (msg.type) {
    case "punch_hole_request":
      w.writeEmbeddedMessage(8, encodePunchHoleRequest(msg.value));
      break;
    case "punch_hole_response": {
      const sub = new ProtoWriter();
      sub.writeBytesField(1, msg.value.socketAddr);
      sub.writeBytesField(2, msg.value.pk);
      sub.writeInt32Field(3, msg.value.failure);
      sub.writeStringField(4, msg.value.relayServer);
      if (msg.value.natType !== undefined) sub.writeInt32Field(5, msg.value.natType);
      if (msg.value.isLocal !== undefined) sub.writeBool(6, msg.value.isLocal);
      sub.writeStringField(7, msg.value.otherFailure);
      sub.writeInt32Field(8, msg.value.feedback);
      sub.writeBool(9, msg.value.isUdp);
      sub.writeStringField(12, msg.value.webrtcSdpAnswer);
      w.writeEmbeddedMessage(11, sub.finish());
      break;
    }
    case "request_relay":
      w.writeEmbeddedMessage(18, encodeRequestRelay(msg.value));
      break;
    case "key_exchange":
      w.writeEmbeddedMessage(25, encodeKeyExchange(msg.value));
      break;
    case "ice_candidate":
      w.writeEmbeddedMessage(29, encodeIceCandidate(msg.value));
      break;
    case "relay_response": {
      const sub = new ProtoWriter();
      sub.writeBytesField(1, msg.value.socketAddr);
      sub.writeStringField(2, msg.value.uuid);
      sub.writeStringField(3, msg.value.relayServer);
      if (msg.value.id !== undefined) sub.writeStringField(4, msg.value.id);
      if (msg.value.pk !== undefined) sub.writeEmbeddedMessage(5, msg.value.pk);
      sub.writeStringField(6, msg.value.refuseReason);
      sub.writeStringField(7, msg.value.version);
      sub.writeInt32Field(9, msg.value.feedback);
      w.writeEmbeddedMessage(19, sub.finish());
      break;
    }
    case "unknown":
      break;
  }
  return w.finish();
}

export function decodeRendezvousMessage(data: Uint8Array): RendezvousMessage {
  const r = new ProtoReader(data);
  let res: RendezvousMessage = { type: "unknown" };
  while (!r.eof()) {
    const { field, wireType } = r.readTag();
    if (field === 8 && wireType === WIRE_BYTES) {
      res = {
        type: "punch_hole_request",
        value: decodePunchHoleRequestReader(r.readSubReader()),
      };
    } else if (field === 11 && wireType === WIRE_BYTES) {
      res = {
        type: "punch_hole_response",
        value: decodePunchHoleResponseReader(r.readSubReader()),
      };
    } else if (field === 18 && wireType === WIRE_BYTES) {
      res = { type: "request_relay", value: decodeRequestRelayReader(r.readSubReader()) };
    } else if (field === 19 && wireType === WIRE_BYTES) {
      res = { type: "relay_response", value: decodeRelayResponseReader(r.readSubReader()) };
    } else if (field === 25 && wireType === WIRE_BYTES) {
      res = { type: "key_exchange", value: decodeKeyExchangeReader(r.readSubReader()) };
    } else if (field === 29 && wireType === WIRE_BYTES) {
      res = { type: "ice_candidate", value: decodeIceCandidateReader(r.readSubReader()) };
    } else {
      r.skip(wireType);
    }
  }
  return res;
}

// ---------------------------------------------------------------------------
// Peer Desktop Message Types (`message.proto`) & Codecs
// ---------------------------------------------------------------------------

export interface Resolution {
  width: number;
  height: number;
}

export interface DisplayInfo {
  x: number;
  y: number;
  width: number;
  height: number;
  name: string;
  online: boolean;
  cursorEmbedded: boolean;
  originalResolution?: Resolution;
  scale: number;
}

export interface CodecAbility {
  vp8?: boolean;
  vp9?: boolean;
  av1?: boolean;
  h264?: boolean;
  h265?: boolean;
}

export interface SupportedEncoding {
  h264: boolean;
  h265: boolean;
  vp8: boolean;
  av1: boolean;
  i444?: CodecAbility;
}

export interface SupportedDecoding {
  abilityVp9?: number;
  abilityH264?: number;
  abilityH265?: number;
  prefer?: number;
  abilityVp8?: number;
  abilityAv1?: number;
  i444?: CodecAbility;
  preferChroma?: number;
}

export interface OptionMessage {
  imageQuality?: number;
  lockAfterSessionEnd?: number;
  showRemoteCursor?: number;
  privacyMode?: number;
  blockInput?: number;
  customImageQuality?: number;
  disableAudio?: number;
  disableClipboard?: number;
  enableFileTransfer?: number;
  supportedDecoding?: SupportedDecoding;
  customFps?: number;
  disableKeyboard?: number;
  followRemoteCursor?: number;
  followRemoteWindow?: number;
  disableCamera?: number;
  showMyCursor?: number;
}

export interface PeerFeatures {
  privacyMode: boolean;
  terminal: boolean;
  portForwardMux: boolean;
}

export interface BackNotification {
  privacyModeState?: number;
  blockInputState?: number;
  details: string;
  implKey: string;
}

export interface SignedId {
  id: Uint8Array;
}

export interface PeerPublicKey {
  asymmetricValue: Uint8Array;
  symmetricValue: Uint8Array;
  kxVersion: number;
}

export interface PeerHash {
  salt: string;
  challenge: string;
}

export interface LoginRequest {
  username: string;
  password: Uint8Array;
  myId: string;
  myName: string;
  option?: OptionMessage;
  videoAckRequired?: boolean;
  sessionId?: bigint;
  version: string;
  myPlatform: string;
  hwid?: Uint8Array;
}

export interface PeerInfo {
  username: string;
  hostname: string;
  platform: string;
  displays: DisplayInfo[];
  currentDisplay: number;
  sasEnabled: boolean;
  version: string;
  features?: PeerFeatures;
  encoding?: SupportedEncoding;
  platformAdditions: string;
}

export interface LoginResponse {
  error?: string;
  peerInfo?: PeerInfo;
  enableTrustedDevices: boolean;
}

export interface EncodedVideoFrame {
  data: Uint8Array;
  key: boolean;
  pts: bigint;
}

export type VideoCodecKind = "vp9" | "h264" | "h265" | "vp8" | "av1";

export interface VideoFrame {
  codec: VideoCodecKind | "unsupported";
  frames: EncodedVideoFrame[];
  display: number;
}

export interface MouseEventMsg {
  mask: number;
  x: number;
  y: number;
  modifiers?: number[];
}

export interface KeyEventMsg {
  down?: boolean;
  press?: boolean;
  controlKey?: number;
  chr?: number;
  unicode?: number;
  seq?: string;
  modifiers?: number[];
  mode?: number;
}

export interface CursorData {
  id: string;
  hotx: number;
  hoty: number;
  width: number;
  height: number;
  colors: Uint8Array;
}

export interface CursorPosition {
  x: number;
  y: number;
}

export interface ClipboardMsg {
  compress: boolean;
  content: Uint8Array;
  width?: number;
  height?: number;
  format: number;
  specialName?: string;
}

export interface PermissionInfo {
  permission: number;
  enabled: boolean;
}

export interface SwitchDisplay {
  display: number;
  x?: number;
  y?: number;
  width?: number;
  height?: number;
  cursorEmbedded?: boolean;
  originalResolution?: Resolution;
}

export type MiscMsg =
  | { type: "switch_display"; value: SwitchDisplay }
  | { type: "permission_info"; value: PermissionInfo }
  | { type: "option"; value: OptionMessage }
  | { type: "close_reason"; value: string }
  | { type: "refresh_video"; value: boolean }
  | { type: "video_received"; value: boolean }
  | { type: "back_notification"; value: BackNotification }
  | { type: "refresh_video_display"; value: number }
  | { type: "unknown" };

export interface TestDelay {
  time: bigint;
  fromClient: boolean;
  lastDelay?: number;
  targetBitrate?: number;
}

export interface MessageBox {
  msgtype: string;
  title: string;
  text: string;
  link: string;
}

export type PeerMessage =
  | { type: "signed_id"; value: SignedId }
  | { type: "public_key"; value: PeerPublicKey }
  | { type: "test_delay"; value: TestDelay }
  | { type: "video_frame"; value: VideoFrame }
  | { type: "login_request"; value: LoginRequest }
  | { type: "login_response"; value: LoginResponse }
  | { type: "hash"; value: PeerHash }
  | { type: "mouse_event"; value: MouseEventMsg }
  | { type: "cursor_data"; value: CursorData }
  | { type: "cursor_position"; value: CursorPosition }
  | { type: "cursor_id"; value: string }
  | { type: "key_event"; value: KeyEventMsg }
  | { type: "clipboard"; value: ClipboardMsg }
  | { type: "multi_clipboards"; value: ClipboardMsg[] }
  | { type: "misc"; value: MiscMsg }
  | { type: "message_box"; value: MessageBox }
  | { type: "peer_info"; value: PeerInfo }
  | { type: "auth_2fa" }
  | { type: "unknown" };

function encodeCodecAbility(a: CodecAbility): Uint8Array {
  const w = new ProtoWriter(16);
  w.writeBool(1, a.vp8);
  w.writeBool(2, a.vp9);
  w.writeBool(3, a.av1);
  w.writeBool(4, a.h264);
  w.writeBool(5, a.h265);
  return w.finish();
}

function decodeCodecAbilityReader(r: ProtoReader): CodecAbility {
  const out: CodecAbility = {};
  while (!r.eof()) {
    const { field, wireType } = r.readTag();
    if (field === 1 && wireType === WIRE_VARINT) out.vp8 = r.readBool();
    else if (field === 2 && wireType === WIRE_VARINT) out.vp9 = r.readBool();
    else if (field === 3 && wireType === WIRE_VARINT) out.av1 = r.readBool();
    else if (field === 4 && wireType === WIRE_VARINT) out.h264 = r.readBool();
    else if (field === 5 && wireType === WIRE_VARINT) out.h265 = r.readBool();
    else r.skip(wireType);
  }
  return out;
}

function encodeSupportedDecoding(sd: SupportedDecoding): Uint8Array {
  const w = new ProtoWriter(32);
  w.writeInt32Field(1, sd.abilityVp9);
  w.writeInt32Field(2, sd.abilityH264);
  w.writeInt32Field(3, sd.abilityH265);
  w.writeInt32Field(4, sd.prefer);
  w.writeInt32Field(5, sd.abilityVp8);
  w.writeInt32Field(6, sd.abilityAv1);
  if (sd.i444) w.writeEmbeddedMessage(7, encodeCodecAbility(sd.i444));
  w.writeInt32Field(8, sd.preferChroma);
  return w.finish();
}

function encodeOptionMessage(opt: OptionMessage): Uint8Array {
  const w = new ProtoWriter(64);
  w.writeInt32Field(1, opt.imageQuality);
  w.writeInt32Field(2, opt.lockAfterSessionEnd);
  w.writeInt32Field(3, opt.showRemoteCursor);
  w.writeInt32Field(4, opt.privacyMode);
  w.writeInt32Field(5, opt.blockInput);
  w.writeInt32Field(6, opt.customImageQuality);
  w.writeInt32Field(7, opt.disableAudio);
  w.writeInt32Field(8, opt.disableClipboard);
  w.writeInt32Field(9, opt.enableFileTransfer);
  if (opt.supportedDecoding) {
    w.writeEmbeddedMessage(10, encodeSupportedDecoding(opt.supportedDecoding));
  }
  w.writeInt32Field(11, opt.customFps);
  w.writeInt32Field(12, opt.disableKeyboard);
  w.writeInt32Field(15, opt.followRemoteCursor);
  w.writeInt32Field(16, opt.followRemoteWindow);
  w.writeInt32Field(17, opt.disableCamera);
  w.writeInt32Field(19, opt.showMyCursor);
  return w.finish();
}

function decodeSupportedDecodingReader(r: ProtoReader): SupportedDecoding {
  const out: SupportedDecoding = {};
  while (!r.eof()) {
    const { field, wireType } = r.readTag();
    if (field === 1 && wireType === WIRE_VARINT) out.abilityVp9 = r.readInt32();
    else if (field === 2 && wireType === WIRE_VARINT) out.abilityH264 = r.readInt32();
    else if (field === 3 && wireType === WIRE_VARINT) out.abilityH265 = r.readInt32();
    else if (field === 4 && wireType === WIRE_VARINT) out.prefer = r.readInt32();
    else if (field === 5 && wireType === WIRE_VARINT) out.abilityVp8 = r.readInt32();
    else if (field === 6 && wireType === WIRE_VARINT) out.abilityAv1 = r.readInt32();
    else if (field === 7 && wireType === WIRE_BYTES) out.i444 = decodeCodecAbilityReader(r.readSubReader());
    else if (field === 8 && wireType === WIRE_VARINT) out.preferChroma = r.readInt32();
    else r.skip(wireType);
  }
  return out;
}

function decodeOptionMessageReader(r: ProtoReader): OptionMessage {
  const out: OptionMessage = {};
  while (!r.eof()) {
    const { field, wireType } = r.readTag();
    if (field === 1 && wireType === WIRE_VARINT) out.imageQuality = r.readInt32();
    else if (field === 2 && wireType === WIRE_VARINT) out.lockAfterSessionEnd = r.readInt32();
    else if (field === 3 && wireType === WIRE_VARINT) out.showRemoteCursor = r.readInt32();
    else if (field === 4 && wireType === WIRE_VARINT) out.privacyMode = r.readInt32();
    else if (field === 5 && wireType === WIRE_VARINT) out.blockInput = r.readInt32();
    else if (field === 6 && wireType === WIRE_VARINT) out.customImageQuality = r.readInt32();
    else if (field === 7 && wireType === WIRE_VARINT) out.disableAudio = r.readInt32();
    else if (field === 8 && wireType === WIRE_VARINT) out.disableClipboard = r.readInt32();
    else if (field === 9 && wireType === WIRE_VARINT) out.enableFileTransfer = r.readInt32();
    else if (field === 10 && wireType === WIRE_BYTES) {
      out.supportedDecoding = decodeSupportedDecodingReader(r.readSubReader());
    } else if (field === 11 && wireType === WIRE_VARINT) out.customFps = r.readInt32();
    else if (field === 12 && wireType === WIRE_VARINT) out.disableKeyboard = r.readInt32();
    else if (field === 15 && wireType === WIRE_VARINT) out.followRemoteCursor = r.readInt32();
    else if (field === 16 && wireType === WIRE_VARINT) out.followRemoteWindow = r.readInt32();
    else if (field === 17 && wireType === WIRE_VARINT) out.disableCamera = r.readInt32();
    else if (field === 19 && wireType === WIRE_VARINT) out.showMyCursor = r.readInt32();
    else r.skip(wireType);
  }
  return out;
}

function decodePeerFeaturesReader(r: ProtoReader): PeerFeatures {
  const out: PeerFeatures = {
    privacyMode: false,
    terminal: false,
    portForwardMux: false,
  };
  while (!r.eof()) {
    const { field, wireType } = r.readTag();
    if (field === 1 && wireType === WIRE_VARINT) out.privacyMode = r.readBool();
    else if (field === 2 && wireType === WIRE_VARINT) out.terminal = r.readBool();
    else if (field === 3 && wireType === WIRE_VARINT) out.portForwardMux = r.readBool();
    else r.skip(wireType);
  }
  return out;
}

function decodeBackNotificationReader(r: ProtoReader): BackNotification {
  const out: BackNotification = { details: "", implKey: "" };
  while (!r.eof()) {
    const { field, wireType } = r.readTag();
    if (field === 1 && wireType === WIRE_VARINT) {
      out.privacyModeState = r.readInt32();
      out.blockInputState = undefined;
    } else if (field === 2 && wireType === WIRE_VARINT) {
      out.blockInputState = r.readInt32();
      out.privacyModeState = undefined;
    } else if (field === 3 && wireType === WIRE_BYTES) {
      out.details = r.readString();
    } else if (field === 4 && wireType === WIRE_BYTES) {
      out.implKey = r.readString();
    } else {
      r.skip(wireType);
    }
  }
  return out;
}

function decodeResolutionReader(r: ProtoReader): Resolution {
  const out: Resolution = { width: 0, height: 0 };
  while (!r.eof()) {
    const { field, wireType } = r.readTag();
    if (field === 1 && wireType === WIRE_VARINT) out.width = r.readInt32();
    else if (field === 2 && wireType === WIRE_VARINT) out.height = r.readInt32();
    else r.skip(wireType);
  }
  return out;
}

function decodeDisplayInfoReader(r: ProtoReader): DisplayInfo {
  const out: DisplayInfo = {
    x: 0,
    y: 0,
    width: 0,
    height: 0,
    name: "",
    online: false,
    cursorEmbedded: false,
    scale: 1,
  };
  while (!r.eof()) {
    const { field, wireType } = r.readTag();
    if (field === 1 && wireType === WIRE_VARINT) out.x = r.readSint32();
    else if (field === 2 && wireType === WIRE_VARINT) out.y = r.readSint32();
    else if (field === 3 && wireType === WIRE_VARINT) out.width = r.readInt32();
    else if (field === 4 && wireType === WIRE_VARINT) out.height = r.readInt32();
    else if (field === 5 && wireType === WIRE_BYTES) out.name = r.readString();
    else if (field === 6 && wireType === WIRE_VARINT) out.online = r.readBool();
    else if (field === 7 && wireType === WIRE_VARINT) out.cursorEmbedded = r.readBool();
    else if (field === 8 && wireType === WIRE_BYTES) {
      out.originalResolution = decodeResolutionReader(r.readSubReader());
    } else if (field === 9 && wireType === WIRE_FIXED64) {
      out.scale = r.readDouble();
    } else {
      r.skip(wireType);
    }
  }
  return out;
}

function decodeSupportedEncodingReader(r: ProtoReader): SupportedEncoding {
  const out: SupportedEncoding = {
    h264: false,
    h265: false,
    vp8: false,
    av1: false,
  };
  while (!r.eof()) {
    const { field, wireType } = r.readTag();
    if (field === 1 && wireType === WIRE_VARINT) out.h264 = r.readBool();
    else if (field === 2 && wireType === WIRE_VARINT) out.h265 = r.readBool();
    else if (field === 3 && wireType === WIRE_VARINT) out.vp8 = r.readBool();
    else if (field === 4 && wireType === WIRE_VARINT) out.av1 = r.readBool();
    else if (field === 5 && wireType === WIRE_BYTES) {
      out.i444 = decodeCodecAbilityReader(r.readSubReader());
    } else {
      r.skip(wireType);
    }
  }
  return out;
}

function decodePeerInfoReader(r: ProtoReader): PeerInfo {
  const out: PeerInfo = {
    username: "",
    hostname: "",
    platform: "",
    displays: [],
    currentDisplay: 0,
    sasEnabled: false,
    version: "",
    platformAdditions: "",
  };
  while (!r.eof()) {
    const { field, wireType } = r.readTag();
    if (field === 1 && wireType === WIRE_BYTES) out.username = r.readString();
    else if (field === 2 && wireType === WIRE_BYTES) out.hostname = r.readString();
    else if (field === 3 && wireType === WIRE_BYTES) out.platform = r.readString();
    else if (field === 4 && wireType === WIRE_BYTES) {
      out.displays.push(decodeDisplayInfoReader(r.readSubReader()));
    } else if (field === 5 && wireType === WIRE_VARINT) out.currentDisplay = r.readInt32();
    else if (field === 6 && wireType === WIRE_VARINT) out.sasEnabled = r.readBool();
    else if (field === 7 && wireType === WIRE_BYTES) out.version = r.readString();
    else if (field === 9 && wireType === WIRE_BYTES) {
      out.features = decodePeerFeaturesReader(r.readSubReader());
    } else if (field === 10 && wireType === WIRE_BYTES) {
      out.encoding = decodeSupportedEncodingReader(r.readSubReader());
    } else if (field === 12 && wireType === WIRE_BYTES) out.platformAdditions = r.readString();
    else r.skip(wireType);
  }
  return out;
}

function decodeEncodedVideoFrameReader(r: ProtoReader): EncodedVideoFrame {
  const out: EncodedVideoFrame = {
    data: new Uint8Array(0),
    key: false,
    pts: 0n,
  };
  while (!r.eof()) {
    const { field, wireType } = r.readTag();
    if (field === 1 && wireType === WIRE_BYTES) out.data = r.readBytes();
    else if (field === 2 && wireType === WIRE_VARINT) out.key = r.readBool();
    else if (field === 3 && wireType === WIRE_VARINT) out.pts = r.readInt64();
    else r.skip(wireType);
  }
  return out;
}

function decodeEncodedVideoFramesReader(r: ProtoReader): EncodedVideoFrame[] {
  const frames: EncodedVideoFrame[] = [];
  while (!r.eof()) {
    const { field, wireType } = r.readTag();
    if (field === 1 && wireType === WIRE_BYTES) {
      frames.push(decodeEncodedVideoFrameReader(r.readSubReader()));
    } else {
      r.skip(wireType);
    }
  }
  return frames;
}

function decodeVideoFrameReader(r: ProtoReader): VideoFrame {
  const out: VideoFrame = {
    codec: "unsupported",
    frames: [],
    display: 0,
  };
  while (!r.eof()) {
    const { field, wireType } = r.readTag();
    if (field === 6 && wireType === WIRE_BYTES) {
      out.codec = "vp9";
      out.frames = decodeEncodedVideoFramesReader(r.readSubReader());
    } else if (field === 10 && wireType === WIRE_BYTES) {
      out.codec = "h264";
      out.frames = decodeEncodedVideoFramesReader(r.readSubReader());
    } else if (field === 11 && wireType === WIRE_BYTES) {
      out.codec = "h265";
      out.frames = decodeEncodedVideoFramesReader(r.readSubReader());
    } else if (field === 12 && wireType === WIRE_BYTES) {
      out.codec = "vp8";
      out.frames = decodeEncodedVideoFramesReader(r.readSubReader());
    } else if (field === 13 && wireType === WIRE_BYTES) {
      out.codec = "av1";
      out.frames = decodeEncodedVideoFramesReader(r.readSubReader());
    } else if (field === 14 && wireType === WIRE_VARINT) {
      out.display = r.readInt32();
    } else {
      r.skip(wireType);
    }
  }
  return out;
}

function encodeClipboard(c: ClipboardMsg): Uint8Array {
  const w = new ProtoWriter(64);
  w.writeBool(1, c.compress);
  w.writeBytesField(2, c.content);
  w.writeInt32Field(3, c.width);
  w.writeInt32Field(4, c.height);
  w.writeInt32Field(5, c.format);
  w.writeStringField(6, c.specialName);
  return w.finish();
}

function decodeClipboardReader(r: ProtoReader): ClipboardMsg {
  const out: ClipboardMsg = {
    compress: false,
    content: new Uint8Array(0),
    format: ClipboardFormat.Text,
  };
  while (!r.eof()) {
    const { field, wireType } = r.readTag();
    if (field === 1 && wireType === WIRE_VARINT) out.compress = r.readBool();
    else if (field === 2 && wireType === WIRE_BYTES) out.content = r.readBytes();
    else if (field === 3 && wireType === WIRE_VARINT) out.width = r.readInt32();
    else if (field === 4 && wireType === WIRE_VARINT) out.height = r.readInt32();
    else if (field === 5 && wireType === WIRE_VARINT) out.format = r.readInt32();
    else if (field === 6 && wireType === WIRE_BYTES) out.specialName = r.readString();
    else r.skip(wireType);
  }
  return out;
}

function decodeSwitchDisplayReader(r: ProtoReader): SwitchDisplay {
  // Proto3 scalar fields omit 0 / false on the wire; materialize protocol defaults so host
  // notifications moving a display back to (0, 0) or switching cursor_embedded true -> false
  // overwrite previous state instead of looking "unset".
  const out: SwitchDisplay = {
    display: 0,
    x: 0,
    y: 0,
    width: 0,
    height: 0,
    cursorEmbedded: false,
  };
  while (!r.eof()) {
    const { field, wireType } = r.readTag();
    if (field === 1 && wireType === WIRE_VARINT) out.display = r.readInt32();
    else if (field === 2 && wireType === WIRE_VARINT) out.x = r.readSint32();
    else if (field === 3 && wireType === WIRE_VARINT) out.y = r.readSint32();
    else if (field === 4 && wireType === WIRE_VARINT) out.width = r.readInt32();
    else if (field === 5 && wireType === WIRE_VARINT) out.height = r.readInt32();
    else if (field === 6 && wireType === WIRE_VARINT) out.cursorEmbedded = r.readBool();
    else if (field === 8 && wireType === WIRE_BYTES) {
      out.originalResolution = decodeResolutionReader(r.readSubReader());
    } else {
      r.skip(wireType);
    }
  }
  return out;
}

function decodePermissionInfoReader(r: ProtoReader): PermissionInfo {
  const out: PermissionInfo = { permission: 0, enabled: false };
  while (!r.eof()) {
    const { field, wireType } = r.readTag();
    if (field === 1 && wireType === WIRE_VARINT) out.permission = r.readInt32();
    else if (field === 2 && wireType === WIRE_VARINT) out.enabled = r.readBool();
    else r.skip(wireType);
  }
  return out;
}

function decodeMiscReader(r: ProtoReader): MiscMsg {
  let out: MiscMsg = { type: "unknown" };
  while (!r.eof()) {
    const { field, wireType } = r.readTag();
    if (field === 5 && wireType === WIRE_BYTES) {
      out = { type: "switch_display", value: decodeSwitchDisplayReader(r.readSubReader()) };
    } else if (field === 6 && wireType === WIRE_BYTES) {
      out = { type: "permission_info", value: decodePermissionInfoReader(r.readSubReader()) };
    } else if (field === 7 && wireType === WIRE_BYTES) {
      out = { type: "option", value: decodeOptionMessageReader(r.readSubReader()) };
    } else if (field === 9 && wireType === WIRE_BYTES) {
      out = { type: "close_reason", value: r.readString() };
    } else if (field === 10 && wireType === WIRE_VARINT) {
      out = { type: "refresh_video", value: r.readBool() };
    } else if (field === 12 && wireType === WIRE_VARINT) {
      out = { type: "video_received", value: r.readBool() };
    } else if (field === 13 && wireType === WIRE_BYTES) {
      out = { type: "back_notification", value: decodeBackNotificationReader(r.readSubReader()) };
    } else if (field === 31 && wireType === WIRE_VARINT) {
      out = { type: "refresh_video_display", value: r.readInt32() };
    } else {
      r.skip(wireType);
    }
  }
  return out;
}

function encodeMisc(msg: MiscMsg): Uint8Array {
  const w = new ProtoWriter(32);
  switch (msg.type) {
    case "switch_display": {
      const sub = new ProtoWriter(16);
      sub.writeInt32Field(1, msg.value.display);
      sub.writeSint32Field(2, msg.value.x);
      sub.writeSint32Field(3, msg.value.y);
      sub.writeInt32Field(4, msg.value.width);
      sub.writeInt32Field(5, msg.value.height);
      sub.writeBool(6, msg.value.cursorEmbedded);
      w.writeEmbeddedMessage(5, sub.finish());
      break;
    }
    case "permission_info": {
      const sub = new ProtoWriter(8);
      sub.writeInt32Field(1, msg.value.permission);
      sub.writeBool(2, msg.value.enabled);
      w.writeEmbeddedMessage(6, sub.finish());
      break;
    }
    case "option":
      w.writeEmbeddedMessage(7, encodeOptionMessage(msg.value));
      break;
    case "close_reason":
      w.writeStringField(9, msg.value);
      break;
    case "refresh_video":
      // Oneof bool presence: always emit field 10 even when false/true
      w.writeTag(10, WIRE_VARINT);
      w.writeByte(msg.value ? 1 : 0);
      break;
    case "video_received":
      w.writeTag(12, WIRE_VARINT);
      w.writeByte(msg.value ? 1 : 0);
      break;
    case "back_notification": {
      const sub = new ProtoWriter(32);
      if (msg.value.privacyModeState !== undefined) {
        sub.writeTag(1, WIRE_VARINT);
        sub.writeInt32(msg.value.privacyModeState);
      } else if (msg.value.blockInputState !== undefined) {
        sub.writeTag(2, WIRE_VARINT);
        sub.writeInt32(msg.value.blockInputState);
      }
      sub.writeStringField(3, msg.value.details);
      sub.writeStringField(4, msg.value.implKey);
      w.writeEmbeddedMessage(13, sub.finish());
      break;
    }
    case "refresh_video_display":
      w.writeTag(31, WIRE_VARINT);
      w.writeInt32(msg.value);
      break;
    case "unknown":
      break;
  }
  return w.finish();
}

export function encodePeerMessage(msg: PeerMessage): Uint8Array {
  const w = new ProtoWriter(64);
  switch (msg.type) {
    case "signed_id": {
      const sub = new ProtoWriter(msg.value.id.byteLength + 8);
      sub.writeBytesField(1, msg.value.id);
      w.writeEmbeddedMessage(3, sub.finish());
      break;
    }
    case "public_key": {
      const sub = new ProtoWriter(128);
      sub.writeBytesField(1, msg.value.asymmetricValue);
      sub.writeBytesField(2, msg.value.symmetricValue);
      sub.writeUint32Field(3, msg.value.kxVersion);
      w.writeEmbeddedMessage(4, sub.finish());
      break;
    }
    case "test_delay": {
      const sub = new ProtoWriter(32);
      sub.writeInt64Field(1, msg.value.time);
      sub.writeBool(2, msg.value.fromClient);
      sub.writeUint32Field(3, msg.value.lastDelay);
      sub.writeUint32Field(4, msg.value.targetBitrate);
      w.writeEmbeddedMessage(5, sub.finish());
      break;
    }
    case "login_request": {
      const sub = new ProtoWriter(128);
      sub.writeStringField(1, msg.value.username);
      // Note: 0-byte password is omitted in proto3 wire format, matching RustDesk manual approval!
      sub.writeBytesField(2, msg.value.password);
      sub.writeStringField(4, msg.value.myId);
      sub.writeStringField(5, msg.value.myName);
      if (msg.value.option) {
        sub.writeEmbeddedMessage(6, encodeOptionMessage(msg.value.option));
      }
      sub.writeBool(9, msg.value.videoAckRequired);
      sub.writeUint64Field(10, msg.value.sessionId);
      sub.writeStringField(11, msg.value.version);
      sub.writeStringField(13, msg.value.myPlatform);
      sub.writeBytesField(14, msg.value.hwid);
      w.writeEmbeddedMessage(7, sub.finish());
      break;
    }
    case "hash": {
      const sub = new ProtoWriter(64);
      sub.writeStringField(1, msg.value.salt);
      sub.writeStringField(2, msg.value.challenge);
      w.writeEmbeddedMessage(9, sub.finish());
      break;
    }
    case "mouse_event": {
      const sub = new ProtoWriter(32);
      sub.writeInt32Field(1, msg.value.mask);
      sub.writeSint32Field(2, msg.value.x);
      sub.writeSint32Field(3, msg.value.y);
      sub.writePackedVarint32Field(4, msg.value.modifiers);
      w.writeEmbeddedMessage(10, sub.finish());
      break;
    }
    case "key_event": {
      const sub = new ProtoWriter(32);
      sub.writeBool(1, msg.value.down);
      sub.writeBool(2, msg.value.press);
      if (msg.value.controlKey !== undefined) {
        sub.writeTag(3, WIRE_VARINT);
        sub.writeInt32(msg.value.controlKey);
      } else if (msg.value.chr !== undefined) {
        sub.writeTag(4, WIRE_VARINT);
        sub.writeVarint32(msg.value.chr);
      } else if (msg.value.unicode !== undefined) {
        sub.writeTag(5, WIRE_VARINT);
        sub.writeVarint32(msg.value.unicode);
      } else if (msg.value.seq !== undefined) {
        sub.writeStringField(6, msg.value.seq);
      }
      sub.writePackedVarint32Field(8, msg.value.modifiers);
      sub.writeInt32Field(9, msg.value.mode);
      w.writeEmbeddedMessage(15, sub.finish());
      break;
    }
    case "clipboard":
      w.writeEmbeddedMessage(16, encodeClipboard(msg.value));
      break;
    case "multi_clipboards": {
      const sub = new ProtoWriter(64);
      for (const c of msg.value) {
        sub.writeEmbeddedMessage(1, encodeClipboard(c));
      }
      w.writeEmbeddedMessage(28, sub.finish());
      break;
    }
    case "misc":
      w.writeEmbeddedMessage(19, encodeMisc(msg.value));
      break;
    case "video_frame": {
      const vf = msg.value;
      const framesWriter = new ProtoWriter(64);
      for (const f of vf.frames) {
        const fw = new ProtoWriter(f.data.byteLength + 16);
        fw.writeBytesField(1, f.data);
        fw.writeBool(2, f.key);
        fw.writeInt64Field(3, f.pts);
        framesWriter.writeEmbeddedMessage(1, fw.finish());
      }
      const sub = new ProtoWriter(64);
      const fieldByCodec: Record<VideoCodecKind, number> = {
        vp9: 6,
        h264: 10,
        h265: 11,
        vp8: 12,
        av1: 13,
      };
      if (vf.codec !== "unsupported") {
        sub.writeEmbeddedMessage(fieldByCodec[vf.codec], framesWriter.finish());
      }
      sub.writeInt32Field(14, vf.display);
      w.writeEmbeddedMessage(6, sub.finish());
      break;
    }
    case "login_response": {
      const sub = new ProtoWriter(64);
      if (msg.value.error !== undefined) {
        sub.writeTag(1, WIRE_BYTES);
        const enc = textEncoder.encode(msg.value.error);
        sub.writeVarint32(enc.byteLength);
        sub.writeRaw(enc);
      } else if (msg.value.peerInfo) {
        sub.writeEmbeddedMessage(2, encodePeerInfo(msg.value.peerInfo));
      }
      sub.writeBool(3, msg.value.enableTrustedDevices);
      w.writeEmbeddedMessage(8, sub.finish());
      break;
    }
    case "peer_info":
      w.writeEmbeddedMessage(25, encodePeerInfo(msg.value));
      break;
    case "cursor_data": {
      const sub = new ProtoWriter(64);
      if (msg.value.id) {
        const idBig = BigInt(msg.value.id);
        if (idBig !== 0n) {
          sub.writeTag(1, WIRE_VARINT);
          sub.writeVarint64(idBig);
        }
      }
      sub.writeSint32Field(2, msg.value.hotx);
      sub.writeSint32Field(3, msg.value.hoty);
      sub.writeInt32Field(4, msg.value.width);
      sub.writeInt32Field(5, msg.value.height);
      sub.writeBytesField(6, msg.value.colors);
      w.writeEmbeddedMessage(12, sub.finish());
      break;
    }
    case "cursor_position": {
      const sub = new ProtoWriter(16);
      sub.writeSint32Field(1, msg.value.x);
      sub.writeSint32Field(2, msg.value.y);
      w.writeEmbeddedMessage(13, sub.finish());
      break;
    }
    case "cursor_id": {
      w.writeTag(14, WIRE_VARINT);
      w.writeVarint64(BigInt(msg.value || "0"));
      break;
    }
    case "message_box":
    case "auth_2fa":
    case "unknown":
      break;
  }
  return w.finish();
}

function encodePeerInfo(pi: PeerInfo): Uint8Array {
  const w = new ProtoWriter(128);
  w.writeStringField(1, pi.username);
  w.writeStringField(2, pi.hostname);
  w.writeStringField(3, pi.platform);
  for (const d of pi.displays) {
    const dw = new ProtoWriter(48);
    dw.writeSint32Field(1, d.x);
    dw.writeSint32Field(2, d.y);
    dw.writeInt32Field(3, d.width);
    dw.writeInt32Field(4, d.height);
    dw.writeStringField(5, d.name);
    dw.writeBool(6, d.online);
    dw.writeBool(7, d.cursorEmbedded);
    if (d.originalResolution) {
      const rw = new ProtoWriter(16);
      rw.writeInt32Field(1, d.originalResolution.width);
      rw.writeInt32Field(2, d.originalResolution.height);
      dw.writeEmbeddedMessage(8, rw.finish());
    }
    if (d.scale && d.scale !== 0) dw.writeDoubleField(9, d.scale);
    w.writeEmbeddedMessage(4, dw.finish());
  }
  w.writeInt32Field(5, pi.currentDisplay);
  w.writeBool(6, pi.sasEnabled);
  w.writeStringField(7, pi.version);
  if (pi.encoding) {
    const ew = new ProtoWriter(16);
    ew.writeBool(1, pi.encoding.h264);
    ew.writeBool(2, pi.encoding.h265);
    ew.writeBool(3, pi.encoding.vp8);
    ew.writeBool(4, pi.encoding.av1);
    w.writeEmbeddedMessage(10, ew.finish());
  }
  w.writeStringField(12, pi.platformAdditions);
  return w.finish();
}

export function decodePeerMessage(data: Uint8Array): PeerMessage {
  const r = new ProtoReader(data);
  let res: PeerMessage = { type: "unknown" };
  while (!r.eof()) {
    const { field, wireType } = r.readTag();
    if (field === 3 && wireType === WIRE_BYTES) {
      const sub = r.readSubReader();
      let id: Uint8Array = new Uint8Array(0);
      while (!sub.eof()) {
        const t = sub.readTag();
        if (t.field === 1 && t.wireType === WIRE_BYTES) id = sub.readBytes();
        else sub.skip(t.wireType);
      }
      res = { type: "signed_id", value: { id } };
    } else if (field === 4 && wireType === WIRE_BYTES) {
      const sub = r.readSubReader();
      const pk: PeerPublicKey = {
        asymmetricValue: new Uint8Array(0),
        symmetricValue: new Uint8Array(0),
        kxVersion: 0,
      };
      while (!sub.eof()) {
        const t = sub.readTag();
        if (t.field === 1 && t.wireType === WIRE_BYTES) pk.asymmetricValue = sub.readBytes();
        else if (t.field === 2 && t.wireType === WIRE_BYTES) pk.symmetricValue = sub.readBytes();
        else if (t.field === 3 && t.wireType === WIRE_VARINT) pk.kxVersion = sub.readUint32();
        else sub.skip(t.wireType);
      }
      res = { type: "public_key", value: pk };
    } else if (field === 5 && wireType === WIRE_BYTES) {
      const sub = r.readSubReader();
      const td: TestDelay = { time: 0n, fromClient: false };
      while (!sub.eof()) {
        const t = sub.readTag();
        if (t.field === 1 && t.wireType === WIRE_VARINT) td.time = sub.readInt64();
        else if (t.field === 2 && t.wireType === WIRE_VARINT) td.fromClient = sub.readBool();
        else if (t.field === 3 && t.wireType === WIRE_VARINT) td.lastDelay = sub.readUint32();
        else if (t.field === 4 && t.wireType === WIRE_VARINT) td.targetBitrate = sub.readUint32();
        else sub.skip(t.wireType);
      }
      res = { type: "test_delay", value: td };
    } else if (field === 6 && wireType === WIRE_BYTES) {
      res = { type: "video_frame", value: decodeVideoFrameReader(r.readSubReader()) };
    } else if (field === 7 && wireType === WIRE_BYTES) {
      const sub = r.readSubReader();
      const lr: LoginRequest = {
        username: "",
        password: new Uint8Array(0),
        myId: "",
        myName: "",
        version: "",
        myPlatform: "",
      };
      while (!sub.eof()) {
        const t = sub.readTag();
        if (t.field === 1 && t.wireType === WIRE_BYTES) lr.username = sub.readString();
        else if (t.field === 2 && t.wireType === WIRE_BYTES) lr.password = sub.readBytes();
        else if (t.field === 4 && t.wireType === WIRE_BYTES) lr.myId = sub.readString();
        else if (t.field === 5 && t.wireType === WIRE_BYTES) lr.myName = sub.readString();
        else if (t.field === 6 && t.wireType === WIRE_BYTES) {
          lr.option = decodeOptionMessageReader(sub.readSubReader());
        } else if (t.field === 9 && t.wireType === WIRE_VARINT) lr.videoAckRequired = sub.readBool();
        else if (t.field === 10 && t.wireType === WIRE_VARINT) lr.sessionId = sub.readUint64();
        else if (t.field === 11 && t.wireType === WIRE_BYTES) lr.version = sub.readString();
        else if (t.field === 13 && t.wireType === WIRE_BYTES) lr.myPlatform = sub.readString();
        else if (t.field === 14 && t.wireType === WIRE_BYTES) lr.hwid = sub.readBytes();
        else sub.skip(t.wireType);
      }
      res = { type: "login_request", value: lr };
    } else if (field === 8 && wireType === WIRE_BYTES) {
      const sub = r.readSubReader();
      const lr: LoginResponse = { enableTrustedDevices: false };
      while (!sub.eof()) {
        const t = sub.readTag();
        if (t.field === 1 && t.wireType === WIRE_BYTES) {
          lr.error = sub.readString();
          lr.peerInfo = undefined;
        } else if (t.field === 2 && t.wireType === WIRE_BYTES) {
          lr.peerInfo = decodePeerInfoReader(sub.readSubReader());
          lr.error = undefined;
        } else if (t.field === 3 && t.wireType === WIRE_VARINT) {
          lr.enableTrustedDevices = sub.readBool();
        } else {
          sub.skip(t.wireType);
        }
      }
      res = { type: "login_response", value: lr };
    } else if (field === 9 && wireType === WIRE_BYTES) {
      const sub = r.readSubReader();
      const h: PeerHash = { salt: "", challenge: "" };
      while (!sub.eof()) {
        const t = sub.readTag();
        if (t.field === 1 && t.wireType === WIRE_BYTES) h.salt = sub.readString();
        else if (t.field === 2 && t.wireType === WIRE_BYTES) h.challenge = sub.readString();
        else sub.skip(t.wireType);
      }
      res = { type: "hash", value: h };
    } else if (field === 10 && wireType === WIRE_BYTES) {
      const sub = r.readSubReader();
      const m: MouseEventMsg = { mask: 0, x: 0, y: 0, modifiers: [] };
      while (!sub.eof()) {
        const t = sub.readTag();
        if (t.field === 1 && t.wireType === WIRE_VARINT) m.mask = sub.readInt32();
        else if (t.field === 2 && t.wireType === WIRE_VARINT) m.x = sub.readSint32();
        else if (t.field === 3 && t.wireType === WIRE_VARINT) m.y = sub.readSint32();
        else if (t.field === 4) sub.readPackedOrUnpackedInt32(t.wireType, m.modifiers!);
        else sub.skip(t.wireType);
      }
      res = { type: "mouse_event", value: m };
    } else if (field === 12 && wireType === WIRE_BYTES) {
      const sub = r.readSubReader();
      const cd: CursorData = {
        id: "0",
        hotx: 0,
        hoty: 0,
        width: 0,
        height: 0,
        colors: new Uint8Array(0),
      };
      while (!sub.eof()) {
        const t = sub.readTag();
        if (t.field === 1 && t.wireType === WIRE_VARINT) cd.id = sub.readUint64().toString();
        else if (t.field === 2 && t.wireType === WIRE_VARINT) cd.hotx = sub.readSint32();
        else if (t.field === 3 && t.wireType === WIRE_VARINT) cd.hoty = sub.readSint32();
        else if (t.field === 4 && t.wireType === WIRE_VARINT) cd.width = sub.readInt32();
        else if (t.field === 5 && t.wireType === WIRE_VARINT) cd.height = sub.readInt32();
        else if (t.field === 6 && t.wireType === WIRE_BYTES) cd.colors = sub.readBytes();
        else sub.skip(t.wireType);
      }
      res = { type: "cursor_data", value: cd };
    } else if (field === 13 && wireType === WIRE_BYTES) {
      const sub = r.readSubReader();
      const cp: CursorPosition = { x: 0, y: 0 };
      while (!sub.eof()) {
        const t = sub.readTag();
        if (t.field === 1 && t.wireType === WIRE_VARINT) cp.x = sub.readSint32();
        else if (t.field === 2 && t.wireType === WIRE_VARINT) cp.y = sub.readSint32();
        else sub.skip(t.wireType);
      }
      res = { type: "cursor_position", value: cp };
    } else if (field === 14 && wireType === WIRE_VARINT) {
      res = { type: "cursor_id", value: r.readUint64().toString() };
    } else if (field === 15 && wireType === WIRE_BYTES) {
      const sub = r.readSubReader();
      const ke: KeyEventMsg = { modifiers: [] };
      while (!sub.eof()) {
        const t = sub.readTag();
        if (t.field === 1 && t.wireType === WIRE_VARINT) ke.down = sub.readBool();
        else if (t.field === 2 && t.wireType === WIRE_VARINT) ke.press = sub.readBool();
        else if (t.field === 3 && t.wireType === WIRE_VARINT) ke.controlKey = sub.readInt32();
        else if (t.field === 4 && t.wireType === WIRE_VARINT) ke.chr = sub.readUint32();
        else if (t.field === 5 && t.wireType === WIRE_VARINT) ke.unicode = sub.readUint32();
        else if (t.field === 6 && t.wireType === WIRE_BYTES) ke.seq = sub.readString();
        else if (t.field === 8) sub.readPackedOrUnpackedInt32(t.wireType, ke.modifiers!);
        else if (t.field === 9 && t.wireType === WIRE_VARINT) ke.mode = sub.readInt32();
        else sub.skip(t.wireType);
      }
      res = { type: "key_event", value: ke };
    } else if (field === 16 && wireType === WIRE_BYTES) {
      res = { type: "clipboard", value: decodeClipboardReader(r.readSubReader()) };
    } else if (field === 19 && wireType === WIRE_BYTES) {
      res = { type: "misc", value: decodeMiscReader(r.readSubReader()) };
    } else if (field === 21 && wireType === WIRE_BYTES) {
      const sub = r.readSubReader();
      const mb: MessageBox = { msgtype: "", title: "", text: "", link: "" };
      while (!sub.eof()) {
        const t = sub.readTag();
        if (t.field === 1 && t.wireType === WIRE_BYTES) mb.msgtype = sub.readString();
        else if (t.field === 2 && t.wireType === WIRE_BYTES) mb.title = sub.readString();
        else if (t.field === 3 && t.wireType === WIRE_BYTES) mb.text = sub.readString();
        else if (t.field === 4 && t.wireType === WIRE_BYTES) mb.link = sub.readString();
        else sub.skip(t.wireType);
      }
      res = { type: "message_box", value: mb };
    } else if (field === 25 && wireType === WIRE_BYTES) {
      res = { type: "peer_info", value: decodePeerInfoReader(r.readSubReader()) };
    } else if (field === 27 && wireType === WIRE_BYTES) {
      r.skip(wireType);
      res = { type: "auth_2fa" };
    } else if (field === 28 && wireType === WIRE_BYTES) {
      const sub = r.readSubReader();
      const items: ClipboardMsg[] = [];
      while (!sub.eof()) {
        const t = sub.readTag();
        if (t.field === 1 && t.wireType === WIRE_BYTES) {
          items.push(decodeClipboardReader(sub.readSubReader()));
        } else {
          sub.skip(t.wireType);
        }
      }
      res = { type: "multi_clipboards", value: items };
    } else {
      r.skip(wireType);
    }
  }
  return res;
}
