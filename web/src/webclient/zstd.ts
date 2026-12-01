/**
 * Bounded Zstandard decompression for RustDesk compressed clipboard payloads (`Clipboard.compress`),
 * strictly enforcing BOTH per-frame window memory cap (<= 8 MiB across every concatenated frame, #10)
 * AND cumulative decompressed output ceiling (<= 1 MiB) to defeat compression & memory bombs.
 */

import { Decompress } from "fzstd";

export const MAX_CLIPBOARD_DECOMPRESSED_BYTES = 1024 * 1024; // 1 MiB
export const MAX_ZSTD_WINDOW_BYTES = 8 * 1024 * 1024; // 8 MiB safety cap on decoder window
const MAX_ZSTD_BLOCK_BYTES = 128 * 1024;
const ZSTD_MAGIC = 0xfd2fb528;
const ZSTD_SKIPPABLE_MAGIC_MASK = 0xfffffff0;
const ZSTD_SKIPPABLE_MAGIC_BASE = 0x184d2a50;
const STREAM_CHUNK_BYTES = 4096;

/**
 * Walks EVERY Zstandard frame in `data` BEFORE handing bytes to `fzstd` so concatenated
 * multi-frame payloads cannot sneak an oversized window or oversized total FCS into frame 2+ (#10).
 */
export function precheckAllZstdFrames(
  data: Uint8Array,
  maxBytes = MAX_CLIPBOARD_DECOMPRESSED_BYTES,
  maxWindowBytes = MAX_ZSTD_WINDOW_BYTES,
): void {
  if (data.byteLength < 5) {
    throw new Error("Compressed payload is too short to be a valid Zstd frame");
  }
  const dv = new DataView(data.buffer, data.byteOffset, data.byteLength);
  let offset = 0;
  let declaredTotal = 0n;
  let frameCount = 0;

  while (offset < data.byteLength) {
    frameCount += 1;
    if (offset + 4 > data.byteLength) {
      throw new Error(`Truncated Zstd frame #${frameCount} header`);
    }
    const magic = dv.getUint32(offset, true);
    if (((magic & ZSTD_SKIPPABLE_MAGIC_MASK) >>> 0) === ZSTD_SKIPPABLE_MAGIC_BASE) {
      // RFC 8878 §3.1.2: Skippable frame (`0x184D2A50..=0x184D2A5F` + u32le frameSize + payload)
      if (offset + 8 > data.byteLength) {
        throw new Error(`Truncated Zstd skippable frame #${frameCount} header`);
      }
      const skipSize = dv.getUint32(offset + 4, true);
      if (offset + 8 + skipSize > data.byteLength) {
        throw new Error(`Truncated Zstd skippable frame #${frameCount} payload`);
      }
      offset += 8 + skipSize;
      continue;
    }
    if (offset + 5 > data.byteLength) {
      throw new Error(`Truncated Zstd frame #${frameCount} header`);
    }
    if (magic !== ZSTD_MAGIC) {
      throw new Error(`Zstd frame #${frameCount} has invalid magic bytes`);
    }
    offset += 4;

    const fhd = data[offset++]!;
    const fcsFlag = (fhd >>> 6) & 0x03;
    const singleSegment = ((fhd >>> 5) & 0x01) === 1;
    const contentChecksumFlag = ((fhd >>> 2) & 0x01) === 1;
    const dictIdFlag = fhd & 0x03;

    if (!singleSegment) {
      if (offset >= data.byteLength) {
        throw new Error(`Truncated Zstd frame #${frameCount} window descriptor`);
      }
      const wd = data[offset++]!;
      const exponent = wd >>> 3;
      const mantissa = wd & 0x07;
      const windowBase = 1n << BigInt(10 + exponent);
      const windowSize = windowBase + (windowBase >> 3n) * BigInt(mantissa);
      if (windowSize > BigInt(maxWindowBytes)) {
        throw new Error(
          `Zstd frame #${frameCount} window size ${windowSize.toString()} exceeds ${maxWindowBytes}-byte safety cap`,
        );
      }
    }

    const dictIdBytes = dictIdFlag === 0 ? 0 : 1 << (dictIdFlag - 1);
    if (offset + dictIdBytes > data.byteLength) {
      throw new Error(`Truncated Zstd frame #${frameCount} dictionary ID`);
    }
    offset += dictIdBytes;

    let declaredSize: bigint | null = null;
    if (fcsFlag === 0) {
      if (singleSegment) {
        if (offset + 1 > data.byteLength) throw new Error("Truncated Zstd FCS");
        declaredSize = BigInt(data[offset++]!);
      }
    } else if (fcsFlag === 1) {
      if (offset + 2 > data.byteLength) throw new Error("Truncated Zstd FCS");
      declaredSize = BigInt(dv.getUint16(offset, true) + 256);
      offset += 2;
    } else if (fcsFlag === 2) {
      if (offset + 4 > data.byteLength) throw new Error("Truncated Zstd FCS");
      declaredSize = BigInt(dv.getUint32(offset, true));
      offset += 4;
    } else if (fcsFlag === 3) {
      if (offset + 8 > data.byteLength) throw new Error("Truncated Zstd FCS");
      declaredSize = dv.getBigUint64(offset, true);
      offset += 8;
    }

    if (declaredSize !== null) {
      declaredTotal += declaredSize;
      if (declaredTotal > BigInt(maxBytes)) {
        throw new Error(
          `Compressed clipboard declares ${declaredTotal.toString()} bytes, exceeding ${maxBytes}-byte limit`,
        );
      }
      if (singleSegment && declaredSize > BigInt(maxWindowBytes)) {
        throw new Error(
          `Zstd frame #${frameCount} single-segment window exceeds ${maxWindowBytes}-byte safety cap`,
        );
      }
    }

    // Walk blocks to locate exact end of this frame so any subsequent concatenated frame is inspected too.
    let sawLastBlock = false;
    while (!sawLastBlock) {
      if (offset + 3 > data.byteLength) {
        throw new Error(`Truncated Zstd frame #${frameCount} block header`);
      }
      const bh =
        data[offset]! | (data[offset + 1]! << 8) | (data[offset + 2]! << 16);
      offset += 3;
      const isLast = (bh & 0x01) === 1;
      const blockType = (bh >>> 1) & 0x03;
      const blockSize = bh >>> 3;

      if (blockSize > MAX_ZSTD_BLOCK_BYTES) {
        throw new Error(`Zstd frame #${frameCount} block size ${blockSize} exceeds 128 KiB`);
      }
      if (blockType === 0 || blockType === 2) {
        // Raw or Compressed block occupies `blockSize` bytes in the stream
        if (offset + blockSize > data.byteLength) {
          throw new Error(`Truncated Zstd frame #${frameCount} block payload`);
        }
        offset += blockSize;
      } else if (blockType === 1) {
        // RLE block occupies exactly 1 byte in the stream
        if (offset + 1 > data.byteLength) {
          throw new Error(`Truncated Zstd frame #${frameCount} RLE byte`);
        }
        offset += 1;
      } else {
        throw new Error(`Zstd frame #${frameCount} uses reserved block type 3`);
      }
      sawLastBlock = isLast;
    }

    if (contentChecksumFlag) {
      if (offset + 4 > data.byteLength) {
        throw new Error(`Truncated Zstd frame #${frameCount} content checksum`);
      }
      offset += 4;
    }
  }
}

/**
 * Decompresses a Zstandard payload incrementally, enforcing per-frame window limits across all
 * concatenated frames and aborting immediately if output exceeds `maxBytes` (default 1 MiB).
 */
export function decompressZstdBounded(
  compressed: Uint8Array,
  maxBytes = MAX_CLIPBOARD_DECOMPRESSED_BYTES,
  maxWindowBytes = MAX_ZSTD_WINDOW_BYTES,
): Uint8Array {
  if (compressed.byteLength === 0) {
    return new Uint8Array(0);
  }
  precheckAllZstdFrames(compressed, maxBytes, maxWindowBytes);

  const chunks: Uint8Array[] = [];
  let total = 0;

  const stream = new Decompress((chunk) => {
    total += chunk.byteLength;
    if (total > maxBytes) {
      throw new Error(
        `Decompressed clipboard size exceeded ${maxBytes}-byte safety limit`,
      );
    }
    if (chunk.byteLength > 0) {
      chunks.push(chunk.slice());
    }
  });

  for (let off = 0; off < compressed.byteLength; off += STREAM_CHUNK_BYTES) {
    const end = Math.min(off + STREAM_CHUNK_BYTES, compressed.byteLength);
    const isFinal = end === compressed.byteLength;
    stream.push(compressed.subarray(off, end), isFinal);
  }

  const out = new Uint8Array(total);
  let pos = 0;
  for (const c of chunks) {
    out.set(c, pos);
    pos += c.byteLength;
  }
  return out;
}
