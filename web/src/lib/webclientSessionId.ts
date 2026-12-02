/**
 * Derives a deterministic, non-zero positive 52-bit safe integer (`1 ..= 2^52 - 1`) from a
 * WebClient `session_correlation_id` UUID (R4-P1-03).
 *
 * Sent as `LoginRequest.sessionId` (`uint64`) by the Browser WebClient so official RustDesk hosts
 * echo the exact same `session_id` back in `/api/audit/conn` (`wc-host-auth` / `wc-host-close`),
 * enabling exact 1:1 correlation with `server_relay` audit rows even under same-NAT concurrency.
 *
 * Lives in `web/src/lib/` (zero external deps) so `connectionSessions.ts` never statically imports
 * anything from the lazy-loaded `web/src/webclient/` subtree.
 */
export function deriveWebClientSessionId(correlationId: string): number {
  const normalized = correlationId.trim().toLowerCase();
  // Two independent 32-bit FNV-1a lanes combined into a 52-bit positive JS safe integer
  let h1 = 0x811c9dc5 >>> 0;
  let h2 = 0x050c5d1f >>> 0;
  for (let i = 0; i < normalized.length; i++) {
    const c = normalized.charCodeAt(i);
    h1 ^= c;
    h1 = Math.imul(h1, 0x01000193) >>> 0;
    h2 ^= (c + i * 31) & 0xff;
    h2 = Math.imul(h2, 0x01000193) >>> 0;
  }
  // 20 high bits from h2 + 32 low bits from h1 = 52 bits (< Number.MAX_SAFE_INTEGER = 2^53 - 1)
  const high20 = h2 & 0x000fffff;
  const combined = high20 * 0x100000000 + h1;
  return combined === 0 ? 1 : combined;
}
