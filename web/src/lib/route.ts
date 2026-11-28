/**
 * Safely decodes a URL path segment without throwing `URIError` on malformed
 * percent-encoding (e.g., `/devices/%E0%A4%A`). Falls back to the raw segment so
 * detail views can render an ordinary "not found" state instead of crashing the SPA.
 */
export function safeDecodeUriComponent(raw: string): string {
  try {
    return decodeURIComponent(raw);
  } catch {
    return raw;
  }
}
