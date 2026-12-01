/**
 * Clipboard synchronization bridge with single-watermark echo deduplication (#09: supports
 * A -> B -> A re-copy while preventing system write-back echoes and duplicate focus sends),
 * dynamic host permission enforcement, and manual copy/send fallback (P3-4 / P2-08).
 */

export interface ClipboardApiLike {
  readText?(): Promise<string>;
  writeText?(text: string): Promise<void>;
}

export class ClipboardSyncController {
  /** Latest text synchronized in EITHER direction (remote -> local OR local -> remote). */
  private lastSyncedText: string | null = null;

  /**
   * Handles incoming text from the remote host. Updates `lastSyncedText` so subsequent focus
   * events don't echo it back, while allowing re-copying an older value later (A -> B -> A, #09).
   */
  async applyRemoteText(
    text: string,
    clipboardApi?: ClipboardApiLike | null,
  ): Promise<{ writtenToSystem: boolean; text: string }> {
    this.lastSyncedText = text;
    const api =
      clipboardApi !== undefined
        ? clipboardApi
        : typeof navigator !== "undefined"
          ? navigator.clipboard
          : null;
    if (!api || typeof api.writeText !== "function") {
      return { writtenToSystem: false, text };
    }
    try {
      await api.writeText(text);
      return { writtenToSystem: true, text };
    } catch {
      return { writtenToSystem: false, text };
    }
  }

  /**
   * Pure predicate checking whether `localText` should be forwarded to the remote host.
   * Does NOT advance `lastSyncedText`; callers MUST invoke `markSent(localText)` only after
   * final session/permission/size checks pass and the text is actually handed to the transport.
   */
  canSendLocalText(
    localText: string,
    opts: { viewOnly: boolean; remoteClipboardAllowed: boolean; forceManual?: boolean },
  ): boolean {
    if (opts.viewOnly || !opts.remoteClipboardAllowed) return false;
    if (!localText) return false;
    if (!opts.forceManual && localText === this.lastSyncedText) {
      return false;
    }
    return true;
  }

  /**
   * Records `localText` as successfully handed off to the outbound transport so subsequent
   * focus events do not re-send the same text.
   */
  markSent(localText: string): void {
    this.lastSyncedText = localText;
  }

  /**
   * Synchronous check-and-mark helper for direct callers that immediately transmit on `true`.
   */
  shouldSendLocalText(
    localText: string,
    opts: { viewOnly: boolean; remoteClipboardAllowed: boolean; forceManual?: boolean },
  ): boolean {
    if (!this.canSendLocalText(localText, opts)) return false;
    this.markSent(localText);
    return true;
  }

  /**
   * Reads the local clipboard asynchronously and returns a candidate outbound text if it differs
   * from `lastSyncedText`, WITHOUT mutating `lastSyncedText`. Callers must call `markSent(text)`
   * only after re-verifying current session/viewOnly/permission/size constraints and sending.
   */
  async readAndPrepareOutbound(
    opts: { viewOnly: boolean; remoteClipboardAllowed: boolean },
    clipboardApi?: ClipboardApiLike | null,
  ): Promise<{ text: string | null; permissionDenied: boolean }> {
    if (opts.viewOnly || !opts.remoteClipboardAllowed) {
      return { text: null, permissionDenied: false };
    }
    const api =
      clipboardApi !== undefined
        ? clipboardApi
        : typeof navigator !== "undefined"
          ? navigator.clipboard
          : null;
    if (!api || typeof api.readText !== "function") {
      return { text: null, permissionDenied: true };
    }
    try {
      const localText = await api.readText();
      if (
        this.canSendLocalText(localText, {
          viewOnly: opts.viewOnly,
          remoteClipboardAllowed: opts.remoteClipboardAllowed,
        })
      ) {
        return { text: localText, permissionDenied: false };
      }
      return { text: null, permissionDenied: false };
    } catch {
      return { text: null, permissionDenied: true };
    }
  }

  reset(): void {
    this.lastSyncedText = null;
  }
}
