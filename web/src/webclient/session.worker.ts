/**
 * Dedicated Web Worker entrypoint running the RustDesk signaling/relay protocol state machine,
 * E2EE cryptography, and WebCodecs OffscreenCanvas rendering off the main UI thread.
 */

import type { MainToWorkerMessage, WorkerToMainMessage } from "./protocol";
import { WebClientSessionEngine } from "./sessionEngine";

interface DedicatedWorkerScopeLike {
  onmessage: ((ev: MessageEvent<MainToWorkerMessage>) => void) | null;
  postMessage(msg: WorkerToMainMessage): void;
}

const workerSelf = self as unknown as DedicatedWorkerScopeLike;

const engine = new WebClientSessionEngine({
  postMessage: (msg) => workerSelf.postMessage(msg),
});

workerSelf.onmessage = (ev: MessageEvent<MainToWorkerMessage>) => {
  const msg = ev.data;
  switch (msg.type) {
    case "start":
      void engine.start(msg.params, msg.canvas).catch((err) => {
        workerSelf.postMessage({
          type: "error",
          message: err instanceof Error ? err.message : String(err),
        });
      });
      break;
    case "submit_password":
      engine.submitPassword(msg.password, msg.manualApproval);
      break;
    case "mouse_event":
      engine.sendMouseEvent(msg.event);
      break;
    case "key_event":
      engine.sendKeyEvent(msg.event);
      break;
    case "clipboard_text":
      engine.sendClipboardText(msg.text);
      break;
    case "switch_display":
      engine.switchDisplay(msg.display);
      break;
    case "refresh_video":
      engine.sendRefreshVideo();
      break;
    case "set_view_only":
      engine.setViewOnly(msg.viewOnly);
      break;
    case "update_options":
      engine.updateOptions(msg.options);
      break;
    case "disconnect":
      engine.disconnect("Disconnected by user");
      break;
  }
};
