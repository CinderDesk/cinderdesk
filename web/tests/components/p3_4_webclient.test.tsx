import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { act, cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { adminApi, type WebClientSessionResponse } from "../../src/lib/api";
import { useAuthStore } from "../../src/store/auth";
import { usePresenceStore } from "../../src/store/presence";
import DeviceDetailView from "../../src/views/DeviceDetailView";
import { ControlKey } from "../../src/webclient/proto";
import WebClientView, {
  type WebClientWorkerLike,
} from "../../src/webclient/WebClientView";
import type {
  MainToWorkerMessage,
  WorkerToMainMessage,
} from "../../src/webclient/protocol";

class MockWebClientWorker implements WebClientWorkerLike {
  onmessage: ((ev: MessageEvent<WorkerToMainMessage>) => void) | null = null;
  onerror: ((ev: unknown) => void) | null = null;
  posted: MainToWorkerMessage[] = [];
  terminated = false;

  postMessage(msg: MainToWorkerMessage): void {
    this.posted.push(msg);
  }

  terminate(): void {
    this.terminated = true;
  }

  emit(msg: WorkerToMainMessage): void {
    this.onmessage?.({ data: msg } as MessageEvent<WorkerToMainMessage>);
  }
}

const SAMPLE_SESSION: WebClientSessionResponse = {
  session_correlation_id: "01950000-0000-7000-8000-000000000099",
  ws_signal_path: "/ws/id",
  ws_relay_path: "/ws/relay",
  ws_signal_ticket: "sig-ticket",
  ws_relay_ticket: "rel-ticket",
  relay_auth_token: "relay-auth-tok",
  server_public_key: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
  target_peer_id: "185669937",
  target_public_key: "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=",
  target_hostname: "studio-mac",
  target_platform: "macOS",
  target_online: true,
  ticket_expires_in_secs: 30,
  token_expires_in_secs: 300,
};

function makeFakeOffscreenCanvas(): OffscreenCanvas {
  return { width: 0, height: 0 } as unknown as OffscreenCanvas;
}

describe("P3-4 real DOM mount tests (WebClientView & Console integration)", () => {
  beforeEach(() => {
    window.localStorage.clear();
    useAuthStore.setState({
      accessToken: "test-jwt",
      bootstrapped: true,
      user: {
        id: "user-admin",
        username: "admin",
        display_name: "Admin",
        email: "admin@example.com",
        role: "admin",
        is_active: true,
        totp_enabled: false,
        must_change_password: false,
        has_password: true,
        password_changed_at: null,
        note: null,
        last_login_at: null,
        created_at: "2026-11-29T00:00:00Z",
      },
    });
  });

  afterEach(() => {
    cleanup();
    vi.restoreAllMocks();
  });

  it("shows explicit compatibility guidance when browser lacks WebCodecs/OffscreenCanvas and never calls issueSession or spawns Worker", async () => {
    const issueSession = vi.fn();
    const createWorker = vi.fn();
    const onExit = vi.fn();

    render(
      <WebClientView
        peerId="185669937"
        onExit={onExit}
        browserSupportOverride={{
          supported: false,
          missing: ["WebCodecs VideoDecoder", "OffscreenCanvas"],
        }}
        issueSession={issueSession}
        createWorker={createWorker}
      />,
    );

    expect(screen.getByRole("alert").textContent).toMatch(
      /Browser Unsupported for Web Remote Desktop/i,
    );
    expect(screen.getByRole("alert").textContent).toMatch(/Chrome \/ Edge 120\+/i);
    expect(issueSession).not.toHaveBeenCalled();
    expect(createWorker).not.toHaveBeenCalled();

    fireEvent.click(screen.getByRole("button", { name: /Back to Console/i }));
    expect(onExit).toHaveBeenCalledTimes(1);
  });

  it("handles password retry, 0-byte manual approval, multi-display switch, blur drag/key release, IME dedup, clipboard permissions, view-only lock, disconnected local-only cleanup, and unmount Worker termination", async () => {
    const user = userEvent.setup();
    const worker = new MockWebClientWorker();
    const issueSession = vi.fn(async () => SAMPLE_SESSION);
    const onExit = vi.fn();

    const { unmount } = render(
      <WebClientView
        peerId="185669937"
        onExit={onExit}
        browserSupportOverride={{ supported: true, missing: [] }}
        issueSession={issueSession}
        createWorker={() => worker}
        transferCanvas={makeFakeOffscreenCanvas}
      />,
    );

    // 1. Connecting overlay -> Worker receives start
    await waitFor(() => {
      expect(worker.posted[0]?.type).toBe("start");
    });

    // 2. Password prompt -> submit password -> wrong password alert -> 0-byte manual approval
    act(() => {
      worker.emit({ type: "phase", phase: "awaiting_password" });
    });
    const pwInput = screen.getByLabelText(/Connection Password/i);
    await user.type(pwInput, "wrong-secret");
    await user.click(screen.getByRole("button", { name: /^Connect$/i }));
    expect(worker.posted).toContainEqual({
      type: "submit_password",
      password: "wrong-secret",
      manualApproval: false,
    });
    // Password field cleared right after submit
    expect((pwInput as HTMLInputElement).value).toBe("");

    act(() => {
      worker.emit({ type: "password_error", message: "Wrong Password" });
    });
    expect(screen.getByRole("alert").textContent).toContain("Wrong Password");

    // Request Host Approval sends 0-byte manualApproval=true
    await user.click(screen.getByRole("button", { name: /Request Host Approval/i }));
    expect(worker.posted).toContainEqual({
      type: "submit_password",
      password: "",
      manualApproval: true,
    });
    act(() => {
      worker.emit({ type: "phase", phase: "awaiting_approval" });
    });
    expect(screen.getByText(/Waiting for Host Approval/i)).toBeTruthy();

    // 3. Connected with 2 displays -> canvas interactions
    act(() => {
      worker.emit({
        type: "peer_info",
        peerInfo: {
          username: "alice",
          hostname: "studio-mac",
          platform: "macOS",
          version: "1.5.0",
          currentDisplay: 0,
          sasEnabled: true,
          displays: [
            { index: 0, x: 0, y: 0, width: 1920, height: 1080, name: "Built-in", online: true, cursorEmbedded: true, scale: 1 },
            { index: 1, x: 1920, y: 0, width: 2560, height: 1440, name: "Dell 4K", online: true, cursorEmbedded: true, scale: 1 },
          ],
        },
      });
      worker.emit({ type: "phase", phase: "connected" });
    });

    const canvas = screen.getByLabelText(/Remote desktop canvas/i);
    const imeTarget = screen.getByTestId("remote-input-target") as HTMLTextAreaElement;
    expect(imeTarget.tagName).toBe("TEXTAREA");
    expect(imeTarget.disabled).toBe(false);
    expect(imeTarget.readOnly).toBe(false);

    vi.spyOn(canvas, "getBoundingClientRect").mockReturnValue({
      left: 0,
      top: 0,
      width: 1920,
      height: 1080,
      right: 1920,
      bottom: 1080,
      x: 0,
      y: 0,
      toJSON: () => ({}),
    });

    // Clicking canvas focuses the native editable IME textarea
    fireEvent.mouseDown(canvas, { button: 0, clientX: 200, clientY: 300 });
    expect(document.activeElement).toBe(imeTarget);

    // Hold regular key 'A', modifier Shift, and left mouse drag, then trigger window.blur
    fireEvent.keyDown(imeTarget, { key: "Shift", code: "ShiftLeft", shiftKey: true });
    fireEvent.keyDown(imeTarget, { key: "A", code: "KeyA", shiftKey: true });

    const beforeBlur = worker.posted.length;
    act(() => {
      window.dispatchEvent(new Event("blur"));
    });
    const blurMsgs = worker.posted.slice(beforeBlur);
    expect(blurMsgs.some((m) => m.type === "mouse_event")).toBe(true);
    expect(blurMsgs.filter((m) => m.type === "key_event" && m.event.down === false)).toHaveLength(2);

    // Fix #1: IME composition on real <textarea> (commit once, cancel emits 0, Process suppressed)
    const beforeIme = worker.posted.length;
    fireEvent.compositionStart(imeTarget);
    fireEvent.keyDown(imeTarget, { key: "Process", code: "KeyN", keyCode: 229 });
    fireEvent.compositionEnd(imeTarget, { data: "远程桌面" });
    fireEvent.compositionStart(imeTarget);
    fireEvent.compositionEnd(imeTarget, { data: "" });
    const imeMsgs = worker.posted.slice(beforeIme);
    expect(imeMsgs).toEqual([
      { type: "key_event", event: { press: true, seq: "远程桌面", mode: 0 } },
    ]);

    // Fix #5: Holding Ctrl on input target and moving focus to same-page Clipboard button emits exact 1 Ctrl Up;
    // Tab forwards to remote, while Ctrl+Shift+Escape releases focus back to Console button!
    imeTarget.focus();
    const beforeCtrlBlur = worker.posted.length;
    fireEvent.keyDown(imeTarget, { key: "Control", code: "ControlLeft", ctrlKey: true });
    const clipBtn = screen.getByRole("button", { name: /Clipboard/i });
    act(() => {
      clipBtn.focus();
    });
    const ctrlBlurUp = worker.posted
      .slice(beforeCtrlBlur)
      .filter((m) => m.type === "key_event" && m.event.down === false);
    // v1.1.0: Defaults to KeyboardMode.Map (mode=1) using macOS Carbon hardware keycode (ControlLeft = 0x3b = 59)
    expect(ctrlBlurUp).toEqual([
      { type: "key_event", event: { down: false, chr: 0x3b, mode: 1 } },
    ]);

    imeTarget.focus();
    const beforeTab = worker.posted.length;
    fireEvent.keyDown(imeTarget, { key: "Tab", code: "Tab" });
    expect(worker.posted.slice(beforeTab)).toEqual([
      { type: "key_event", event: { down: true, chr: 0x30, mode: 1 } },
    ]);
    fireEvent.keyDown(imeTarget, {
      key: "Escape",
      code: "Escape",
      ctrlKey: true,
      shiftKey: true,
    });
    expect(document.activeElement).toBe(
      screen.getByRole("button", { name: /Back to Console/i }),
    );
    expect(
      worker.posted
        .slice(beforeTab)
        .some((m) => m.type === "key_event" && m.event.controlKey === ControlKey.Escape),
    ).toBe(false);

    // #06: Mouse down on canvas, mouse up on toolbar outside canvas -> emits release to Worker!
    const beforeDragOut = worker.posted.length;
    fireEvent.mouseDown(canvas, { button: 0, clientX: 400, clientY: 500 });
    fireEvent.mouseUp(screen.getByRole("button", { name: /Back to Console/i }), { button: 0 });
    const dragOutMsgs = worker.posted.slice(beforeDragOut);
    expect(
      dragOutMsgs.some((m) => m.type === "mouse_event" && (m.event.mask & 0x07) === 2),
    ).toBe(true);

    // 5. Multi-display switch button emits `switch_display`
    await user.click(screen.getByRole("button", { name: /Dell 4K/i }));
    expect(worker.posted).toContainEqual({ type: "switch_display", display: 1 });

    // 6. Clipboard drawer + dynamic PermissionInfo(Clipboard=false) + View-Only lock
    await user.click(screen.getByRole("button", { name: /Clipboard/i }));
    const sendTextarea = screen.getByPlaceholderText(/Paste or type text/i);
    await user.type(sendTextarea, "hello host");
    await user.click(screen.getByRole("button", { name: /Send to Remote/i }));
    expect(worker.posted).toContainEqual({ type: "clipboard_text", text: "hello host" });

    // Remote host disables clipboard permission -> Send button & textarea become disabled
    act(() => {
      worker.emit({
        type: "permissions",
        permissions: { keyboard: true, clipboard: false },
      });
    });
    expect(screen.getByRole("button", { name: /Send to Remote/i })).toHaveProperty("disabled", true);

    // Toggle View-Only -> Ctrl+Alt+Del disabled and new keydowns do NOT reach Worker
    await user.click(screen.getByRole("button", { name: /Interactive/i }));
    expect(screen.getByRole("button", { name: /Ctrl\+Alt\+Del/i })).toHaveProperty("disabled", true);
    const beforeRo = worker.posted.length;
    fireEvent.keyDown(imeTarget, { key: "x", code: "KeyX" });
    expect(worker.posted.length).toBe(beforeRo);

    // 7. Disconnect -> blur afterwards MUST emit ZERO packets (local-only cleanup!)
    act(() => {
      worker.emit({ type: "disconnected", reason: "Session kicked by admin" });
    });
    expect(screen.getByText(/Session kicked by admin/i)).toBeTruthy();
    const afterDisconnectCount = worker.posted.length;
    act(() => {
      window.dispatchEvent(new Event("blur"));
    });
    expect(worker.posted.length).toBe(afterDisconnectCount);

    // 8. Unmount terminates Worker and posts disconnect
    unmount();
    expect(worker.terminated).toBe(true);
    expect(worker.posted[worker.posted.length - 1]).toEqual({ type: "disconnect" });
  });

  it("#07/#08/#12/#16 handles peerId switch with fresh canvas, display_name stability, async clipboard isolation, separate remote cursor overlay, and >1 MiB clipboard error", async () => {
    const user = userEvent.setup();
    const workers: MockWebClientWorker[] = [];
    const transferredCanvases = new WeakSet<HTMLCanvasElement>();
    const issueSession = vi.fn(async (pid: string) => ({
      ...SAMPLE_SESSION,
      target_peer_id: pid,
    }));
    const transferOnce = (el: HTMLCanvasElement) => {
      if (transferredCanvases.has(el)) {
        throw new Error("InvalidStateError: Cannot transfer control from a canvas more than once");
      }
      transferredCanvases.add(el);
      return makeFakeOffscreenCanvas();
    };

    const { rerender, unmount } = render(
      <WebClientView
        peerId="185669937"
        onExit={vi.fn()}
        browserSupportOverride={{ supported: true, missing: [] }}
        issueSession={issueSession}
        createWorker={() => {
          const w = new MockWebClientWorker();
          workers.push(w);
          return w;
        }}
        transferCanvas={transferOnce}
      />,
    );

    await waitFor(() => expect(workers).toHaveLength(1));
    const w1 = workers[0]!;

    // #07: Updating operator display_name in Zustand MUST NOT restart active session!
    act(() => {
      useAuthStore.setState((s) => ({
        user: s.user ? { ...s.user, display_name: "Renamed Admin" } : null,
      }));
    });
    expect(workers).toHaveLength(1);

    // Connect session 1 with `cursorEmbedded: false` -> separate cursor overlay renders (#12)!
    act(() => {
      w1.emit({
        type: "peer_info",
        peerInfo: {
          username: "alice",
          hostname: "host-a",
          platform: "Linux",
          version: "1.5.0",
          currentDisplay: 0,
          sasEnabled: false,
          displays: [
            { index: 0, x: 0, y: 0, width: 1920, height: 1080, name: "HDMI-1", online: true, cursorEmbedded: false, scale: 1 },
            { index: 1, x: 1920, y: 0, width: 1920, height: 1080, name: "HDMI-2", online: true, cursorEmbedded: true, scale: 1 },
          ],
        },
      });
      w1.emit({ type: "phase", phase: "connected" });
      w1.emit({
        type: "cursor_data",
        cursor: { id: "42", hotx: 2, hoty: 2, width: 16, height: 16, colors: new Uint8Array(16 * 16 * 4) },
      });
      w1.emit({ type: "cursor_position", x: 100, y: 200 });
      w1.emit({ type: "clipboard_text", text: "secret-from-host-A" });
    });
    expect(screen.getByTestId("remote-cursor")).toBeTruthy();

    // Switching to display 1 where cursorEmbedded === true hides separate overlay (no duplicate cursor!)
    await user.click(screen.getByRole("button", { name: /HDMI-2/i }));
    expect(screen.queryByTestId("remote-cursor")).toBeNull();

    // Fix #3: Display geometry 0 -> 300 -> 0 AND cursorEmbedded true -> false via display_switched
    const canvas1 = screen.getByLabelText(/Remote desktop canvas/i);
    vi.spyOn(canvas1, "getBoundingClientRect").mockReturnValue({
      left: 0,
      top: 0,
      width: 64,
      height: 48,
      right: 64,
      bottom: 48,
      x: 0,
      y: 0,
      toJSON: () => ({}),
    });
    act(() => {
      w1.emit({
        type: "display_switched",
        display: { display: 0, x: 0, y: 0, width: 64, height: 48, cursorEmbedded: true },
      });
    });
    expect(screen.queryByTestId("remote-cursor")).toBeNull();
    fireEvent.mouseDown(canvas1, { button: 0, clientX: 32, clientY: 24 });
    fireEvent.mouseUp(canvas1, { button: 0, clientX: 32, clientY: 24 });
    act(() => {
      w1.emit({
        type: "display_switched",
        display: { display: 0, x: 300, y: 0, width: 64, height: 48, cursorEmbedded: true },
      });
    });
    fireEvent.mouseDown(canvas1, { button: 0, clientX: 32, clientY: 24 });
    fireEvent.mouseUp(canvas1, { button: 0, clientX: 32, clientY: 24 });
    act(() => {
      // Host moves display 0 back to x=0 and turns cursorEmbedded back to false!
      w1.emit({
        type: "display_switched",
        display: { display: 0, x: 0, y: 0, width: 64, height: 48, cursorEmbedded: false },
      });
    });
    expect(screen.getByTestId("remote-cursor")).toBeTruthy();
    fireEvent.mouseDown(canvas1, { button: 0, clientX: 32, clientY: 24 });
    fireEvent.mouseUp(canvas1, { button: 0, clientX: 32, clientY: 24 });
    const downXs = w1.posted
      .filter((m) => m.type === "mouse_event" && (m.event.mask & 0x07) === 1)
      .map((m) => (m.type === "mouse_event" ? m.event.x : -1));
    expect(downXs).toEqual([32, 332, 32]);

    // #16: Manual send > 1 MiB shows explicit error alert and does NOT post to Worker!
    await user.click(screen.getByRole("button", { name: /Clipboard/i }));
    const sendInput = screen.getByPlaceholderText(/Paste or type text/i);
    const oversized = "a".repeat(1024 * 1024 + 1);
    fireEvent.change(sendInput, { target: { value: oversized } });
    const countBeforeOver = w1.posted.length;
    await user.click(screen.getByRole("button", { name: /Send to Remote/i }));
    expect(w1.posted.length).toBe(countBeforeOver);
    expect(screen.getByRole("alert").textContent).toMatch(/exceeding the 1 MiB limit/i);

    // #08: Kick off a slow async focus clipboard read on session 1, then switch peerId BEFORE it resolves!
    let resolveClipRead!: (text: string) => void;
    const origClip = navigator.clipboard;
    Object.defineProperty(navigator, "clipboard", {
      configurable: true,
      value: {
        readText: () =>
          new Promise<string>((resolve) => {
            resolveClipRead = resolve;
          }),
        writeText: async () => {},
      },
    });

    try {
      act(() => {
        window.dispatchEvent(new Event("focus"));
      });

      // #07 + #08: Switch peerId on same mounted component -> transfers a FRESH canvas (no double-transfer!),
      // clears old remote clipboard text & draft, and creates Worker #2!
      rerender(
        <WebClientView
          peerId="200000002"
          onExit={vi.fn()}
          browserSupportOverride={{ supported: true, missing: [] }}
          issueSession={issueSession}
          createWorker={() => {
            const w = new MockWebClientWorker();
            workers.push(w);
            return w;
          }}
          transferCanvas={transferOnce}
        />,
      );

      await waitFor(() => expect(workers).toHaveLength(2));
      const w2 = workers[1]!;
      expect(w1.terminated).toBe(true);
      act(() => {
        w2.emit({ type: "phase", phase: "connected" });
      });

      // Old clipboard draft & remote text from Host A must be cleared on Host B
      expect((screen.getByPlaceholderText(/No remote text received yet/i) as HTMLTextAreaElement).value).toBe("");
      expect((screen.getByPlaceholderText(/Paste or type text/i) as HTMLTextAreaElement).value).toBe("");

      // Resolve session 1's stale async clipboard read -> MUST NOT leak into Worker #2!
      await act(async () => {
        resolveClipRead("stale-from-session-1");
        await Promise.resolve();
      });
      expect(w2.posted.some((m) => m.type === "clipboard_text")).toBe(false);
    } finally {
      Object.defineProperty(navigator, "clipboard", {
        configurable: true,
        value: origClip,
      });
      unmount();
    }
  });

  it("DeviceDetailView shows Connect in Browser button ONLY for approved + online devices", async () => {
    const onConnectBrowser = vi.fn();
    usePresenceStore.setState({
      freshness: "live",
      byPeerId: {
        "185669937": {
          peer_id: "185669937",
          online: true,
          last_ip: "203.0.113.10",
          observed_at: new Date().toISOString(),
        },
      },
    });
    vi.spyOn(adminApi, "getDevice").mockResolvedValue({
      id: "dev-1",
      peer_id: "185669937",
      binding_version: 1,
      alias: "Studio Mac",
      hostname: "studio-mac",
      platform: "macOS",
      os: "macOS 15",
      os_username: "alice",
      cpu: null,
      memory: null,
      client_version: "1.5.0",
      status: "approved",
      owner_user_id: null,
      owner_username: null,
      device_group_id: null,
      device_group_name: null,
      note: null,
      last_ip: "203.0.113.10",
      http_last_ip: null,
      last_seen_at: new Date().toISOString(),
      http_last_seen_at: null,
      created_at: new Date().toISOString(),
      updated_at: new Date().toISOString(),
    });
    vi.spyOn(adminApi, "listDeviceGroups").mockResolvedValue({
      data: [],
      total: 0,
    });
    vi.spyOn(adminApi, "listConnAudits").mockResolvedValue({
      data: [],
      total: 0,
      next_cursor: null,
    });

    const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
    render(
      <QueryClientProvider client={qc}>
        <DeviceDetailView
          peerId="185669937"
          onBack={vi.fn()}
          onConnectBrowser={onConnectBrowser}
        />
      </QueryClientProvider>,
    );

    const btn = await screen.findByRole("button", { name: /Connect in Browser/i });
    fireEvent.click(btn);
    expect(onConnectBrowser).toHaveBeenCalledWith("185669937");
  });

  it("Fix #6 & #8: view-only toggle during async clipboard read does not swallow text on resume; createWorker / postMessage failures show retryable error and recover", async () => {
    const user = userEvent.setup();
    let attempt = 0;
    const workers: MockWebClientWorker[] = [];
    const issueSession = vi.fn(async () => SAMPLE_SESSION);

    const { unmount } = render(
      <WebClientView
        peerId="185669937"
        onExit={vi.fn()}
        browserSupportOverride={{ supported: true, missing: [] }}
        issueSession={issueSession}
        createWorker={() => {
          attempt += 1;
          if (attempt === 1) {
            throw new DOMException("Worker blocked by policy", "SecurityError");
          }
          if (attempt === 2) {
            const failingPost = new MockWebClientWorker();
            failingPost.postMessage = () => {
              throw new Error("DataCloneError: OffscreenCanvas transfer failed");
            };
            workers.push(failingPost);
            return failingPost;
          }
          const ok = new MockWebClientWorker();
          workers.push(ok);
          return ok;
        }}
        transferCanvas={makeFakeOffscreenCanvas}
      />,
    );

    // Attempt 1: createWorker() throws SecurityError -> error overlay with Reconnect button!
    const errAlert1 = await screen.findByRole("alert");
    expect(errAlert1.textContent).toMatch(/Worker blocked by policy/i);
    await user.click(screen.getByRole("button", { name: /Reconnect/i }));

    // Attempt 2: first postMessage() throws -> terminates worker and shows retryable error!
    await waitFor(() =>
      expect(screen.getByRole("alert").textContent).toMatch(/OffscreenCanvas transfer failed/i),
    );
    expect(workers[0]!.terminated).toBe(true);
    await user.click(screen.getByRole("button", { name: /Reconnect/i }));

    // Attempt 3: succeeds!
    await waitFor(() => expect(workers).toHaveLength(2));
    const liveWorker = workers[1]!;
    act(() => {
      liveWorker.emit({ type: "phase", phase: "connected" });
    });

    // Fix #6: Start async clipboard read, switch to View Only BEFORE it resolves, then switch back
    // to Interactive and focus again -> same marker text MUST be sent on the second read!
    let resolveFirstRead!: (v: string) => void;
    let readCount = 0;
    const origClip = navigator.clipboard;
    Object.defineProperty(navigator, "clipboard", {
      configurable: true,
      value: {
        readText: () => {
          readCount += 1;
          if (readCount === 1) {
            return new Promise<string>((resolve) => {
              resolveFirstRead = resolve;
            });
          }
          return Promise.resolve("resume-marker");
        },
        writeText: async () => {},
      },
    });
    try {
      act(() => {
        window.dispatchEvent(new Event("focus"));
      });
      await user.click(screen.getByRole("button", { name: /Interactive/i }));
      await act(async () => {
        resolveFirstRead("resume-marker");
        await Promise.resolve();
      });
      expect(liveWorker.posted.some((m) => m.type === "clipboard_text")).toBe(false);

      // Resume Interactive and focus again -> marker text MUST now be sent!
      await user.click(screen.getByRole("button", { name: /View Only/i }));
      await act(async () => {
        window.dispatchEvent(new Event("focus"));
        await Promise.resolve();
        await Promise.resolve();
      });
      expect(liveWorker.posted.filter((m) => m.type === "clipboard_text")).toEqual([
        { type: "clipboard_text", text: "resume-marker" },
      ]);
    } finally {
      Object.defineProperty(navigator, "clipboard", {
        configurable: true,
        value: origClip,
      });
      unmount();
    }
  });

  it("Wave 3 (P1-18/P1-21/PERF-09): auto-focuses IME on connected, suppresses Safari double-send, handles Ctrl+Shift+Backquote escape, and updates cursor transform imperatively with bounds hiding", async () => {
    const workers: MockWebClientWorker[] = [];
    const { unmount } = render(
      <WebClientView
        peerId="185669937"
        onExit={vi.fn()}
        browserSupportOverride={{ supported: true, missing: [] }}
        issueSession={async () => SAMPLE_SESSION}
        createWorker={() => {
          const w = new MockWebClientWorker();
          workers.push(w);
          return w;
        }}
        transferCanvas={makeFakeOffscreenCanvas}
      />,
    );

    await waitFor(() => expect(workers).toHaveLength(1));
    const w = workers[0]!;
    const canvas = screen.getByLabelText(/Remote desktop canvas/i);
    vi.spyOn(canvas, "getBoundingClientRect").mockReturnValue({
      left: 0,
      top: 0,
      width: 1920,
      height: 1080,
      right: 1920,
      bottom: 1080,
      x: 0,
      y: 0,
      toJSON: () => ({}),
    });

    act(() => {
      w.emit({
        type: "peer_info",
        peerInfo: {
          username: "alice",
          hostname: "host-w3",
          platform: "Linux",
          version: "1.5.0",
          currentDisplay: 0,
          sasEnabled: false,
          displays: [
            { index: 0, x: 0, y: 0, width: 1920, height: 1080, name: "D1", online: true, cursorEmbedded: false, scale: 1 },
          ],
        },
      });
      w.emit({ type: "phase", phase: "connected" });
    });

    // P1-18: Entering connected automatically focuses hidden IME textarea
    const imeTarget = screen.getByTestId("remote-input-target") as HTMLTextAreaElement;
    expect(document.activeElement).toBe(imeTarget);

    // P1-18 / R2-P1-09: Safari trailing `input` (even after microtasks flush!) MUST NOT double-send,
    // while any trailing non-committed suffix is preserved and WebKit #165004 stray Enter is dropped.
    const beforeComp = w.posted.length;
    fireEvent.compositionStart(imeTarget);
    fireEvent.compositionEnd(imeTarget, { data: "中文" });
    await Promise.resolve(); // Microtask flushed (Safari fires `input` in the next macrotask!)
    imeTarget.value = "中文";
    fireEvent.input(imeTarget);
    // WebKit #165004: stray Enter keydown right after compositionEnd MUST be dropped
    fireEvent.keyDown(imeTarget, { key: "Enter", code: "Enter" });
    expect(w.posted.slice(beforeComp)).toEqual([
      { type: "key_event", event: { press: true, seq: "中文", mode: 0 } },
    ]);

    // R2-P1-11: Focus escape hint badge advertises cross-platform Ctrl+Shift+`
    expect(screen.getByTestId("focus-escape-hint").textContent).toContain("Ctrl+Shift+`");

    // P1-21: Cross-platform Ctrl+Shift+Backquote moves focus back to toolbar without leaking Backquote
    const beforeEsc = w.posted.length;
    fireEvent.keyDown(imeTarget, {
      key: "~",
      code: "Backquote",
      ctrlKey: true,
      shiftKey: true,
    });
    expect(document.activeElement).toBe(
      screen.getByRole("button", { name: /Back to Console/i }),
    );
    expect(w.posted.slice(beforeEsc)).toHaveLength(0);

    // PERF-09: Separate cursor canvas updates transform imperatively and hides when out of bounds
    act(() => {
      w.emit({
        type: "cursor_data",
        cursor: { id: "c1", hotx: 4, hoty: 5, width: 16, height: 16, colors: new Uint8Array(16 * 16 * 4) },
      });
      w.emit({ type: "cursor_position", x: 104, y: 205 });
    });
    const cursorEl = screen.getByTestId("remote-cursor") as HTMLCanvasElement;
    expect(cursorEl.tagName).toBe("CANVAS");
    expect(cursorEl.style.display).toBe("block");
    expect(cursorEl.style.transform).toMatch(/^translate3d\(100px,\s*200px,\s*0(px)?\)$/);

    // Out-of-bounds cursor (e.g. on second monitor at x=2500) hides overlay immediately
    act(() => {
      w.emit({ type: "cursor_position", x: 2500, y: 205 });
    });
    expect(cursorEl.style.display).toBe("none");

    unmount();
  });

  it("Options drawer: invert mouse wheel (persisted), live quality/FPS/codec/cursor/lock/block-input/privacy-mode, and quick actions", async () => {
    const user = userEvent.setup();
    const workers: MockWebClientWorker[] = [];
    const issueSession = vi.fn(async () => SAMPLE_SESSION);

    const { unmount } = render(
      <WebClientView
        peerId="185669937"
        onExit={vi.fn()}
        browserSupportOverride={{ supported: true, missing: [] }}
        issueSession={issueSession}
        createWorker={() => {
          const w = new MockWebClientWorker();
          workers.push(w);
          return w;
        }}
        transferCanvas={makeFakeOffscreenCanvas}
      />,
    );

    await waitFor(() => expect(workers).toHaveLength(1));
    const w = workers[0]!;
    act(() => {
      w.emit({ type: "capabilities", supportedCodecs: ["vp9", "h264"] });
      w.emit({
        type: "peer_info",
        peerInfo: {
          username: "alice",
          hostname: "studio-mac",
          platform: "Windows",
          version: "1.5.0",
          currentDisplay: 0,
          sasEnabled: true,
          privacyModeSupported: true,
          displays: [
            { index: 0, x: 0, y: 0, width: 1920, height: 1080, name: "Main", online: true, cursorEmbedded: false, scale: 1 },
          ],
        },
      });
      w.emit({ type: "phase", phase: "connected" });
      w.emit({
        type: "cursor_data",
        cursor: { id: "c1", hotx: 0, hoty: 0, width: 16, height: 16, colors: new Uint8Array(16 * 16 * 4) },
      });
      w.emit({ type: "cursor_position", x: 50, y: 50 });
    });

    const canvas = screen.getByLabelText(/Remote desktop canvas/i);

    // Baseline wheel down (+100px) -> stepY = -1
    fireEvent.wheel(canvas, { deltaX: 0, deltaY: 100 });
    const firstWheel = w.posted.find((m) => m.type === "mouse_event");
    expect(firstWheel).toEqual({
      type: "mouse_event",
      event: { mask: 3, x: 0, y: -1, modifiers: [] },
    });

    // Open Options floating panel -> verify absolute floating overlay (never compresses remote <main>)
    await user.click(screen.getByRole("button", { name: /Options/i }));
    const optionsPanel = screen.getByRole("region", { name: /Session options/i });
    expect(optionsPanel.className).toContain("absolute");
    expect(optionsPanel.className).toContain("z-30");

    const invertCheckbox = screen.getByLabelText(/Invert Mouse Wheel/i) as HTMLInputElement;
    expect(invertCheckbox.checked).toBe(false);
    await user.click(invertCheckbox);
    expect(invertCheckbox.checked).toBe(true);

    const beforeInvWheel = w.posted.length;
    fireEvent.wheel(canvas, { deltaX: 0, deltaY: 100 });
    expect(w.posted.slice(beforeInvWheel)).toEqual([
      { type: "mouse_event", event: { mask: 3, x: 0, y: 1, modifiers: [] } },
    ]);

    // Change Image Quality -> Best, Max FPS -> 60 fps, Codec -> H.264, Lock on Disconnect -> ON
    await user.click(screen.getByRole("button", { name: /^Best$/i }));
    await user.click(screen.getByRole("button", { name: /^60 fps$/i }));
    await user.selectOptions(screen.getByLabelText(/Preferred Video Codec/i), "h264");
    await user.click(screen.getByLabelText(/Lock on Disconnect/i));
    expect(w.posted).toContainEqual({ type: "update_options", options: { imageQuality: "best" } });
    expect(w.posted).toContainEqual({ type: "update_options", options: { customFps: 60 } });
    expect(w.posted).toContainEqual({ type: "update_options", options: { preferCodec: "h264" } });
    expect(w.posted).toContainEqual({ type: "update_options", options: { lockAfterSessionEnd: true } });

    // Toggle Show Remote Cursor OFF -> sends update_options AND hides separate cursor overlay!
    expect(screen.getByTestId("remote-cursor")).toBeTruthy();
    await user.click(screen.getByLabelText(/Show Remote Cursor/i));
    expect(w.posted).toContainEqual({ type: "update_options", options: { showRemoteCursor: false } });
    expect(screen.queryByTestId("remote-cursor")).toBeNull();

    // Toggle Block Remote Input & Privacy Mode -> host reports Privacy Mode unsupported -> reverts checkbox & shows alert
    await user.click(screen.getByLabelText(/Block Remote Input/i));
    expect(w.posted).toContainEqual({ type: "update_options", options: { blockInput: true } });
    const privacyCb = screen.getByLabelText(/Privacy Mode/i) as HTMLInputElement;
    await user.click(privacyCb);
    expect(w.posted).toContainEqual({ type: "update_options", options: { privacyMode: true } });
    act(() => {
      w.emit({
        type: "option_feedback",
        kind: "privacy_mode",
        active: false,
        message: "Privacy mode is not supported on this remote host.",
        isError: true,
      });
    });
    expect(privacyCb.checked).toBe(false);
    expect(screen.getByRole("alert").textContent).toMatch(/not supported/i);

    // Quick actions: Refresh Screen & Lock Remote Screen
    await user.click(screen.getByRole("button", { name: /Refresh Screen/i }));
    expect(w.posted).toContainEqual({ type: "refresh_video" });
    await user.click(screen.getByRole("button", { name: /Lock Remote Screen/i }));
    expect(w.posted).toContainEqual({
      type: "key_event",
      event: { press: true, controlKey: ControlKey.LockScreen, mode: 0 },
    });

    // Close button & canvas click dismiss floating overlay cleanly
    await user.click(screen.getByRole("button", { name: /Close options/i }));
    expect(screen.queryByRole("region", { name: /Session options/i })).toBeNull();
    await user.click(screen.getByRole("button", { name: /Options/i }));
    expect(screen.getByRole("region", { name: /Session options/i })).toBeTruthy();
    fireEvent.mouseDown(canvas, { button: 0, clientX: 100, clientY: 100 });
    expect(screen.queryByRole("region", { name: /Session options/i })).toBeNull();

    // Unmount & remount -> persisted Invert Wheel & Best Quality survive via localStorage!
    unmount();

    const { unmount: unmount2 } = render(
      <WebClientView
        peerId="185669937"
        onExit={vi.fn()}
        browserSupportOverride={{ supported: true, missing: [] }}
        issueSession={issueSession}
        createWorker={() => {
          const w2 = new MockWebClientWorker();
          workers.push(w2);
          return w2;
        }}
        transferCanvas={makeFakeOffscreenCanvas}
      />,
    );
    await waitFor(() => expect(workers).toHaveLength(2));
    const startMsg = workers[1]!.posted[0];
    expect(startMsg?.type).toBe("start");
    if (startMsg?.type === "start") {
      expect(startMsg.params.sessionCorrelationId).toBe(SAMPLE_SESSION.session_correlation_id);
      expect(startMsg.params.initialOptions).toMatchObject({
        imageQuality: "best",
        customFps: 60,
        preferCodec: "h264",
        showRemoteCursor: false,
        lockAfterSessionEnd: true,
        blockInput: false,
        privacyMode: false,
      });
    }
    unmount2();
  });

  it("R4-P1-07 / R4-P2-02 / R4-P3-02: Escape & outside pointerdown close popovers from toolbar focus, auto-close on disconnect/error, permission revocation & Reset Defaults clear toggles, and unsupported preferCodec normalizes to auto", async () => {
    const user = userEvent.setup();
    // Seed localStorage with an unsupported codec ("h265") before mount
    window.localStorage.setItem(
      "cinderdesk.webclient.prefs.v1",
      JSON.stringify({ preferCodec: "h265" }),
    );
    const workers: MockWebClientWorker[] = [];
    const { unmount } = render(
      <WebClientView
        peerId="185669937"
        onExit={vi.fn()}
        browserSupportOverride={{ supported: true, missing: [] }}
        issueSession={async () => SAMPLE_SESSION}
        createWorker={() => {
          const w = new MockWebClientWorker();
          workers.push(w);
          return w;
        }}
        transferCanvas={makeFakeOffscreenCanvas}
      />,
    );

    await waitFor(() => expect(workers).toHaveLength(1));
    const w = workers[0]!;
    act(() => {
      w.emit({ type: "capabilities", supportedCodecs: ["vp9", "h264"] });
      w.emit({
        type: "peer_info",
        peerInfo: {
          username: "alice",
          hostname: "studio-mac",
          platform: "Windows",
          version: "1.5.0",
          currentDisplay: 0,
          sasEnabled: true,
          privacyModeSupported: true,
          displays: [
            { index: 0, x: 0, y: 0, width: 1920, height: 1080, name: "Main", online: true, cursorEmbedded: true, scale: 1 },
          ],
        },
      });
      w.emit({ type: "phase", phase: "connected" });
    });

    const optionsBtn = screen.getByRole("button", { name: /Options/i });
    const imeTarget = screen.getByTestId("remote-input-target") as HTMLTextAreaElement;
    expect(document.activeElement).toBe(imeTarget);

    // 1. Open Options popover -> blurs IME input, Escape closes even while focus stays on toolbar button!
    await user.click(optionsBtn);
    expect(document.activeElement).not.toBe(imeTarget);
    expect(screen.getByRole("region", { name: /Session options/i })).toBeTruthy();

    // R4-P3-02: Unsupported saved "h265" normalizes select value to "auto"
    const codecSelect = screen.getByLabelText(/Preferred Video Codec/i) as HTMLSelectElement;
    expect(codecSelect.value).toBe("auto");

    // R4-P2-04: Quality buttons use truncate + px-1.5 so long localized labels never overflow
    const balancedBtn = screen.getByRole("button", { name: /^Balanced$/i });
    expect(balancedBtn.className).toContain("truncate");
    expect(balancedBtn.className).toContain("px-1.5");

    // Focus toolbar button explicitly and press Escape -> popover MUST close!
    optionsBtn.focus();
    fireEvent.keyDown(optionsBtn, { key: "Escape", code: "Escape" });
    expect(screen.queryByRole("region", { name: /Session options/i })).toBeNull();

    // 2. Outside pointerdown closes open popover
    await user.click(optionsBtn);
    expect(screen.getByRole("region", { name: /Session options/i })).toBeTruthy();
    fireEvent.pointerDown(screen.getByRole("button", { name: /Back to Console/i }));
    expect(screen.queryByRole("region", { name: /Session options/i })).toBeNull();

    // 3. R4-P2-02: Host PermissionInfo revoking blockInput/privacyMode resets local toggles;
    //    Reset Defaults while connected sends blockInput=false & privacyMode=false when active!
    await user.click(optionsBtn);
    const blockCb = screen.getByLabelText(/Block Remote Input/i) as HTMLInputElement;
    const privacyCb = screen.getByLabelText(/Privacy Mode/i) as HTMLInputElement;
    await user.click(blockCb);
    await user.click(privacyCb);
    expect(blockCb.checked).toBe(true);
    expect(privacyCb.checked).toBe(true);

    // Clicking Reset Defaults disables both active host toggles and posts false to worker
    w.posted.length = 0;
    await user.click(screen.getByRole("button", { name: /Reset Defaults/i }));
    expect(blockCb.checked).toBe(false);
    expect(privacyCb.checked).toBe(false);
    expect(w.posted).toContainEqual({
      type: "update_options",
      options: expect.objectContaining({
        blockInput: false,
        privacyMode: false,
      }),
    });

    // Re-enable both, then simulate host revoking both permissions mid-session -> toggles MUST reset to false
    await user.click(blockCb);
    await user.click(privacyCb);
    expect(blockCb.checked).toBe(true);
    expect(privacyCb.checked).toBe(true);
    act(() => {
      w.emit({
        type: "permissions",
        permissions: { keyboard: true, clipboard: true, blockInput: false, privacyMode: false },
      });
    });
    expect(blockCb.checked).toBe(false);
    expect(privacyCb.checked).toBe(false);
    expect(blockCb.disabled).toBe(true);
    expect(privacyCb.disabled).toBe(true);

    // 4. R4-P1-07: Popover auto-closes when session transitions to disconnected/error so z-20 modal is never covered
    expect(screen.getByRole("region", { name: /Session options/i })).toBeTruthy();
    act(() => {
      w.emit({ type: "disconnected", reason: "Host closed connection" });
    });
    expect(screen.queryByRole("region", { name: /Session options/i })).toBeNull();
    expect(screen.getByText(/Host closed connection/i)).toBeTruthy();

    // Reconnect -> open Clipboard popover -> error auto-closes it too
    await user.click(screen.getByRole("button", { name: /Reconnect/i }));
    await waitFor(() => expect(workers).toHaveLength(2));
    const w2 = workers[1]!;
    await user.click(screen.getByRole("button", { name: /Clipboard/i }));
    expect(screen.getByRole("region", { name: /Clipboard synchronization/i })).toBeTruthy();
    act(() => {
      w2.emit({ type: "error", message: "Relay connection lost" });
    });
    expect(screen.queryByRole("region", { name: /Clipboard synchronization/i })).toBeNull();
    expect(screen.getByRole("alert").textContent).toContain("Relay connection lost");

    unmount();
  });

  it("v1.1.0: Keyboard Map/Legacy toggle, encrypted remember/forget password (only saved after auth succeeds), and live WebRTC/Relay transport badge + Quality Monitor", async () => {
    const user = userEvent.setup();
    const worker = new MockWebClientWorker();
    const issueSession = vi.fn(async () => ({
      ...SAMPLE_SESSION,
      webrtc_enabled: true,
      ice_servers: [{ urls: "stun:cudev.ztoy.me:21116" }],
      has_saved_password: false,
      saved_password: null,
    }));
    const saveCredential = vi.fn(async () => ({ saved: true }));
    const deleteCredential = vi.fn(async () => ({ deleted: true }));

    const { unmount } = render(
      <WebClientView
        peerId="185669937"
        onExit={vi.fn()}
        browserSupportOverride={{ supported: true, missing: [] }}
        issueSession={issueSession}
        saveCredential={saveCredential}
        deleteCredential={deleteCredential}
        createWorker={() => worker}
        transferCanvas={makeFakeOffscreenCanvas}
      />,
    );

    await waitFor(() => {
      expect(worker.posted[0]?.type).toBe("start");
    });

    // 1. Submit WRONG password with Remember checked -> password_error MUST NOT save credential!
    act(() => {
      worker.emit({ type: "phase", phase: "awaiting_password" });
    });
    const pwInput = screen.getByLabelText(/Connection Password/i);
    await user.type(pwInput, "wrong-pw");
    await user.click(screen.getByRole("button", { name: /^Connect$/i }));
    act(() => {
      worker.emit({ type: "password_error", message: "Wrong Password" });
    });
    expect(saveCredential).not.toHaveBeenCalled();

    // 2. Submit CORRECT password with Remember checked -> peer_info triggers saveCredential!
    await user.type(pwInput, "good-fixed-pw");
    await user.click(screen.getByRole("button", { name: /^Connect$/i }));
    act(() => {
      worker.emit({
        type: "transport",
        transport: "webrtc",
        iceCandidateType: "srflx",
      });
      worker.emit({
        type: "peer_info",
        peerInfo: {
          username: "alice",
          hostname: "studio-mac",
          platform: "macOS",
          version: "1.5.3",
          currentDisplay: 0,
          sasEnabled: false,
          displays: [
            {
              index: 0,
              x: 0,
              y: 0,
              width: 1920,
              height: 1080,
              name: "Built-in",
              online: true,
              cursorEmbedded: true,
              scale: 1,
            },
          ],
        },
      });
      worker.emit({ type: "phase", phase: "connected" });
      worker.emit({
        type: "telemetry",
        telemetry: {
          codec: "vp9",
          width: 1920,
          height: 1080,
          fps: 60,
          rttMs: 14,
          kbps: 2450,
          decodeQueueSize: 0,
          signalingKxVersion: 1,
          peerKxVersion: 0,
          hostVersion: "1.5.3",
          transport: "webrtc",
          iceCandidateType: "srflx",
        },
      });
    });

    await waitFor(() => {
      expect(saveCredential).toHaveBeenCalledWith("185669937", "good-fixed-pw");
    });

    // 3. Always-visible Transport Badge shows WebRTC P2P + live RTT & opens Quality Monitor popover
    const badge = screen.getByTestId("webclient-telemetry");
    expect(badge.textContent).toContain("WebRTC P2P");
    expect(badge.textContent).toContain("14 ms");
    await user.click(badge);
    const monitor = screen.getByTestId("webclient-quality-monitor");
    expect(monitor.textContent).toContain("STUN P2P (srflx)");
    expect(monitor.textContent).toContain("60 fps");
    expect(monitor.textContent).toContain("2450 kbps");

    // 4. Options popover: switch Keyboard Mode from Map -> Legacy & Forget Saved Password
    await user.click(screen.getByRole("button", { name: /Options/i }));
    await user.click(screen.getByRole("button", { name: /Legacy \(Local IME\)/i }));
    await user.click(screen.getByRole("button", { name: /Forget saved password/i }));
    await waitFor(() => {
      expect(deleteCredential).toHaveBeenCalledWith("185669937");
    });

    // Close Options -> Tab key now sends Legacy ControlKey (mode=0) instead of Map (mode=1)
    await user.click(screen.getByRole("button", { name: /Close options/i }));
    const imeTarget = screen.getByTestId("remote-input-target");
    imeTarget.focus();
    const beforeLegacyTab = worker.posted.length;
    fireEvent.keyDown(imeTarget, { key: "Tab", code: "Tab" });
    expect(worker.posted.slice(beforeLegacyTab)).toEqual([
      {
        type: "key_event",
        event: { down: true, controlKey: ControlKey.Tab, modifiers: [], mode: 0 },
      },
    ]);

    unmount();
  });
});
