import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import {
  cleanup,
  fireEvent,
  render,
  screen,
  waitFor,
} from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import {
  type AdminDevice,
  type AdminSettingsResponse,
  type OverviewResponse,
  type SetupInfoResponse,
  adminApi,
} from "../../src/lib/api";
import type { ConnectionSessionRecord } from "../../src/lib/connectionSessions";
import {
  classifyDevicePlatform,
  computeHourlySessionBuckets,
  computeOnlineRatePct,
  computePlatformBreakdown,
  formatUptime,
  selectQuickConnectDevices,
} from "../../src/lib/overviewMetrics";
import { type AdminUser, useAuthStore } from "../../src/store/auth";
import { useFleetUiStore } from "../../src/store/fleetUi";
import { usePresenceStore } from "../../src/store/presence";
import OverviewView from "../../src/views/OverviewView";

const ADMIN_USER: AdminUser = {
  id: "u-admin-1",
  username: "admin",
  display_name: "Administrator",
  email: "admin@example.com",
  role: "admin",
  is_active: true,
  totp_enabled: false,
  must_change_password: false,
  has_password: true,
  password_changed_at: "2026-01-01T00:00:00Z",
  note: null,
  last_login_at: "2026-01-01T00:00:00Z",
  created_at: "2026-01-01T00:00:00Z",
};

const REGULAR_USER: AdminUser = {
  ...ADMIN_USER,
  id: "u-regular-1",
  username: "alice",
  display_name: "Alice",
  email: "alice@example.com",
  role: "user",
};

function makeDevice(overrides: Partial<AdminDevice> = {}): AdminDevice {
  return {
    id: "dev-1",
    peer_id: "100200300",
    binding_version: 3,
    alias: "Office Mac",
    hostname: "office-mac",
    os_username: "alice",
    platform: "macOS",
    os: "macOS 15.2",
    cpu: "Apple M3",
    memory: "16 GB",
    client_version: "1.3.7",
    last_ip: "198.51.100.10",
    http_last_ip: "198.51.100.10",
    status: "approved",
    owner_user_id: null,
    owner_username: null,
    device_group_id: null,
    device_group_name: null,
    note: null,
    last_seen_at: "2026-12-07T00:00:00Z",
    http_last_seen_at: "2026-12-07T00:00:00Z",
    created_at: "2026-12-01T00:00:00Z",
    updated_at: "2026-12-07T00:00:00Z",
    ...overrides,
  };
}

function makeOverview(
  overrides: Partial<OverviewResponse> = {},
): OverviewResponse {
  return {
    devices: { total: 4, approved: 2, pending: 1, blocked: 1 },
    online_devices: 2,
    active_sessions: 1,
    active_relay_bytes_tx: 2048,
    active_relay_bytes_rx: 4096,
    users_total: 5,
    boot_id: "0194abcdef-1234-7000-8000-000000000001",
    snapshot_seq: 42,
    server_version: "1.1.1",
    uptime_secs: 90_061,
    storage_engine: "sqlite",
    ...overrides,
  };
}

function makeSetup(
  overrides: Partial<SetupInfoResponse> = {},
): SetupInfoResponse {
  return {
    public_host: "rd.example.com",
    public_key: "PUBKEY_TEST_123456",
    nat_port: 21115,
    rendezvous_port: 21116,
    relay_port: 21117,
    api_port: 21114,
    relay_servers: ["rd.example.com:21117"],
    always_use_relay: false,
    stun_mode: "builtin",
    stun_servers: ["stun:rd.example.com:21116"],
    ...overrides,
  };
}

function makeSettings(
  overrides: Partial<AdminSettingsResponse> = {},
): AdminSettingsResponse {
  return {
    "admission.policy_mode": "authenticated_only",
    "admission.default_device_status": "pending",
    "audit.retention_days": 90,
    "auth.password_policy": {
      min_length: 12,
      max_length: 128,
      min_char_classes: 3,
      forbid_username: true,
      reject_common_passwords: true,
    },
    "stun.mode": "builtin",
    "stun.ice_servers": [],
    ...overrides,
  };
}

function renderWithQuery(ui: React.ReactElement) {
  const client = new QueryClient({
    defaultOptions: {
      queries: { retry: false, gcTime: 0 },
      mutations: { retry: false },
    },
  });
  return {
    client,
    ...render(
      <QueryClientProvider client={client}>{ui}</QueryClientProvider>,
    ),
  };
}

beforeEach(() => {
  useAuthStore.setState({
    accessToken: "test-token",
    user: ADMIN_USER,
    bootstrapped: true,
  });
  useFleetUiStore.getState().reset();
  usePresenceStore.setState({
    bootId: "boot-1",
    byPeerId: {
      "100200300": {
        peer_id: "100200300",
        online: true,
        last_ip: "198.51.100.10",
        observed_at: "2026-12-07T00:00:00Z",
      },
    },
    revision: 1,
    lastSeq: 1,
    freshness: "live",
    buffering: false,
    buffer: [],
    bufferOverflowed: false,
    onlineCount: 1,
  });
});

afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
});

describe("overviewMetrics pure helpers", () => {
  it("formats uptime across seconds, minutes, hours, days, and invalid inputs", () => {
    expect(formatUptime(null)).toBe("—");
    expect(formatUptime(undefined)).toBe("—");
    expect(formatUptime(-10)).toBe("—");
    expect(formatUptime(0)).toBe("0s");
    expect(formatUptime(42)).toBe("42s");
    expect(formatUptime(125)).toBe("2m");
    expect(formatUptime(3600)).toBe("1h");
    expect(formatUptime(3660)).toBe("1h 1m");
    expect(formatUptime(86400)).toBe("1d");
    expect(formatUptime(90061)).toBe("1d 1h");
  });

  it("computes clamped online rate percentage", () => {
    expect(computeOnlineRatePct(0, 0)).toBeNull();
    expect(computeOnlineRatePct(3, 4)).toBe(75);
    expect(computeOnlineRatePct(10, 4)).toBe(100);
    expect(computeOnlineRatePct(-1, 4)).toBe(0);
  });

  it("classifies and aggregates device platforms cleanly", () => {
    expect(classifyDevicePlatform("Windows", "Windows 11")).toBe("windows");
    expect(classifyDevicePlatform("Darwin", "macOS 15")).toBe("macos");
    expect(classifyDevicePlatform("Linux", "Ubuntu 24.04")).toBe("linux");
    expect(classifyDevicePlatform("Android", "Android 15")).toBe("android");
    expect(classifyDevicePlatform("iOS", "iPadOS 18")).toBe("ios");
    expect(classifyDevicePlatform(null, null)).toBe("other");

    const breakdown = computePlatformBreakdown([
      makeDevice({ id: "1", peer_id: "1", platform: "Windows", os: "Win11" }),
      makeDevice({ id: "2", peer_id: "2", platform: "Windows", os: "Win10" }),
      makeDevice({ id: "3", peer_id: "3", platform: "Linux", os: "Debian" }),
      makeDevice({ id: "4", peer_id: "4", platform: "macOS", os: "Sonoma" }),
    ]);
    expect(breakdown).toEqual([
      { category: "windows", count: 2, pct: 50 },
      { category: "macos", count: 1, pct: 25 },
      { category: "linux", count: 1, pct: 25 },
    ]);
  });

  it("buckets 24h connection sessions by transport and excludes unattributed relay fragments", () => {
    const now = Date.parse("2026-12-07T12:30:00Z");
    const makeSess = (
      id: string,
      openedAt: string,
      transportMode: ConnectionSessionRecord["transportMode"],
      status: ConnectionSessionRecord["status"] = "closed",
      recordOrigin: ConnectionSessionRecord["recordOrigin"] = "client_session",
    ): ConnectionSessionRecord => ({
      id,
      connId: null,
      sessionId: id,
      recordOrigin,
      status,
      sessionKind: "desktop",
      transportMode,
      observedSignaling: null,
      transportDetail: "",
      openedAt,
      closedAt: openedAt,
      durationMs: 1000,
      sourcePeerId: "111",
      sourceHostname: null,
      sourceIp: "1.2.3.4",
      sourceName: null,
      actorDisplay: "admin",
      targetPeerId: "222",
      targetHostname: null,
      targetPlatform: null,
      bytesTx: 0,
      bytesRx: 0,
      failureReason: null,
      signalingSteps: [],
      probeRelays: [],
      rawEvents: [],
    });

    const buckets = computeHourlySessionBuckets(
      [
        makeSess("s1", "2026-12-07T12:05:00Z", "webrtc", "closed"),
        makeSess("s2", "2026-12-07T12:10:00Z", "relay", "closed"),
        makeSess("s3", "2026-12-07T12:15:00Z", "unknown", "failed"),
        makeSess("s4", "2026-12-07T12:20:00Z", "relay", "closed", "unattributed_relay"),
        makeSess("s-old", "2026-12-05T00:00:00Z", "p2p", "closed"),
      ],
      now,
      24,
    );
    expect(buckets).toHaveLength(24);
    const latest = buckets[23]!;
    expect(latest.total).toBe(3);
    expect(latest.direct).toBe(1);
    expect(latest.relay).toBe(1);
    expect(latest.failed).toBe(1);
  });

  it("selects online quick-connect devices prioritizing approved and most recent", () => {
    const devices = [
      makeDevice({ id: "1", peer_id: "100", status: "pending" }),
      makeDevice({ id: "2", peer_id: "200", status: "approved" }),
      makeDevice({ id: "3", peer_id: "300", status: "approved" }),
      makeDevice({ id: "4", peer_id: "400", status: "approved" }),
    ];
    const selected = selectQuickConnectDevices(
      devices,
      {
        "100": { peer_id: "100", online: true, last_ip: "10.0.0.1", observed_at: "2026-12-07T12:00:00Z" },
        "200": { peer_id: "200", online: true, last_ip: "10.0.0.2", observed_at: "2026-12-07T10:00:00Z" },
        "300": { peer_id: "300", online: true, last_ip: "10.0.0.3", observed_at: "2026-12-07T11:00:00Z" },
        "400": { peer_id: "400", online: false, last_ip: "10.0.0.4", observed_at: "2026-12-07T12:00:00Z" },
      },
      "live",
      6,
    );
    expect(selected.map((s) => s.device.peer_id)).toEqual(["300", "200", "100"]);
    expect(selected[0]!.canConnectBrowser).toBe(true);
    expect(selected[2]!.canConnectBrowser).toBe(false);
  });
});

describe("OverviewView component", () => {
  it("renders full admin Overview with KPIs, pending approval CAS action, activity tabs, and governance posture", async () => {
    const approvedDev = makeDevice({
      id: "dev-approved",
      peer_id: "100200300",
      alias: "Studio Mac",
      platform: "macOS",
      status: "approved",
    });
    const pendingDev = makeDevice({
      id: "dev-pending",
      peer_id: "999888777",
      binding_version: 7,
      alias: "New Laptop",
      platform: "Windows",
      os: "Windows 11",
      status: "pending",
    });

    vi.spyOn(adminApi, "overview").mockResolvedValue(makeOverview());
    vi.spyOn(adminApi, "setup").mockResolvedValue(makeSetup());
    vi.spyOn(adminApi, "listDevices").mockImplementation(async (params) => {
      if (params?.status === "pending") {
        return { total: 1, data: [pendingDev] };
      }
      return { total: 4, data: [approvedDev, pendingDev] };
    });
    vi.spyOn(adminApi, "listSessions").mockResolvedValue({
      total: 1,
      data: [
        {
          session_id: "sess-1",
          attempt_id: "att-1",
          relay_uuid: "relay-1",
          source_peer_id: "555666777",
          source_ip: "203.0.113.5",
          target_peer_id: "100200300",
          started_at: new Date().toISOString(),
          bytes_tx: 4096,
          bytes_rx: 8192,
          can_kick: true,
        },
      ],
    });
    vi.spyOn(adminApi, "queryConnAudits").mockResolvedValue({
      total: 1,
      next_cursor: null,
      data: [
        {
          id: "ca-1",
          conn_id: "1",
          session_id: "s-1",
          source: "client_report",
          conn_type: 0,
          action: "close",
          source_peer_id: "555666777",
          source_name: "ops-workstation",
          source_ip: "203.0.113.5",
          target_peer_id: "100200300",
          target_hostname: "Studio Mac",
          relay_mode: "p2p",
          bytes_tx: 0,
          bytes_rx: 0,
          opened_at: new Date().toISOString(),
          closed_at: new Date().toISOString(),
          duration_ms: 15_000,
        },
      ],
    });
    vi.spyOn(adminApi, "listSecurityAudits").mockResolvedValue({
      total: 1,
      next_cursor: null,
      data: [
        {
          id: "sec-1",
          event_type: "admin.login",
          actor_user_id: "u-admin-1",
          actor_username: "admin",
          actor_ip: "198.51.100.1",
          target_type: null,
          target_id: null,
          created_at: new Date().toISOString(),
        },
      ],
    });
    vi.spyOn(adminApi, "getSettings").mockResolvedValue(makeSettings());
    const updateSpy = vi
      .spyOn(adminApi, "updateDevice")
      .mockResolvedValue({ ...pendingDev, status: "approved" });

    const navigate = vi.fn();
    const onSelectDevice = vi.fn();
    const onConnectBrowser = vi.fn();

    renderWithQuery(
      <OverviewView
        navigate={navigate}
        onSelectDevice={onSelectDevice}
        onConnectBrowser={onConnectBrowser}
      />,
    );

    expect(await screen.findByText("v1.1.1")).toBeTruthy();
    expect(await screen.findByText(/1 device\(s\) waiting for admission approval/i)).toBeTruthy();
    expect(await screen.findByText("New Laptop")).toBeTruthy();
    expect(await screen.findByText("Studio Mac")).toBeTruthy();
    expect(await screen.findByText("sqlite")).toBeTruthy();
    expect(await screen.findByText("90 days")).toBeTruthy();

    // Switch to Security Events tab
    fireEvent.click(screen.getByRole("tab", { name: /Security Events/i }));
    expect(await screen.findByText("admin.login")).toBeTruthy();

    // Inline pending approval sends CAS binding guard
    fireEvent.click(screen.getByRole("button", { name: /^Approve$/i }));
    await waitFor(() => {
      expect(updateSpy).toHaveBeenCalledWith("999888777", {
        status: "approved",
        expected_device_id: "dev-pending",
        expected_binding_version: 7,
      });
    });

    // Clicking "Review pending" sets fleet filter and navigates to /devices
    fireEvent.click(screen.getAllByRole("button", { name: /Review pending/i })[0]!);
    expect(useFleetUiStore.getState().statusFilter).toBe("pending");
    expect(navigate).toHaveBeenCalledWith("/devices");
  });

  it("renders regular user Overview without calling operator/admin endpoints", async () => {
    useAuthStore.setState({
      accessToken: "user-token",
      user: REGULAR_USER,
      bootstrapped: true,
    });

    const approvedDev = makeDevice({
      id: "dev-u1",
      peer_id: "100200300",
      alias: "Alice Desk",
      status: "approved",
    });

    vi.spyOn(adminApi, "overview").mockResolvedValue(
      makeOverview({
        devices: { total: 1, approved: 1, pending: 0, blocked: 0 },
        online_devices: 1,
        active_sessions: 0,
        users_total: null,
        storage_engine: null,
      }),
    );
    vi.spyOn(adminApi, "setup").mockResolvedValue(makeSetup());
    vi.spyOn(adminApi, "listDevices").mockResolvedValue({
      total: 1,
      data: [approvedDev],
    });
    vi.spyOn(adminApi, "personalAb").mockResolvedValue({
      guid: "ab-personal",
      total: 3,
      current: 1,
      pageSize: 5,
      peers: [],
      tags: [],
    });
    vi.spyOn(adminApi, "listSharedAbs").mockResolvedValue({
      total: 1,
      data: [
        {
          guid: "ab-shared-1",
          name: "Engineering",
          owner_user_id: "u-admin-1",
          owner_username: "admin",
          note: null,
          rule: 1,
          is_owner: false,
          can_manage_rules: false,
          peer_count: 4,
          created_at: "2026-01-01T00:00:00Z",
          updated_at: "2026-01-01T00:00:00Z",
        },
      ],
    });

    const sessionsSpy = vi.spyOn(adminApi, "listSessions");
    const auditsSpy = vi.spyOn(adminApi, "queryConnAudits");
    const secSpy = vi.spyOn(adminApi, "listSecurityAudits");
    const settingsSpy = vi.spyOn(adminApi, "getSettings");

    const navigate = vi.fn();
    const onSelectDevice = vi.fn();
    const onConnectBrowser = vi.fn();

    renderWithQuery(
      <OverviewView
        navigate={navigate}
        onSelectDevice={onSelectDevice}
        onConnectBrowser={onConnectBrowser}
      />,
    );

    expect(await screen.findByText("Alice Desk")).toBeTruthy();
    expect(await screen.findByText("Engineering (4)")).toBeTruthy();
    expect(await screen.findByText("7")).toBeTruthy(); // 3 personal + 4 shared peers

    // One-click Connect launches browser session
    fireEvent.click(
      screen.getByRole("button", { name: /Connect in Browser to 100200300/i }),
    );
    expect(onConnectBrowser).toHaveBeenCalledWith("100200300");

    // Zero operator/admin endpoints called
    expect(sessionsSpy).not.toHaveBeenCalled();
    expect(auditsSpy).not.toHaveBeenCalled();
    expect(secSpy).not.toHaveBeenCalled();
    expect(settingsSpy).not.toHaveBeenCalled();
  });
});
