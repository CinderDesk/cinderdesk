import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import {
  cleanup,
  fireEvent,
  render,
  screen,
  waitFor,
} from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import UserSearchSelect from "../../src/components/UserSearchSelect";
import {
  type AdminSettingsResponse,
  type ConnectionAuditItem,
  adminApi,
} from "../../src/lib/api";
import { type AdminUser, useAuthStore } from "../../src/store/auth";
import AuditsView from "../../src/views/AuditsView";
import SettingsView from "../../src/views/SettingsView";
import UsersView from "../../src/views/UsersView";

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

function makeSettings(
  overrides: Partial<AdminSettingsResponse> = {},
): AdminSettingsResponse {
  return {
    "admission.policy_mode": "open",
    "admission.default_device_status": "approved",
    "audit.retention_days": 90,
    "auth.password_policy": {
      min_length: 10,
      max_length: 128,
      min_char_classes: 2,
      forbid_username: true,
      reject_common_passwords: true,
    },
    "stun.mode": "builtin",
    "stun.ice_servers": [],
    ...overrides,
  };
}

function makeDeferred<T>() {
  let resolve!: (value: T) => void;
  let reject!: (reason?: unknown) => void;
  const promise = new Promise<T>((res, rej) => {
    resolve = res;
    reject = rej;
  });
  return { promise, resolve, reject };
}

function renderWithQuery(ui: React.ReactElement) {
  const client = new QueryClient({
    defaultOptions: {
      queries: {
        retry: false,
        gcTime: 0,
      },
      mutations: {
        retry: false,
      },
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
});

afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
});

describe("M06 real DOM component mount tests", () => {
  it("SettingsView keeps saved values across delayed getSettings refetch and preserves first edit on second PATCH (N03)", async () => {
    const initial = makeSettings({
      "audit.retention_days": 90,
      "admission.policy_mode": "open",
    });
    const afterFirstSave = makeSettings({
      "audit.retention_days": 180,
      "admission.policy_mode": "open",
    });
    const afterSecondSave = makeSettings({
      "audit.retention_days": 180,
      "admission.policy_mode": "strict_acl",
    });

    const delayedRefetch = makeDeferred<AdminSettingsResponse>();
    let getSettingsCalls = 0;

    vi.spyOn(adminApi, "listOidcProviders").mockResolvedValue({ providers: [] });
    vi.spyOn(adminApi, "getSettings").mockImplementation(() => {
      getSettingsCalls += 1;
      if (getSettingsCalls === 1) {
        return Promise.resolve(initial);
      }
      return delayedRefetch.promise;
    });
    const patchSpy = vi
      .spyOn(adminApi, "patchSettings")
      .mockResolvedValueOnce(afterFirstSave)
      .mockResolvedValueOnce(afterSecondSave);

    renderWithQuery(<SettingsView />);

    const retentionInput = (await screen.findByLabelText(
      /Retention Days/i,
    )) as HTMLInputElement;
    expect(retentionInput.value).toBe("90");

    fireEvent.change(retentionInput, { target: { value: "180" } });
    expect(retentionInput.value).toBe("180");

    fireEvent.click(
      screen.getByRole("button", { name: /Save System Settings/i }),
    );

    await waitFor(() => {
      expect(patchSpy).toHaveBeenCalledTimes(1);
    });
    expect(patchSpy).toHaveBeenNthCalledWith(1, {
      "audit.retention_days": 180,
    });

    // While the invalidated getSettings refetch is STILL pending, the saved
    // retention value must NOT revert or flash back to 90.
    await waitFor(() => {
      expect(getSettingsCalls).toBeGreaterThanOrEqual(2);
    });
    expect(retentionInput.value).toBe("180");

    // Perform a second edit on Policy Mode before the delayed refetch resolves.
    const policySelect = screen.getByLabelText(
      /Policy Mode/i,
    ) as HTMLSelectElement;
    fireEvent.change(policySelect, { target: { value: "strict_acl" } });
    fireEvent.click(
      screen.getByRole("button", { name: /Save System Settings/i }),
    );

    await waitFor(() => {
      expect(patchSpy).toHaveBeenCalledTimes(2);
    });
    expect(patchSpy).toHaveBeenNthCalledWith(2, {
      "admission.policy_mode": "strict_acl",
    });
    expect(retentionInput.value).toBe("180");
    expect(policySelect.value).toBe("strict_acl");

    delayedRefetch.resolve(afterSecondSave);
    await waitFor(() => {
      expect(retentionInput.value).toBe("180");
      expect(policySelect.value).toBe("strict_acl");
    });
  });

  it("UsersView preserves saved password policy across delayed getSettings refetch and consecutive saves (N03)", async () => {
    const initial = makeSettings({
      "auth.password_policy": {
        min_length: 10,
        max_length: 128,
        min_char_classes: 2,
        forbid_username: true,
        reject_common_passwords: true,
      },
    });
    const afterFirstSave = makeSettings({
      "auth.password_policy": {
        min_length: 16,
        max_length: 128,
        min_char_classes: 2,
        forbid_username: true,
        reject_common_passwords: true,
      },
    });
    const afterSecondSave = makeSettings({
      "auth.password_policy": {
        min_length: 16,
        max_length: 128,
        min_char_classes: 3,
        forbid_username: true,
        reject_common_passwords: true,
      },
    });

    const delayedRefetch = makeDeferred<AdminSettingsResponse>();
    let getSettingsCalls = 0;

    vi.spyOn(adminApi, "listOidcProviders").mockResolvedValue({ providers: [] });
    vi.spyOn(adminApi, "listUsers").mockResolvedValue({
      data: [ADMIN_USER],
      total: 1,
    });
    vi.spyOn(adminApi, "getSettings").mockImplementation(() => {
      getSettingsCalls += 1;
      if (getSettingsCalls === 1) {
        return Promise.resolve(initial);
      }
      return delayedRefetch.promise;
    });
    const patchSpy = vi
      .spyOn(adminApi, "patchSettings")
      .mockResolvedValueOnce(afterFirstSave)
      .mockResolvedValueOnce(afterSecondSave);

    renderWithQuery(<UsersView />);

    const minLengthInput = (await screen.findByLabelText(
      /Minimum Length/i,
    )) as HTMLInputElement;
    expect(minLengthInput.value).toBe("10");

    fireEvent.change(minLengthInput, { target: { value: "16" } });
    fireEvent.click(screen.getByRole("button", { name: /^Save Policy$/i }));

    await waitFor(() => {
      expect(patchSpy).toHaveBeenCalledTimes(1);
    });
    expect(patchSpy).toHaveBeenNthCalledWith(1, {
      "auth.password_policy": {
        min_length: 16,
        max_length: 128,
        min_char_classes: 2,
        forbid_username: true,
        reject_common_passwords: true,
      },
    });

    // Delayed refetch is still pending; input must remain 16 and not revert to 10.
    await waitFor(() => {
      expect(getSettingsCalls).toBeGreaterThanOrEqual(2);
    });
    expect(minLengthInput.value).toBe("16");

    // Second edit changes character classes; first saved min_length=16 must be preserved.
    const minClassesSelect = screen.getByLabelText(
      /Minimum Character Classes/i,
    ) as HTMLSelectElement;
    fireEvent.change(minClassesSelect, { target: { value: "3" } });
    fireEvent.click(screen.getByRole("button", { name: /^Save Policy$/i }));

    await waitFor(() => {
      expect(patchSpy).toHaveBeenCalledTimes(2);
    });
    expect(patchSpy).toHaveBeenNthCalledWith(2, {
      "auth.password_policy": {
        min_length: 16,
        max_length: 128,
        min_char_classes: 3,
        forbid_username: true,
        reject_common_passwords: true,
      },
    });
    expect(minLengthInput.value).toBe("16");
    expect(minClassesSelect.value).toBe("3");

    delayedRefetch.resolve(afterSecondSave);
  });

  it("AuditsView renders exact-target Peer ID placeholder and confirmed-only Direct P2P Rate semantics", async () => {
    const unconfirmedAudit: ConnectionAuditItem = {
      id: "101",
      conn_id: "5001",
      session_id: "sess-unconfirmed-1",
      source: "client_report",
      conn_type: 0,
      action: "new",
      source_peer_id: "999888777",
      source_name: "viewer-1",
      source_ip: "198.51.100.10",
      target_peer_id: "123456789",
      relay_mode: "unknown",
      observed_signaling: "punch_hole_attempt",
      bytes_tx: null,
      bytes_rx: null,
      opened_at: "2026-04-01T10:00:00Z",
      closed_at: null,
      duration_ms: null,
    };

    const queryConnSpy = vi.spyOn(adminApi, "queryConnAudits").mockResolvedValue({
      data: [unconfirmedAudit],
      total: 1,
      next_cursor: null,
    });

    const firstRender = renderWithQuery(<AuditsView />);

    const searchInput = await screen.findByPlaceholderText(
      "Filter by exact target Peer ID...",
    );
    expect(searchInput).toBeTruthy();

    await waitFor(() => {
      expect(
        screen.getByText(/Unconfirmed \(no confirmed transport samples\)/i),
      ).toBeTruthy();
    });
    expect(screen.getByText("N/A")).toBeTruthy();
    expect(screen.queryByText("(confirmed only)")).toBeNull();

    firstRender.unmount();

    // Now verify confirmed direct + relay sessions render "(confirmed only)" and 50%.
    const confirmedAudits: ConnectionAuditItem[] = [
      {
        id: "201",
        conn_id: "6001",
        session_id: "sess-direct-1",
        source: "client_report",
        conn_type: 0,
        action: "new",
        source_peer_id: "999888777",
        source_name: "viewer-1",
        source_ip: "198.51.100.11",
        target_peer_id: "111222333",
        relay_mode: "p2p",
        observed_signaling: null,
        bytes_tx: 4096,
        bytes_rx: 8192,
        opened_at: "2026-04-01T11:00:00Z",
        closed_at: "2026-04-01T11:02:00Z",
        duration_ms: 120000,
      },
      {
        id: "202",
        conn_id: "6002",
        session_id: "sess-relay-1",
        source: "client_report",
        conn_type: 0,
        action: "new",
        source_peer_id: "999888777",
        source_name: "viewer-1",
        source_ip: "198.51.100.12",
        target_peer_id: "444555666",
        relay_mode: "relay",
        observed_signaling: null,
        bytes_tx: 4096,
        bytes_rx: 8192,
        opened_at: "2026-04-01T11:05:00Z",
        closed_at: "2026-04-01T11:07:00Z",
        duration_ms: 120000,
      },
    ];
    queryConnSpy.mockResolvedValue({
      data: confirmedAudits,
      total: confirmedAudits.length,
      next_cursor: null,
    });

    renderWithQuery(<AuditsView />);

    await waitFor(() => {
      expect(screen.getByText("(confirmed only)")).toBeTruthy();
    });
    expect(screen.getByText("50%")).toBeTruthy();
    expect(screen.getByText("1 direct / 1 relay")).toBeTruthy();

    // Wave 3 (P1-23): Security Events tab renders metadata_json & session_correlation_id
    vi.spyOn(adminApi, "querySecurityAudits").mockResolvedValue({
      data: [
        {
          id: "sec-1",
          event_type: "webclient.session.issued",
          actor_user_id: ADMIN_USER.id,
          actor_username: ADMIN_USER.username,
          actor_display: ADMIN_USER.username,
          actor_ip: "203.0.113.9",
          target_type: "device",
          target_id: "123456789",
          metadata_json: {
            session_correlation_id: "01950000-0000-7000-8000-00000000abcd",
          },
          created_at: "2026-04-01T12:00:00Z",
        },
      ],
      total: 1,
      next_cursor: null,
    });
    fireEvent.click(screen.getByRole("button", { name: /Security Events/i }));
    await waitFor(() => {
      expect(
        screen.getByText(/corr:01950000-0000-7000-8000-00000000abcd/i),
      ).toBeTruthy();
    });
  });

  it("UserSearchSelect clamps page back to 1 when total users shrinks on page 2", async () => {
    const makeUsers = (prefix: string, count: number): AdminUser[] =>
      Array.from({ length: count }, (_, idx) => ({
        ...ADMIN_USER,
        id: `${prefix}-${idx + 1}`,
        username: `${prefix}_user_${idx + 1}`,
        display_name: `User ${prefix} ${idx + 1}`,
        role: "user",
      }));

    let shrunk = false;
    const listUsersSpy = vi
      .spyOn(adminApi, "listUsers")
      .mockImplementation((_search, page = 1) => {
        if (!shrunk && page === 1) {
          return Promise.resolve({
            data: makeUsers("p1", 50),
            total: 100,
          });
        }
        // When user clicks Next to page 2, dataset has shrunk to 10 total users.
        shrunk = true;
        if (page === 2) {
          return Promise.resolve({
            data: [],
            total: 10,
          });
        }
        return Promise.resolve({
          data: makeUsers("shrunk", 10),
          total: 10,
        });
      });

    renderWithQuery(<UserSearchSelect value="" onChange={() => {}} />);

    // Initial load: total=100, page size=50 -> displays "1/2".
    await waitFor(() => {
      expect(screen.getByText("1/2")).toBeTruthy();
    });

    fireEvent.click(screen.getByRole("button", { name: "Next user page" }));

    // After page 2 returns total=10, effect clamps page back to 1 and fetches page 1.
    await waitFor(() => {
      expect(listUsersSpy).toHaveBeenCalledWith(undefined, 2, 50);
    });
    await waitFor(() => {
      expect(
        screen.getByRole("option", { name: "@shrunk_user_1 — User shrunk 1" }),
      ).toBeTruthy();
    });
    // Pagination controls disappear once total <= 50 (single page 1/1).
    expect(screen.queryByText("2/1")).toBeNull();
    expect(screen.queryByRole("button", { name: "Next user page" })).toBeNull();
  });
});
