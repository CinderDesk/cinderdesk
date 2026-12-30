import {
  type RefObject,
  useCallback,
  useEffect,
  useLayoutEffect,
  useMemo,
  useRef,
  useState,
} from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useVirtualizer } from "@tanstack/react-virtual";
import {
  ChevronLeft,
  ChevronRight,
  Laptop,
  Monitor,
  RefreshCw,
  Search,
  Server,
  Shield,
} from "lucide-react";
import {
  type AdminDevice,
  type AdmissionPolicyMode,
  type DefaultDeviceStatus,
  adminApi,
} from "../lib/api";
import {
  canApplyFleetFocusRestore,
  doesListOwnActiveFocus,
} from "../lib/fleetFocus";
import {
  type FleetDevicesQueryKey,
  selectFleetPlaceholderData,
} from "../lib/fleetQuery";
import { formatRelativeTime } from "../lib/format";
import {
  AdmissionBadge,
  ClientHealthBadge,
  ConnectivityBadge,
} from "../components/StatusBadges";
import { useI18n } from "../i18n";
import { useAuthStore } from "../store/auth";
import { useFleetUiStore } from "../store/fleetUi";
import {
  resolveConnectivity,
  usePresenceStore,
} from "../store/presence";

const FLEET_PAGE_SIZE = 5000;

/**
 * Compiler-memoized atomic row component: subscribes strictly to its OWN `peer_id` slice
 * in Zustand (`byPeerId[device.peer_id]`) so every presence update re-renders only 1 row.
 */
function FleetRow({
  device,
  rowIndex,
  focused,
  onSelect,
  onFocusPeer,
  onConnectBrowser,
}: {
  device: AdminDevice;
  rowIndex: number;
  focused: boolean;
  onSelect: (peerId: string, index: number) => void;
  onFocusPeer: (peerId: string, index: number) => void;
  onConnectBrowser?: (peerId: string) => void;
}) {
  const { t } = useI18n();
  const live = usePresenceStore((s) => s.byPeerId[device.peer_id]);
  const freshness = usePresenceStore((s) => s.freshness);
  const connectivity = resolveConnectivity(live, freshness);
  const stale = freshness !== "live";
  const disconnected = freshness === "disconnected";
  const displayIp = live?.last_ip || device.last_ip || device.http_last_ip || "—";
  const lastSeen =
    live?.observed_at || device.last_seen_at || device.http_last_seen_at;
  const effectiveVersion =
    device.client_version || device.observed_client_version || null;
  const health = device.client_health ?? "healthy";
  const healthHint =
    health === "unsupported_version"
      ? t("fleet.healthUnsupportedHint", {
          version: effectiveVersion ?? "?",
          min: device.client_health_min_version ?? "1.4.1",
        })
      : health === "key_or_protocol_error"
        ? t("fleet.healthKeyErrorHint")
        : health === "incomplete_config"
          ? t("fleet.healthIncompleteHint")
          : null;
  const telemetrySummary = [
    device.os || device.platform,
    device.os_username,
    effectiveVersion && `v${effectiveVersion}`,
  ]
    .filter(Boolean)
    .join(" · ");
  const canConnectBrowser =
    Boolean(onConnectBrowser) &&
    device.status === "approved" &&
    connectivity === "online" &&
    health !== "unsupported_version";

  return (
    <div
      className={`cinder-border flex h-full w-full items-center gap-2 border-b pr-3 transition-colors hover:bg-amber-500/5 ${
        focused ? "bg-amber-500/10" : ""
      }`}
    >
      <button
        type="button"
        data-peer-id={device.peer_id}
        onFocus={() => onFocusPeer(device.peer_id, rowIndex)}
        onClick={() => onSelect(device.peer_id, rowIndex)}
        className="flex h-full min-w-0 flex-1 items-center gap-3 pl-4 text-left"
      >
        <div className="flex min-w-0 flex-1 items-center gap-3">
          <div className="cinder-elevated hidden h-8 w-8 shrink-0 items-center justify-center rounded-lg sm:flex">
            <Laptop className="cinder-muted h-4 w-4" />
          </div>
          <div className="min-w-0 flex-1">
            <div className="flex items-center gap-2">
              <span className="truncate text-sm font-semibold">
                {device.alias ||
                  device.ab_alias ||
                  device.hostname ||
                  device.peer_id}
              </span>
              <span className="cinder-muted shrink-0 font-mono text-xs">
                {device.peer_id}
              </span>
              <span className="hidden shrink-0 sm:inline-flex">
                <ClientHealthBadge
                  health={health}
                  compact
                  title={healthHint ?? undefined}
                />
              </span>
            </div>
            <div className="cinder-muted flex items-center gap-2 truncate text-xs">
              <span
                className={`truncate ${
                  health === "unsupported_version" ||
                  health === "key_or_protocol_error"
                    ? "font-medium text-rose-600 dark:text-rose-400"
                    : health === "incomplete_config"
                      ? "font-medium text-amber-600 dark:text-amber-400"
                      : ""
                }`}
              >
                {healthHint || telemetrySummary || t("fleet.noTelemetry")}
              </span>
              {/* M2-14: Always keep admission state visible on narrow screens */}
              <span className="shrink-0 lg:hidden">
                <AdmissionBadge status={device.status} compact />
              </span>
            </div>
          </div>
        </div>

        <div className="hidden w-36 shrink-0 font-mono text-xs md:block">
          <div className="truncate">{displayIp}</div>
          <div className="cinder-muted text-[11px]">
            {formatRelativeTime(lastSeen, t)}
          </div>
        </div>

        <div className="flex shrink-0 items-center gap-2">
          <div className="flex w-24 shrink-0 justify-end">
            <ConnectivityBadge
              state={connectivity}
              stale={stale}
              disconnected={disconnected}
            />
          </div>
          <div className="hidden w-24 shrink-0 justify-end lg:flex">
            <AdmissionBadge status={device.status} />
          </div>
          <ChevronRight className="cinder-muted h-4 w-4 shrink-0" />
        </div>
      </button>

      {onConnectBrowser && (
        <div className="flex w-10 shrink-0 justify-end sm:w-20">
          {canConnectBrowser && (
            <button
              type="button"
              onClick={() => onConnectBrowser(device.peer_id)}
              aria-label={t("fleet.connectInBrowserTo", {
                peerId: device.peer_id,
              })}
              className="inline-flex shrink-0 items-center gap-1 rounded-md border border-amber-500/40 bg-amber-500/15 px-2.5 py-1 text-[11px] font-semibold text-amber-600 hover:bg-amber-500/25 dark:text-amber-300"
            >
              <Monitor className="h-3 w-3" />
              <span className="hidden sm:inline">{t("fleet.connect")}</span>
            </button>
          )}
        </div>
      )}
    </div>
  );
}

/**
 * Thin `"use no memo"` container isolating TanStack Virtual's `useVirtualizer` per
 * ARCHITECTURE.md §6.2 Rule 1, while keeping `FleetRow` fully React-Compiler-memoized.
 *
 * Also handles deterministic scroll restoration and virtualized DOM focus recovery (M2-06).
 */
function VirtualizedFleetList({
  containerRef,
  returnFocusCancelledRef,
  devices,
  focusedPeerId,
  lastFocusedIndex,
  pendingFocusTarget,
  onClearPendingFocus,
  onFallbackFocus,
  initialScrollTop,
  onScrollTopChange,
  onSelect,
  onFocusPeer,
  onConnectBrowser,
}: {
  containerRef: RefObject<HTMLDivElement | null>;
  returnFocusCancelledRef: RefObject<boolean>;
  devices: AdminDevice[];
  focusedPeerId: string | null;
  lastFocusedIndex: number;
  pendingFocusTarget: { peerId: string; index: number } | null;
  onClearPendingFocus: () => void;
  onFallbackFocus: () => void;
  initialScrollTop: number;
  onScrollTopChange: (scrollTop: number) => void;
  onSelect: (peerId: string, index: number) => void;
  onFocusPeer: (peerId: string, index: number) => void;
  onConnectBrowser?: (peerId: string) => void;
}) {
  "use no memo";

  const { t } = useI18n();
  const parentRef = containerRef;
  const restoredScrollRef = useRef(false);
  // Tracks whether keyboard focus currently belongs to this virtualized list so that
  // if live SSE updates shift & unmount the focused row, focus transfers to an adjacent
  // visible row (never BODY), while intentional external Tab/clicks are never overridden.
  const listHasFocusRef = useRef(false);

  const virtualizer = useVirtualizer({
    count: devices.length,
    getScrollElement: () => parentRef.current,
    estimateSize: () => 68,
    overscan: 10,
  });

  const virtualizerRef = useRef(virtualizer);
  virtualizerRef.current = virtualizer;
  const devicesLengthRef = useRef(devices.length);
  devicesLengthRef.current = devices.length;

  useEffect(() => {
    const onPointerDown = (ev: PointerEvent) => {
      if (
        ev.target instanceof Node &&
        !parentRef.current?.contains(ev.target)
      ) {
        listHasFocusRef.current = false;
      }
    };
    document.addEventListener("pointerdown", onPointerDown, true);
    return () => {
      document.removeEventListener("pointerdown", onPointerDown, true);
    };
  }, [parentRef]);

  // Restore saved scroll offset when returning from Device Detail (M2-06).
  useEffect(() => {
    if (restoredScrollRef.current) return;
    if (devices.length === 0) return;
    restoredScrollRef.current = true;
    if (initialScrollTop > 0) {
      virtualizerRef.current.scrollToOffset(initialScrollTop);
    }
  }, [devices.length, initialScrollTop]);

  // Wait until virtual row is scrolled into DOM before focusing (M2-06).
  // Key strictly on primitive (peerId, index) rather than `devices.length` or `virtualizer`
  // so 75 evt/s live SSE updates never cancel the pending focus rAF before it fires.
  const pendingPeerId = pendingFocusTarget?.peerId ?? null;
  const pendingIndex = pendingFocusTarget?.index ?? -1;
  useEffect(() => {
    if (!pendingPeerId) return;
    if (pendingIndex >= 0 && pendingIndex < devicesLengthRef.current) {
      virtualizerRef.current.scrollToIndex(pendingIndex, { align: "auto" });
    }
    let cancelled = false;
    let attempts = 0;
    let rafId: number | null = null;
    const tryFocus = () => {
      if (cancelled) return;
      // Item B: Re-check right before focusing (and before fallback) so any user click,
      // typing, or Tab outside the list that occurred while a rAF retry was queued wins.
      const listOwnsFocus = doesListOwnActiveFocus(
        document.activeElement,
        document.body,
        parentRef.current,
      );
      if (
        !canApplyFleetFocusRestore({
          returnFocusCancelled: returnFocusCancelledRef.current,
          listOwnsFocus,
        })
      ) {
        listHasFocusRef.current = false;
        onClearPendingFocus();
        return;
      }
      const el = parentRef.current?.querySelector<HTMLButtonElement>(
        `button[data-peer-id="${CSS.escape(pendingPeerId)}"]`,
      );
      if (el) {
        listHasFocusRef.current = true;
        el.focus();
        onClearPendingFocus();
        return;
      }
      attempts += 1;
      if (attempts < 6) {
        rafId = window.requestAnimationFrame(tryFocus);
      } else {
        listHasFocusRef.current = false;
        onClearPendingFocus();
        if (
          canApplyFleetFocusRestore({
            returnFocusCancelled: returnFocusCancelledRef.current,
            listOwnsFocus: doesListOwnActiveFocus(
              document.activeElement,
              document.body,
              parentRef.current,
            ),
          })
        ) {
          onFallbackFocus();
        }
      }
    };
    tryFocus();
    return () => {
      cancelled = true;
      if (rafId !== null) {
        window.cancelAnimationFrame(rafId);
      }
    };
  }, [
    parentRef,
    returnFocusCancelledRef,
    pendingPeerId,
    pendingIndex,
    onClearPendingFocus,
    onFallbackFocus,
  ]);

  const virtualItems = virtualizer.getVirtualItems();

  // Preserve keyboard focus inside the virtualized list when live SSE inserts/reorders
  // unmount the currently focused row from the DOM (preventing focus from dropping to BODY).
  useLayoutEffect(() => {
    if (!listHasFocusRef.current) return;
    const container = parentRef.current;
    if (!container) return;
    const active = document.activeElement;
    if (active && active !== document.body) {
      if (!container.contains(active)) {
        listHasFocusRef.current = false;
      }
      return;
    }

    if (focusedPeerId) {
      const sameEl = container.querySelector<HTMLButtonElement>(
        `button[data-peer-id="${CSS.escape(focusedPeerId)}"]`,
      );
      if (sameEl) {
        sameEl.focus({ preventScroll: true });
        return;
      }
    }

    // Pick the rendered visible row closest to `lastFocusedIndex`.
    let bestRow: { peerId: string; index: number; dist: number } | null = null;
    const targetIdx = Math.max(0, lastFocusedIndex);
    for (const vRow of virtualItems) {
      const dev = devices[vRow.index];
      if (!dev) continue;
      const dist = Math.abs(vRow.index - targetIdx);
      if (!bestRow || dist < bestRow.dist) {
        bestRow = { peerId: dev.peer_id, index: vRow.index, dist };
      }
    }

    if (bestRow) {
      const el = container.querySelector<HTMLButtonElement>(
        `button[data-peer-id="${CSS.escape(bestRow.peerId)}"]`,
      );
      if (el) {
        el.focus({ preventScroll: true });
        if (bestRow.peerId !== focusedPeerId) {
          onFocusPeer(bestRow.peerId, bestRow.index);
        }
        return;
      }
    }

    listHasFocusRef.current = false;
    onFallbackFocus();
  }, [
    parentRef,
    devices,
    virtualItems,
    focusedPeerId,
    lastFocusedIndex,
    onFocusPeer,
    onFallbackFocus,
  ]);

  return (
    <div
      ref={parentRef}
      onScroll={(e) => onScrollTopChange(e.currentTarget.scrollTop)}
      onFocusCapture={() => {
        listHasFocusRef.current = true;
      }}
      onBlurCapture={(e) => {
        if (
          e.relatedTarget instanceof Node &&
          !parentRef.current?.contains(e.relatedTarget)
        ) {
          listHasFocusRef.current = false;
        }
      }}
      className="h-[calc(100vh-20rem)] min-h-72 overflow-y-auto"
      role="region"
      aria-label={t("fleet.listLabel")}
    >
      <div
        style={{
          height: `${virtualizer.getTotalSize()}px`,
          width: "100%",
          position: "relative",
        }}
      >
        {virtualItems.map((vRow) => {
          const device = devices[vRow.index];
          if (!device) return null;
          return (
            <div
              key={device.peer_id}
              style={{
                position: "absolute",
                top: 0,
                left: 0,
                width: "100%",
                height: `${vRow.size}px`,
                transform: `translateY(${vRow.start}px)`,
              }}
            >
              <FleetRow
                device={device}
                rowIndex={vRow.index}
                focused={focusedPeerId === device.peer_id}
                onSelect={onSelect}
                onFocusPeer={onFocusPeer}
                onConnectBrowser={onConnectBrowser}
              />
            </div>
          );
        })}
      </div>
    </div>
  );
}

export function FleetView({
  onSelectDevice,
  onConnectBrowser,
}: {
  onSelectDevice: (peerId: string) => void;
  onConnectBrowser?: (peerId: string) => void;
}) {
  const { t } = useI18n();
  const userId = useAuthStore((s) => s.user?.id ?? "anon");

  // M2-06: Persist Fleet filter, page, scroll position, and focus anchor across routes.
  const search = useFleetUiStore((s) => s.search);
  const onlineFilter = useFleetUiStore((s) => s.onlineFilter);
  const statusFilter = useFleetUiStore((s) => s.statusFilter);
  const page = useFleetUiStore((s) => s.page);
  const scrollTop = useFleetUiStore((s) => s.scrollTop);
  const focusedPeerId = useFleetUiStore((s) => s.focusedPeerId);
  const lastFocusedIndex = useFleetUiStore((s) => s.lastFocusedIndex);
  const setSearch = useFleetUiStore((s) => s.setSearch);
  const setOnlineFilter = useFleetUiStore((s) => s.setOnlineFilter);
  const setStatusFilter = useFleetUiStore((s) => s.setStatusFilter);
  const setPage = useFleetUiStore((s) => s.setPage);
  const setScrollTop = useFleetUiStore((s) => s.setScrollTop);
  const setFocusedPeer = useFleetUiStore((s) => s.setFocusedPeer);

  const searchInputRef = useRef<HTMLInputElement>(null);
  const listContainerRef = useRef<HTMLDivElement>(null);
  const mountedReturnCheckedRef = useRef(false);
  // Item B: Cancellable token shared across initial cold-cache return and queued rAF retries.
  // Any user focus, pointerdown, typing, or Tab outside the virtualized list cancels pending
  // automatic focus restoration so user input is never interrupted.
  const returnFocusCancelledRef = useRef(false);
  const [pendingFocusTarget, setPendingFocusTarget] = useState<{
    peerId: string;
    index: number;
  } | null>(null);

  const cancelReturnFocus = useCallback(() => {
    returnFocusCancelledRef.current = true;
    setPendingFocusTarget(null);
  }, []);

  useEffect(() => {
    const isOutsideList = (target: EventTarget | null) =>
      target instanceof Node && !listContainerRef.current?.contains(target);

    const onFocusIn = (ev: FocusEvent) => {
      if (isOutsideList(ev.target)) {
        returnFocusCancelledRef.current = true;
        setPendingFocusTarget(null);
      }
    };
    const onPointerDown = (ev: PointerEvent) => {
      if (isOutsideList(ev.target)) {
        returnFocusCancelledRef.current = true;
        setPendingFocusTarget(null);
      }
    };
    const onKeyDown = (ev: KeyboardEvent) => {
      if (ev.key === "Tab" && isOutsideList(ev.target)) {
        returnFocusCancelledRef.current = true;
        setPendingFocusTarget(null);
      }
    };
    document.addEventListener("focusin", onFocusIn, true);
    document.addEventListener("pointerdown", onPointerDown, true);
    document.addEventListener("keydown", onKeyDown, true);
    return () => {
      document.removeEventListener("focusin", onFocusIn, true);
      document.removeEventListener("pointerdown", onPointerDown, true);
      document.removeEventListener("keydown", onKeyDown, true);
    };
  }, []);

  const presenceRevision = usePresenceStore((s) =>
    onlineFilter === "all" ? 0 : s.revision,
  );
  const sseFreshness = usePresenceStore((s) => s.freshness);
  const freshness = onlineFilter === "all" ? "live" : sseFreshness;
  const onlineCount = usePresenceStore((s) => s.onlineCount);

  const [debouncedSearch, setDebouncedSearch] = useState(() => search.trim());
  useEffect(() => {
    const trimmed = search.trim();
    const timer = window.setTimeout(() => setDebouncedSearch(trimmed), 180);
    return () => window.clearTimeout(timer);
  }, [search]);

  const devicesQueryKey: FleetDevicesQueryKey = [
    "devices",
    userId,
    statusFilter,
    page,
    debouncedSearch,
  ];
  const devicesQuery = useQuery({
    queryKey: devicesQueryKey,
    queryFn: () =>
      adminApi.listDevices({
        search: debouncedSearch || undefined,
        status: statusFilter || undefined,
        current: page,
        pageSize: FLEET_PAGE_SIZE,
      }),
    placeholderData: (prev, prevQuery) =>
      selectFleetPlaceholderData(prev, prevQuery?.queryKey, devicesQueryKey),
    staleTime: 15_000,
    // PERF-11: Relax 5,000-row full list polling to 120s while SSE presence is live.
    refetchInterval: sseFreshness === "live" ? 120_000 : 30_000,
  });

  const overviewQuery = useQuery({
    queryKey: ["overview", userId],
    queryFn: () => adminApi.overview(),
    staleTime: 15_000,
    refetchInterval: sseFreshness === "live" ? 60_000 : 30_000,
  });

  // Pre-build lowercase search haystacks once per fetched page without temporary array
  // allocations so live connectivity filtering under 60Hz SSE updates stays sub-millisecond.
  const indexedDevices = useMemo(() => {
    const all = devicesQuery.data?.data ?? [];
    const indexed = new Array<{ device: AdminDevice; haystack: string }>(
      all.length,
    );
    for (let i = 0; i < all.length; i += 1) {
      const d = all[i]!;
      indexed[i] = {
        device: d,
        haystack: `${d.peer_id} ${d.alias ?? ""} ${d.hostname ?? ""} ${d.os_username ?? ""} ${d.last_ip ?? ""} ${d.http_last_ip ?? ""} ${d.os ?? ""}`.toLowerCase(),
      };
    }
    return indexed;
  }, [devicesQuery.data]);

  const filteredDevices = useMemo(() => {
    const q = search.trim().toLowerCase();
    if (!q && onlineFilter === "all") {
      return devicesQuery.data?.data ?? [];
    }
    // Reference presenceRevision so online/offline filter reacts to O(batch) presence updates.
    const byPeerId =
      onlineFilter === "all" || presenceRevision < 0
        ? null
        : usePresenceStore.getState().byPeerId;
    const out: AdminDevice[] = [];
    for (let i = 0; i < indexedDevices.length; i += 1) {
      const entry = indexedDevices[i]!;
      if (q && !entry.haystack.includes(q)) continue;
      if (onlineFilter !== "all") {
        const conn = resolveConnectivity(
          byPeerId?.[entry.device.peer_id],
          freshness,
        );
        if (onlineFilter === "online" && conn !== "online") continue;
        if (onlineFilter === "offline" && conn !== "offline") continue;
      }
      out.push(entry.device);
    }
    return out;
  }, [
    devicesQuery.data,
    indexedDevices,
    search,
    onlineFilter,
    presenceRevision,
    freshness,
  ]);

  // Deterministic keyboard focus fallback across both live filtering AND route return (M2-06):
  // If focusedPeerId is present in filteredDevices on return, restore DOM focus to it;
  // if it left the filtered set (e.g., went offline under "Online" filter while on detail view),
  // focus the adjacent visible row via virtualizer.scrollToIndex or fall back to search input.
  const focusResolution = useMemo(() => {
    if (!focusedPeerId) return null;
    if (devicesQuery.isLoading) return null;
    const idx = filteredDevices.findIndex((d) => d.peer_id === focusedPeerId);
    if (idx >= 0) {
      return { kind: "present" as const, peerId: focusedPeerId, index: idx };
    }
    const fallbackIdx = Math.min(
      Math.max(0, lastFocusedIndex),
      filteredDevices.length - 1,
    );
    const fallbackPeer = filteredDevices[fallbackIdx];
    if (fallbackPeer) {
      return {
        kind: "fallback" as const,
        peerId: fallbackPeer.peer_id,
        index: fallbackIdx,
      };
    }
    return { kind: "empty" as const };
  }, [focusedPeerId, devicesQuery.isLoading, filteredDevices, lastFocusedIndex]);

  useEffect(() => {
    if (!focusResolution) return;
    const isInitialReturn = !mountedReturnCheckedRef.current;
    // Item B: Never steal DOM focus away from search input, filter buttons, or any control
    // outside the virtualized list — including on cold-cache return when the user began typing
    // or Tabbing while `devicesQuery` was still loading.
    const listOwnsFocus = doesListOwnActiveFocus(
      document.activeElement,
      document.body,
      listContainerRef.current,
    );
    const canMoveDomFocus = canApplyFleetFocusRestore({
      returnFocusCancelled: returnFocusCancelledRef.current,
      listOwnsFocus,
    });

    if (focusResolution.kind === "present") {
      if (focusResolution.index !== lastFocusedIndex) {
        setFocusedPeer(focusResolution.peerId, focusResolution.index);
      }
      if (isInitialReturn) {
        mountedReturnCheckedRef.current = true;
        if (canMoveDomFocus) {
          setPendingFocusTarget({
            peerId: focusResolution.peerId,
            index: focusResolution.index,
          });
        }
      }
      return;
    }
    mountedReturnCheckedRef.current = true;
    if (focusResolution.kind === "fallback") {
      if (canMoveDomFocus) {
        setFocusedPeer(focusResolution.peerId, focusResolution.index);
        setPendingFocusTarget({
          peerId: focusResolution.peerId,
          index: focusResolution.index,
        });
      }
    } else {
      setPendingFocusTarget(null);
      if (canMoveDomFocus) {
        setFocusedPeer(null, -1);
        searchInputRef.current?.focus();
      }
    }
  }, [focusResolution, lastFocusedIndex, setFocusedPeer]);

  const clearPendingFocus = useCallback(() => {
    setPendingFocusTarget(null);
  }, []);

  const fallbackFocusToSearch = useCallback(() => {
    searchInputRef.current?.focus();
  }, []);

  const totalDevices =
    overviewQuery.data?.devices.total ?? devicesQuery.data?.total ?? 0;
  const matchedTotal = devicesQuery.data?.total ?? 0;
  const totalPages = Math.max(1, Math.ceil(matchedTotal / FLEET_PAGE_SIZE));
  const activeSessions = overviewQuery.data?.active_sessions ?? 0;

  const queryClient = useQueryClient();
  const userRole = useAuthStore((s) => s.user?.role ?? null);
  const isAdmin = userRole === "admin";
  const [policySavedNotice, setPolicySavedNotice] = useState<string | null>(
    null,
  );
  const admissionSettingsQuery = useQuery({
    queryKey: ["settings", userId],
    queryFn: () => adminApi.getSettings(),
    enabled: isAdmin,
  });
  const admissionPatchMut = useMutation({
    mutationFn: (patch: {
      "admission.policy_mode"?: AdmissionPolicyMode;
      "admission.default_device_status"?: DefaultDeviceStatus;
    }) => adminApi.patchSettings(patch),
    onSuccess: (updated) => {
      queryClient.setQueryData(["settings", userId], updated);
      setPolicySavedNotice(t("fleet.admissionUpdated"));
      window.setTimeout(() => setPolicySavedNotice(null), 2000);
    },
  });

  // M2-11: Clamp page back into valid range if deletions shrink the dataset below current page.
  useEffect(() => {
    if (
      devicesQuery.data &&
      !devicesQuery.isPlaceholderData &&
      page > totalPages
    ) {
      setPage(totalPages);
    }
  }, [
    devicesQuery.data,
    devicesQuery.isPlaceholderData,
    page,
    totalPages,
    setPage,
  ]);

  const onlineFilterLabel =
    onlineFilter === "online"
      ? t("common.online")
      : onlineFilter === "offline"
        ? t("common.offline")
        : t("common.all");

  return (
    <div className="mx-auto max-w-6xl space-y-5">
      <div className="flex flex-wrap items-end justify-between gap-3">
        <div>
          <h1 className="text-xl font-semibold tracking-tight">
            {t("fleet.title")}
          </h1>
          <p className="cinder-muted text-xs">{t("fleet.subtitle")}</p>
        </div>
        <button
          type="button"
          onClick={() => {
            void devicesQuery.refetch();
            void overviewQuery.refetch();
          }}
          className="cinder-elevated inline-flex items-center gap-1.5 rounded-lg px-3 py-1.5 text-xs font-medium hover:border-amber-500/40"
        >
          <RefreshCw
            className={`h-3.5 w-3.5 ${devicesQuery.isFetching ? "animate-spin" : ""}`}
          />
          {t("common.refresh")}
        </button>
      </div>

      {/* Summary KPI Row */}
      <div className="grid grid-cols-2 gap-3 sm:grid-cols-4">
        <div className="cinder-surface rounded-xl p-3.5">
          <div className="cinder-muted text-xs">{t("fleet.totalDevices")}</div>
          <div className="mt-1 text-2xl font-semibold tabular-nums">
            {totalDevices}
          </div>
        </div>
        <div className="cinder-surface rounded-xl p-3.5">
          <div className="cinder-muted text-xs">{t("fleet.onlineNow")}</div>
          <div className="mt-1 text-2xl font-semibold text-emerald-500 tabular-nums">
            {onlineCount}
          </div>
        </div>
        <div className="cinder-surface rounded-xl p-3.5">
          <div className="cinder-muted text-xs">{t("fleet.activeRelays")}</div>
          <div className="mt-1 text-2xl font-semibold text-amber-500 tabular-nums">
            {activeSessions}
          </div>
        </div>
        <div className="cinder-surface rounded-xl p-3.5">
          <div className="cinder-muted text-xs">
            {t("fleet.filteredResults")}
          </div>
          <div className="mt-1 text-2xl font-semibold tabular-nums">
            {filteredDevices.length}
          </div>
        </div>
      </div>

      {/* Admission Policy Controls (Admin only) */}
      {isAdmin && admissionSettingsQuery.data && (
        <div className="cinder-surface flex flex-wrap items-center justify-between gap-3 rounded-xl px-4 py-3 text-xs">
          <div className="flex items-center gap-2 font-medium">
            <Shield className="h-4 w-4 text-amber-500" />
            <span>{t("fleet.admissionTitle")}</span>
            {policySavedNotice && (
              <span className="text-[11px] font-medium text-emerald-500">
                {policySavedNotice}
              </span>
            )}
          </div>
          <div className="flex flex-wrap items-center gap-3">
            <label className="inline-flex items-center gap-1.5">
              <span className="cinder-muted">{t("fleet.policyMode")}</span>
              <select
                aria-label={t("fleet.policyModeLabel")}
                disabled={admissionPatchMut.isPending}
                value={admissionSettingsQuery.data["admission.policy_mode"]}
                onFocus={cancelReturnFocus}
                onChange={(e) =>
                  admissionPatchMut.mutate({
                    "admission.policy_mode": e.target
                      .value as AdmissionPolicyMode,
                  })
                }
                className="cinder-elevated rounded-md px-2 py-1 text-xs outline-none focus:border-amber-500"
              >
                <option value="open">{t("fleet.policyOpen")}</option>
                <option value="authenticated_only">
                  {t("fleet.policyAuth")}
                </option>
                <option value="strict_acl">{t("fleet.policyStrict")}</option>
              </select>
            </label>
            <label className="inline-flex items-center gap-1.5">
              <span className="cinder-muted">{t("fleet.newDevices")}</span>
              <select
                aria-label={t("fleet.newDevicesLabel")}
                disabled={admissionPatchMut.isPending}
                value={
                  admissionSettingsQuery.data["admission.default_device_status"]
                }
                onFocus={cancelReturnFocus}
                onChange={(e) =>
                  admissionPatchMut.mutate({
                    "admission.default_device_status": e.target
                      .value as DefaultDeviceStatus,
                  })
                }
                className="cinder-elevated rounded-md px-2 py-1 text-xs outline-none focus:border-amber-500"
              >
                <option value="approved">{t("fleet.autoApprove")}</option>
                <option value="pending">{t("fleet.pendingApproval")}</option>
              </select>
            </label>
          </div>
        </div>
      )}

      {/* Filter Bar */}
      <div className="cinder-surface overflow-hidden rounded-xl">
        <div className="cinder-border flex flex-wrap items-center gap-2.5 border-b p-3">
          <div className="cinder-elevated flex min-w-52 flex-1 items-center gap-2 rounded-lg px-3 py-1.5 focus-within:border-amber-500">
            <Search className="cinder-muted h-4 w-4 shrink-0" />
            <input
              ref={searchInputRef}
              type="search"
              value={search}
              onFocus={cancelReturnFocus}
              onChange={(e) => {
                cancelReturnFocus();
                setSearch(e.target.value);
              }}
              placeholder={t("fleet.searchPlaceholder")}
              className="w-full bg-transparent text-sm outline-none"
            />
          </div>

          <div
            className="cinder-elevated inline-flex rounded-lg p-0.5 text-xs"
            role="group"
            aria-label={t("fleet.connectivityFilterLabel")}
          >
            {(["all", "online", "offline"] as const).map((mode) => (
              <button
                key={mode}
                type="button"
                aria-pressed={onlineFilter === mode}
                data-online-filter={mode}
                onClick={() => setOnlineFilter(mode)}
                className={`rounded-md px-2.5 py-1 font-medium transition-colors ${
                  onlineFilter === mode
                    ? "bg-amber-500 text-slate-950"
                    : "cinder-muted hover:text-[var(--text-primary)]"
                }`}
              >
                {mode === "all"
                  ? t("common.all")
                  : mode === "online"
                    ? t("common.online")
                    : t("common.offline")}
              </button>
            ))}
          </div>

          <select
            aria-label={t("fleet.admissionFilterLabel")}
            value={statusFilter}
            onChange={(e) => setStatusFilter(e.target.value)}
            className="cinder-elevated rounded-lg px-2.5 py-1.5 text-xs outline-none"
          >
            <option value="">{t("fleet.allAdmissionStates")}</option>
            <option value="approved">{t("badge.approved")}</option>
            <option value="pending">{t("badge.pending")}</option>
            <option value="blocked">{t("badge.blocked")}</option>
          </select>
        </div>

        {onlineFilter !== "all" && totalPages > 1 && (
          <div className="cinder-border cinder-muted flex flex-wrap items-center justify-between gap-2 border-b px-4 py-2 text-xs">
            <span>
              {t("fleet.pageNotice", {
                count: filteredDevices.length,
                filter: onlineFilterLabel,
                page,
                totalPages,
                pageSize: FLEET_PAGE_SIZE.toLocaleString(),
              })}
            </span>
            <button
              type="button"
              onClick={() => setOnlineFilter("all")}
              className="text-amber-500 hover:underline"
            >
              {t("fleet.showAllOnPage")}
            </button>
          </div>
        )}

        {devicesQuery.isLoading ? (
          <div className="cinder-muted p-12 text-center text-sm">
            {t("fleet.loadingDevices")}
          </div>
        ) : devicesQuery.isError ? (
          <div className="p-12 text-center text-sm text-rose-500">
            {t("fleet.loadError", {
              msg: (devicesQuery.error as Error).message,
            })}
          </div>
        ) : filteredDevices.length === 0 ? (
          <div className="flex flex-col items-center justify-center gap-2 p-12 text-center">
            <Server className="cinder-muted h-8 w-8 opacity-60" />
            <div className="text-sm font-medium">
              {onlineFilter !== "all" && totalPages > 1
                ? t("fleet.emptyPageTitle", {
                    filter: onlineFilterLabel,
                    page,
                    totalPages,
                  })
                : t("fleet.emptyTitle")}
            </div>
            <p className="cinder-muted max-w-md text-xs">
              {onlineFilter !== "all" && totalPages > 1
                ? t("fleet.emptyPageSubtitle", {
                    filter: onlineFilterLabel,
                    pageSize: FLEET_PAGE_SIZE.toLocaleString(),
                    total: matchedTotal.toLocaleString(),
                  })
                : t("fleet.emptySubtitle")}
            </p>
            {onlineFilter !== "all" && totalPages > 1 && (
              <div className="mt-2 flex items-center gap-2">
                {page > 1 && (
                  <button
                    type="button"
                    onClick={() => setPage(Math.max(1, page - 1))}
                    className="cinder-elevated inline-flex items-center gap-1 rounded-md px-3 py-1.5 text-xs"
                  >
                    <ChevronLeft className="h-3.5 w-3.5" />
                    {t("common.previousPage")}
                  </button>
                )}
                {page < totalPages && (
                  <button
                    type="button"
                    onClick={() => setPage(Math.min(totalPages, page + 1))}
                    className="cinder-elevated inline-flex items-center gap-1 rounded-md px-3 py-1.5 text-xs"
                  >
                    {t("common.nextPage")}
                    <ChevronRight className="h-3.5 w-3.5" />
                  </button>
                )}
                <button
                  type="button"
                  onClick={() => setOnlineFilter("all")}
                  className="cinder-elevated rounded-md px-3 py-1.5 text-xs text-amber-500"
                >
                  {t("fleet.clearFilter", { filter: onlineFilterLabel })}
                </button>
              </div>
            )}
          </div>
        ) : (
          <VirtualizedFleetList
            containerRef={listContainerRef}
            returnFocusCancelledRef={returnFocusCancelledRef}
            devices={filteredDevices}
            focusedPeerId={focusedPeerId}
            lastFocusedIndex={lastFocusedIndex}
            pendingFocusTarget={pendingFocusTarget}
            onClearPendingFocus={clearPendingFocus}
            onFallbackFocus={fallbackFocusToSearch}
            initialScrollTop={scrollTop}
            onScrollTopChange={setScrollTop}
            onSelect={(peerId, idx) => {
              setFocusedPeer(peerId, idx);
              onSelectDevice(peerId);
            }}
            onFocusPeer={(peerId, idx) => {
              returnFocusCancelledRef.current = false;
              setFocusedPeer(peerId, idx);
            }}
            onConnectBrowser={onConnectBrowser}
          />
        )}

        {totalPages > 1 && (
          <div className="cinder-border flex items-center justify-between border-t px-4 py-2.5 text-xs">
            <span className="cinder-muted">
              {t("common.pageOf", { page, totalPages })}
              {onlineFilter !== "all"
                ? ` · ${t("fleet.filteredPageSummary", {
                    count: filteredDevices.length,
                    filter: onlineFilterLabel,
                    total: matchedTotal.toLocaleString(),
                  })}`
                : ` ${t("fleet.totalDevicesSuffix", {
                    total: matchedTotal.toLocaleString(),
                  })}`}
            </span>
            <div className="flex items-center gap-2">
              <button
                type="button"
                disabled={page <= 1}
                onClick={() => setPage(Math.max(1, page - 1))}
                className="cinder-elevated inline-flex items-center gap-1 rounded-md px-2.5 py-1 disabled:opacity-40"
              >
                <ChevronLeft className="h-3.5 w-3.5" />
                {t("common.prev")}
              </button>
              <button
                type="button"
                disabled={page >= totalPages}
                onClick={() => setPage(Math.min(totalPages, page + 1))}
                className="cinder-elevated inline-flex items-center gap-1 rounded-md px-2.5 py-1 disabled:opacity-40"
              >
                {t("common.next")}
                <ChevronRight className="h-3.5 w-3.5" />
              </button>
            </div>
          </div>
        )}
      </div>
    </div>
  );
}
