import { useEffect, useState, type FormEvent } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { ArrowLeft, Copy, Save, Trash2 } from "lucide-react";
import { adminApi } from "../lib/api";
import {
  copyToClipboard,
  formatBytes,
  formatDurationMs,
  formatRelativeTime,
} from "../lib/format";
import {
  AdmissionBadge,
  ConnectivityBadge,
} from "../components/StatusBadges";
import { useAuthStore } from "../store/auth";
import { resolveConnectivity, usePresenceStore } from "../store/presence";

export default function DeviceDetailView({
  peerId,
  onBack,
}: {
  peerId: string;
  onBack: () => void;
}) {
  const queryClient = useQueryClient();
  const user = useAuthStore((s) => s.user);
  const userId = user?.id ?? "anon";
  const canEdit = user?.role === "admin" || user?.role === "operator";
  const canDelete = user?.role === "admin";

  const live = usePresenceStore((s) => s.byPeerId[peerId]);
  const freshness = usePresenceStore((s) => s.freshness);
  const connectivity = resolveConnectivity(live, freshness);

  const deviceQuery = useQuery({
    queryKey: ["device", userId, peerId],
    queryFn: () => adminApi.getDevice(peerId),
  });

  const auditsQuery = useQuery({
    queryKey: ["device-audits", userId, peerId],
    queryFn: () => adminApi.listConnAudits(peerId, 25),
    enabled: canEdit,
  });

  const [alias, setAlias] = useState("");
  const [note, setNote] = useState("");
  const [savedMsg, setSavedMsg] = useState<string | null>(null);
  const [copiedId, setCopiedId] = useState(false);

  useEffect(() => {
    if (deviceQuery.data) {
      setAlias(deviceQuery.data.alias ?? "");
      setNote(deviceQuery.data.note ?? "");
    }
  }, [deviceQuery.data]);

  const updateMut = useMutation({
    mutationFn: () => {
      const target = deviceQuery.data;
      return adminApi.updateDevice(peerId, {
        alias: alias.trim() || null,
        note: note.trim() || null,
        expected_device_id: target?.id,
        expected_binding_version: target?.binding_version,
      });
    },
    onSuccess: () => {
      setSavedMsg("Saved");
      void queryClient.invalidateQueries({ queryKey: ["device", userId, peerId] });
      void queryClient.invalidateQueries({ queryKey: ["devices", userId] });
      window.setTimeout(() => setSavedMsg(null), 2000);
    },
  });

  const deleteMut = useMutation({
    mutationFn: () => {
      const target = deviceQuery.data;
      return adminApi.deleteDevice(peerId, {
        deviceId: target?.id,
        bindingVersion: target?.binding_version,
      });
    },
    onSuccess: () => {
      void queryClient.invalidateQueries({ queryKey: ["devices", userId] });
      void queryClient.invalidateQueries({ queryKey: ["overview", userId] });
      onBack();
    },
  });

  const handleSave = (e: FormEvent) => {
    e.preventDefault();
    updateMut.mutate();
  };

  if (deviceQuery.isLoading) {
    return (
      <div className="cinder-muted mx-auto max-w-4xl py-12 text-center text-sm">
        Loading device {peerId}...
      </div>
    );
  }

  if (deviceQuery.isError || !deviceQuery.data) {
    return (
      <div className="mx-auto max-w-4xl space-y-4">
        <button
          type="button"
          onClick={onBack}
          className="cinder-elevated inline-flex items-center gap-1.5 rounded-lg px-3 py-1.5 text-xs font-medium"
        >
          <ArrowLeft className="h-3.5 w-3.5" />
          Back to Fleet
        </button>
        <div className="cinder-surface rounded-xl p-8 text-center text-sm text-rose-500">
          Device not found or access denied.
        </div>
      </div>
    );
  }

  const d = deviceQuery.data;

  return (
    <div className="mx-auto max-w-4xl space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <button
          type="button"
          onClick={onBack}
          className="cinder-elevated inline-flex items-center gap-1.5 rounded-lg px-3 py-1.5 text-xs font-medium hover:border-amber-500/40"
        >
          <ArrowLeft className="h-3.5 w-3.5" />
          Back to Fleet
        </button>

        {canDelete && (
          <button
            type="button"
            disabled={deleteMut.isPending}
            onClick={() => {
              if (window.confirm(`Delete device ${d.peer_id} from inventory?`)) {
                deleteMut.mutate();
              }
            }}
            className="inline-flex items-center gap-1.5 rounded-lg border border-rose-500/30 bg-rose-500/10 px-3 py-1.5 text-xs font-medium text-rose-600 hover:bg-rose-500/20 dark:text-rose-400"
          >
            <Trash2 className="h-3.5 w-3.5" />
            Delete Device
          </button>
        )}
      </div>

      {deleteMut.isError && (
        <div
          role="alert"
          className="flex flex-wrap items-center justify-between gap-2 rounded-xl border border-rose-500/30 bg-rose-500/10 px-4 py-3 text-xs text-rose-600 dark:text-rose-400"
        >
          <span>{(deleteMut.error as Error).message}</span>
          <button
            type="button"
            onClick={() => {
              deleteMut.reset();
              void deviceQuery.refetch();
            }}
            className="cinder-elevated rounded-md px-2.5 py-1 text-xs font-medium"
          >
            Reload Device
          </button>
        </div>
      )}

      {/* Header Card */}
      <div className="cinder-surface rounded-xl p-5">
        <div className="flex flex-wrap items-start justify-between gap-3">
          <div>
            <h1 className="text-xl font-semibold tracking-tight">
              {d.alias || d.hostname || d.peer_id}
            </h1>
            <div className="mt-1 flex items-center gap-2">
              <span className="cinder-muted font-mono text-sm">{d.peer_id}</span>
              <button
                type="button"
                onClick={() => {
                  void copyToClipboard(d.peer_id).then((ok) => {
                    if (ok) {
                      setCopiedId(true);
                      window.setTimeout(() => setCopiedId(false), 1500);
                    }
                  });
                }}
                className="cinder-elevated inline-flex items-center gap-1 rounded px-2 py-0.5 text-[11px]"
              >
                <Copy className="h-3 w-3" />
                {copiedId ? "Copied" : "Copy ID"}
              </button>
            </div>
          </div>
          <div className="flex items-center gap-2">
            <ConnectivityBadge
              state={connectivity}
              stale={freshness !== "live"}
              disconnected={freshness === "disconnected"}
            />
            <AdmissionBadge status={d.status} />
          </div>
        </div>

        <dl className="cinder-border mt-5 grid grid-cols-2 gap-4 border-t pt-4 text-xs sm:grid-cols-3">
          <div>
            <dt className="cinder-muted">Hostname</dt>
            <dd className="mt-0.5 font-medium">{d.hostname || "—"}</dd>
          </div>
          <div>
            <dt className="cinder-muted">OS / Platform</dt>
            <dd className="mt-0.5 font-medium">
              {d.os || d.platform || "—"}
            </dd>
          </div>
          <div>
            <dt className="cinder-muted">OS User</dt>
            <dd className="mt-0.5 font-medium">{d.os_username || "—"}</dd>
          </div>
          <div>
            <dt className="cinder-muted">Client Version</dt>
            <dd className="mt-0.5 font-mono">{d.client_version || "—"}</dd>
          </div>
          <div>
            <dt className="cinder-muted">CPU / Memory</dt>
            <dd className="mt-0.5 font-medium">
              {[d.cpu, d.memory].filter(Boolean).join(" · ") || "—"}
            </dd>
          </div>
          <div>
            <dt className="cinder-muted">Owner</dt>
            <dd className="mt-0.5 font-medium">{d.owner_username || "Unassigned"}</dd>
          </div>
          <div>
            <dt className="cinder-muted">Signaling IP (Verified)</dt>
            <dd className="mt-0.5 font-mono">
              {live?.last_ip || d.last_ip || "—"}
            </dd>
          </div>
          <div>
            <dt className="cinder-muted">HTTP Telemetry IP</dt>
            <dd className="mt-0.5 font-mono">{d.http_last_ip || "—"}</dd>
          </div>
          <div>
            <dt className="cinder-muted">Last Seen</dt>
            <dd className="mt-0.5 font-medium">
              {formatRelativeTime(
                live?.observed_at || d.last_seen_at || d.http_last_seen_at,
              )}
            </dd>
          </div>
        </dl>
      </div>

      {/* Editable Metadata (Admin / Operator) */}
      {canEdit && (
        <form
          onSubmit={handleSave}
          className="cinder-surface space-y-4 rounded-xl p-5"
        >
          <div className="flex items-center justify-between">
            <h2 className="text-sm font-semibold">Managed Metadata</h2>
            {savedMsg && (
              <span className="text-xs font-medium text-emerald-500">
                {savedMsg}
              </span>
            )}
          </div>
          <div className="grid gap-4 sm:grid-cols-2">
            <div>
              <label
                htmlFor="dev-alias"
                className="mb-1 block text-xs font-medium"
              >
                Alias
              </label>
              <input
                id="dev-alias"
                type="text"
                value={alias}
                onChange={(e) => setAlias(e.target.value)}
                placeholder="e.g. Build Server HK-01"
                className="cinder-elevated w-full rounded-lg px-3 py-2 text-sm outline-none focus:border-amber-500"
              />
            </div>
            <div>
              <label
                htmlFor="dev-note"
                className="mb-1 block text-xs font-medium"
              >
                Operator Note
              </label>
              <input
                id="dev-note"
                type="text"
                value={note}
                onChange={(e) => setNote(e.target.value)}
                placeholder="Optional inventory note"
                className="cinder-elevated w-full rounded-lg px-3 py-2 text-sm outline-none focus:border-amber-500"
              />
            </div>
          </div>
          {updateMut.isError && (
            <p className="text-xs text-rose-500">
              {(updateMut.error as Error).message}
            </p>
          )}
          <div className="flex justify-end">
            <button
              type="submit"
              disabled={updateMut.isPending}
              className="inline-flex items-center gap-1.5 rounded-lg bg-amber-500 px-4 py-2 text-xs font-semibold text-slate-950 hover:bg-amber-400 disabled:opacity-60"
            >
              <Save className="h-3.5 w-3.5" />
              {updateMut.isPending ? "Saving..." : "Save Changes"}
            </button>
          </div>
        </form>
      )}

      {/* Read-Only Connection Audits for this Device */}
      {canEdit && (
        <div className="cinder-surface overflow-hidden rounded-xl">
          <div className="cinder-border border-b px-5 py-3">
            <h2 className="text-sm font-semibold">
              Recent Connection Audits (Read-Only)
            </h2>
          </div>
          {auditsQuery.isLoading ? (
            <div className="cinder-muted p-6 text-center text-xs">
              Loading audits...
            </div>
          ) : !auditsQuery.data || auditsQuery.data.data.length === 0 ? (
            <div className="cinder-muted p-6 text-center text-xs">
              No connection audits recorded for this peer yet.
            </div>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs">
                <thead className="cinder-elevated cinder-muted">
                  <tr>
                    <th className="px-4 py-2 font-medium">Source</th>
                    <th className="px-4 py-2 font-medium">Action</th>
                    <th className="px-4 py-2 font-medium">Caller</th>
                    <th className="px-4 py-2 font-medium">Traffic (TX / RX)</th>
                    <th className="px-4 py-2 font-medium">Duration</th>
                    <th className="px-4 py-2 font-medium">When</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[var(--border-hairline)]">
                  {auditsQuery.data.data.map((a) => (
                    <tr key={a.id}>
                      <td className="px-4 py-2 font-mono">{a.source}</td>
                      <td className="px-4 py-2">{a.action || "auth"}</td>
                      <td className="px-4 py-2 font-mono">
                        {a.source_peer_id || a.source_ip || "—"}
                      </td>
                      <td className="px-4 py-2 font-mono">
                        {a.bytes_tx != null || a.bytes_rx != null
                          ? `${formatBytes(a.bytes_tx)} / ${formatBytes(a.bytes_rx)}`
                          : "—"}
                      </td>
                      <td className="px-4 py-2">
                        {formatDurationMs(a.duration_ms)}
                      </td>
                      <td className="cinder-muted px-4 py-2">
                        {formatRelativeTime(a.opened_at)}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>
      )}
    </div>
  );
}
