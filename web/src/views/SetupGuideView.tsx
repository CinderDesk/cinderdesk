import { useState } from "react";
import { useQuery } from "@tanstack/react-query";
import { Activity, Check, Copy, KeyRound, ShieldCheck } from "lucide-react";
import { adminApi } from "../lib/api";
import {
  copyToClipboard,
  formatBytes,
  formatHostPort,
  formatRelativeTime,
  formatRelayEndpoint,
} from "../lib/format";
import { useI18n } from "../i18n";
import { useAuthStore } from "../store/auth";

function CopyRow({ label, value }: { label: string; value: string }) {
  const { t } = useI18n();
  const [copied, setCopied] = useState(false);
  return (
    <div className="cinder-elevated flex items-center justify-between gap-3 rounded-lg px-3.5 py-2.5">
      <div className="min-w-0">
        <div className="cinder-muted text-[11px] font-medium">{label}</div>
        <div className="mt-0.5 truncate font-mono text-xs">{value}</div>
      </div>
      <button
        type="button"
        onClick={() => {
          void copyToClipboard(value).then((ok) => {
            if (ok) {
              setCopied(true);
              window.setTimeout(() => setCopied(false), 1500);
            }
          });
        }}
        className="cinder-surface inline-flex shrink-0 items-center gap-1 rounded-md px-2.5 py-1 text-xs font-medium hover:border-amber-500/50"
      >
        {copied ? (
          <>
            <Check className="h-3.5 w-3.5 text-emerald-500" />
            {t("common.copied")}
          </>
        ) : (
          <>
            <Copy className="h-3.5 w-3.5" />
            {t("common.copy")}
          </>
        )}
      </button>
    </div>
  );
}

export default function SetupGuideView() {
  const { t } = useI18n();
  const user = useAuthStore((s) => s.user);
  const userId = user?.id ?? "anon";
  const canViewOps = user?.role === "admin" || user?.role === "operator";

  const setupQuery = useQuery({
    queryKey: ["setup", userId],
    queryFn: () => adminApi.setup(),
  });

  const sessionsQuery = useQuery({
    queryKey: ["sessions", userId],
    queryFn: () => adminApi.listSessions(),
    enabled: canViewOps,
    refetchInterval: 10_000,
  });

  const secAuditsQuery = useQuery({
    queryKey: ["security-audits", userId],
    queryFn: () => adminApi.listSecurityAudits(20),
    enabled: canViewOps,
  });

  const s = setupQuery.data;
  const host = s?.public_host || window.location.hostname;
  const apiUrl = window.location.origin;
  const idServerValue = s
    ? formatHostPort(host, s.rendezvous_port, 21116)
    : host;
  const relayServerValue = s
    ? formatRelayEndpoint(s.relay_servers[0], host, s.relay_port, 21117)
    : host;
  const stunMode = s?.stun_mode ?? "builtin";
  const serverStunList = s?.stun_servers ?? [];
  const builtinStunHost = formatHostPort(host, s?.rendezvous_port ?? 21116, 0);
  const builtinStun = builtinStunHost ? `stun:${builtinStunHost}` : null;
  const stunServers =
    stunMode === "builtin" &&
    builtinStun &&
    (!s?.public_host || serverStunList.length === 0)
      ? [builtinStun, ...serverStunList.filter((entry) => entry !== builtinStun)]
      : serverStunList;
  const stunValue = stunServers.join(",");
  const stunModeLabel =
    stunMode === "builtin"
      ? t("setup.stunModeBuiltin")
      : stunMode === "custom"
        ? t("setup.stunModeCustom")
        : t("setup.stunModeDisabled");

  return (
    <div className="mx-auto max-w-5xl space-y-5">
      <div>
        <h1 className="text-xl font-semibold tracking-tight">
          {t("setup.title")}
        </h1>
        <p className="cinder-muted text-xs">{t("setup.subtitle")}</p>
      </div>

      {/* RustDesk Client Configuration Card */}
      <div className="cinder-surface space-y-3 rounded-xl p-5">
        <div className="flex items-center gap-2 text-sm font-semibold">
          <KeyRound className="h-4 w-4 text-amber-500" />
          <span>{t("setup.paramsTitle")}</span>
        </div>

        {setupQuery.isLoading || !s ? (
          <div className="cinder-muted py-4 text-xs">{t("setup.loading")}</div>
        ) : (
          <div className="space-y-3">
            <div className="grid gap-3 sm:grid-cols-2">
              <CopyRow label={t("setup.idServer")} value={idServerValue} />
              <CopyRow label={t("setup.relayServer")} value={relayServerValue} />
              <CopyRow label={t("setup.apiServer")} value={apiUrl} />
              <CopyRow label={t("setup.publicKey")} value={s.public_key} />
            </div>
            {stunValue ? (
              <div className="space-y-1">
                <CopyRow
                  label={`${t("setup.stunServer")} · ${stunModeLabel}`}
                  value={stunValue}
                />
                <p className="cinder-muted px-1 text-[11px]">
                  {t("setup.stunHint")}
                </p>
              </div>
            ) : (
              <div className="cinder-elevated flex items-center justify-between gap-3 rounded-lg px-3.5 py-2.5">
                <div className="min-w-0">
                  <div className="cinder-muted text-[11px] font-medium">
                    {t("setup.stunServer")}
                  </div>
                  <div className="cinder-muted mt-0.5 text-xs">
                    {stunModeLabel}
                  </div>
                </div>
              </div>
            )}
          </div>
        )}
      </div>

      {/* Read-Only Active Relay Sessions (M2 strictly read-only) */}
      {canViewOps && (
        <div className="cinder-surface overflow-hidden rounded-xl">
          <div className="cinder-border flex items-center justify-between border-b px-5 py-3">
            <div className="flex items-center gap-2 text-sm font-semibold">
              <Activity className="h-4 w-4 text-emerald-500" />
              <span>{t("sessions.title")}</span>
            </div>
            <span className="cinder-muted text-xs">
              {t("sessions.activeCount", {
                count: sessionsQuery.data?.total ?? 0,
              })}
            </span>
          </div>
          {!sessionsQuery.data || sessionsQuery.data.data.length === 0 ? (
            <div className="cinder-muted p-6 text-center text-xs">
              {t("sessions.empty")}
            </div>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs">
                <thead className="cinder-elevated cinder-muted">
                  <tr>
                    <th className="px-4 py-2 font-medium">
                      {t("sessions.colTargetPeer")}
                    </th>
                    <th className="px-4 py-2 font-medium">
                      {t("setup.colSourceIp")}
                    </th>
                    <th className="px-4 py-2 font-medium">
                      {t("sessions.colTxRx")}
                    </th>
                    <th className="px-4 py-2 font-medium">
                      {t("sessions.colStarted")}
                    </th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[var(--border-hairline)]">
                  {sessionsQuery.data.data.map((sess) => (
                    <tr key={sess.session_id}>
                      <td className="px-4 py-2.5 font-mono">
                        {sess.target_peer_id}
                      </td>
                      <td className="px-4 py-2.5 font-mono">{sess.source_ip}</td>
                      <td className="px-4 py-2.5 font-mono">
                        {formatBytes(sess.bytes_tx)} / {formatBytes(sess.bytes_rx)}
                      </td>
                      <td className="cinder-muted px-4 py-2.5">
                        {formatRelativeTime(sess.started_at, t)}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>
      )}

      {/* Read-Only Recent Security Audit Logs */}
      {canViewOps && (
        <div className="cinder-surface overflow-hidden rounded-xl">
          <div className="cinder-border flex items-center gap-2 border-b px-5 py-3 text-sm font-semibold">
            <ShieldCheck className="h-4 w-4 text-amber-500" />
            <span>{t("setup.recentSecurityTitle")}</span>
          </div>
          {!secAuditsQuery.data || secAuditsQuery.data.data.length === 0 ? (
            <div className="cinder-muted p-6 text-center text-xs">
              {t("setup.noSecurityEvents")}
            </div>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs">
                <thead className="cinder-elevated cinder-muted">
                  <tr>
                    <th className="px-4 py-2 font-medium">
                      {t("audits.colEvent")}
                    </th>
                    <th className="px-4 py-2 font-medium">
                      {t("audits.colActor")}
                    </th>
                    <th className="px-4 py-2 font-medium">
                      {t("audits.colIp")}
                    </th>
                    <th className="px-4 py-2 font-medium">
                      {t("audits.colTarget")}
                    </th>
                    <th className="px-4 py-2 font-medium">
                      {t("device.colWhen")}
                    </th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[var(--border-hairline)]">
                  {secAuditsQuery.data.data.map((ev) => (
                    <tr key={ev.id}>
                      <td className="px-4 py-2 font-mono">{ev.event_type}</td>
                      <td className="px-4 py-2">{ev.actor_username || "—"}</td>
                      <td className="px-4 py-2 font-mono">
                        {ev.actor_ip || "—"}
                      </td>
                      <td className="px-4 py-2 font-mono">
                        {ev.target_id || "—"}
                      </td>
                      <td className="cinder-muted px-4 py-2">
                        {formatRelativeTime(ev.created_at, t)}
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
