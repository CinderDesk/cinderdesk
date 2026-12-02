import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Activity, AlertTriangle, Ban, RefreshCw } from "lucide-react";
import { ApiError, adminApi } from "../lib/api";
import { formatBytes, formatRelativeTime } from "../lib/format";
import { useI18n } from "../i18n";
import { useAuthStore } from "../store/auth";

export default function SessionsView() {
  const { t } = useI18n();
  const queryClient = useQueryClient();
  const user = useAuthStore((s) => s.user);
  const userId = user?.id ?? "anon";
  const canOperate = user?.role === "admin" || user?.role === "operator";

  const [notice, setNotice] = useState<{
    kind: "ok" | "warn" | "err";
    text: string;
  } | null>(null);
  const [kickingId, setKickingId] = useState<string | null>(null);

  const sessionsQuery = useQuery({
    queryKey: ["sessions", userId],
    queryFn: () => adminApi.listSessions(),
    enabled: canOperate,
    refetchInterval: 10_000,
  });

  const kickMut = useMutation({
    mutationFn: (sessionId: string) => adminApi.kickSession(sessionId),
    onMutate: (sessionId) => {
      setKickingId(sessionId);
      setNotice(null);
    },
    onSuccess: (res) => {
      if (res.audit_recorded) {
        setNotice({
          kind: "ok",
          text: t("sessions.kickOk", { sessionId: res.session_id }),
        });
      } else {
        setNotice({
          kind: "warn",
          text: t("sessions.kickAuditWarn", { sessionId: res.session_id }),
        });
      }
      void queryClient.invalidateQueries({ queryKey: ["sessions", userId] });
      void queryClient.invalidateQueries({ queryKey: ["overview", userId] });
    },
    onError: (err) => {
      if (err instanceof ApiError && err.status === 404) {
        setNotice({
          kind: "warn",
          text: t("sessions.kickAlreadyClosed"),
        });
        void queryClient.invalidateQueries({ queryKey: ["sessions", userId] });
      } else {
        setNotice({
          kind: "err",
          text:
            err instanceof ApiError ? err.message : t("sessions.kickFailed"),
        });
      }
    },
    onSettled: () => {
      setKickingId(null);
    },
  });

  if (!canOperate) {
    return (
      <div className="cinder-surface mx-auto max-w-3xl rounded-xl p-10 text-center text-sm text-rose-500">
        {t("sessions.noPermission")}
      </div>
    );
  }

  const sessions = sessionsQuery.data?.data ?? [];

  return (
    <div className="mx-auto max-w-5xl space-y-5">
      <div className="flex flex-wrap items-end justify-between gap-3">
        <div>
          <h1 className="text-xl font-semibold tracking-tight">
            {t("sessions.title")}
          </h1>
          <p className="cinder-muted text-xs">{t("sessions.subtitle")}</p>
        </div>
        <button
          type="button"
          onClick={() => void sessionsQuery.refetch()}
          className="cinder-elevated inline-flex items-center gap-1.5 rounded-lg px-3 py-1.5 text-xs font-medium hover:border-amber-500/40"
        >
          <RefreshCw
            className={`h-3.5 w-3.5 ${sessionsQuery.isFetching ? "animate-spin" : ""}`}
          />
          {t("common.refresh")}
        </button>
      </div>

      {notice && (
        <div
          role={notice.kind === "err" ? "alert" : "status"}
          className={`flex items-start gap-2 rounded-xl border px-4 py-3 text-xs ${
            notice.kind === "ok"
              ? "border-emerald-500/30 bg-emerald-500/10 text-emerald-700 dark:text-emerald-300"
              : notice.kind === "warn"
                ? "border-amber-500/30 bg-amber-500/10 text-amber-700 dark:text-amber-300"
                : "border-rose-500/30 bg-rose-500/10 text-rose-600 dark:text-rose-300"
          }`}
        >
          {notice.kind === "warn" && (
            <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0" />
          )}
          <span>{notice.text}</span>
        </div>
      )}

      <div className="cinder-surface overflow-hidden rounded-xl">
        <div className="cinder-border flex items-center justify-between border-b px-5 py-3">
          <div className="flex items-center gap-2 text-sm font-semibold">
            <Activity className="h-4 w-4 text-emerald-500" />
            <span>{t("sessions.liveRelays")}</span>
          </div>
          <span className="cinder-muted text-xs tabular-nums">
            {t("sessions.activeCount", { count: sessions.length })}
          </span>
        </div>

        {sessionsQuery.isLoading ? (
          <div className="cinder-muted p-10 text-center text-sm">
            {t("sessions.loading")}
          </div>
        ) : sessions.length === 0 ? (
          <div className="cinder-muted p-10 text-center text-xs">
            {t("sessions.empty")}
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="cinder-elevated cinder-muted">
                <tr>
                  <th className="px-4 py-2.5 font-medium">
                    {t("sessions.colTargetPeer")}
                  </th>
                  <th className="px-4 py-2.5 font-medium">
                    {t("sessions.colSource")}
                  </th>
                  <th className="px-4 py-2.5 font-medium">
                    {t("sessions.colTxRx")}
                  </th>
                  <th className="px-4 py-2.5 font-medium">
                    {t("sessions.colStarted")}
                  </th>
                  <th className="px-4 py-2.5 text-right font-medium">
                    {t("sessions.colAction")}
                  </th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[var(--border-hairline)]">
                {sessions.map((sess) => (
                  <tr key={sess.session_id}>
                    <td className="px-4 py-3">
                      <div className="font-mono font-semibold">
                        {sess.target_peer_id}
                      </div>
                      <div className="cinder-muted font-mono text-[11px]">
                        {sess.session_id.slice(0, 8)}…
                      </div>
                    </td>
                    <td className="px-4 py-3">
                      <div className="flex flex-wrap items-center gap-1.5">
                        <span className="font-mono">{sess.source_ip}</span>
                        {sess.session_correlation_id && (
                          <span className="rounded bg-amber-500/15 px-1.5 py-0.5 text-[10px] font-medium text-amber-700 dark:text-amber-300">
                            {t("sessions.webClientBadge")}
                          </span>
                        )}
                      </div>
                      {sess.source_peer_id && (
                        <div className="cinder-muted font-mono text-[11px]">
                          peer {sess.source_peer_id}
                        </div>
                      )}
                      {sess.actor_user_id && (
                        <div className="cinder-muted font-mono text-[11px]">
                          actor {sess.actor_user_id.slice(0, 8)}…
                        </div>
                      )}
                      {sess.session_correlation_id && (
                        <div
                          className="cinder-muted font-mono text-[11px]"
                          title={sess.session_correlation_id}
                        >
                          corr {sess.session_correlation_id.slice(0, 8)}…
                        </div>
                      )}
                    </td>
                    <td className="px-4 py-3 font-mono">
                      {formatBytes(sess.bytes_tx)} / {formatBytes(sess.bytes_rx)}
                    </td>
                    <td className="cinder-muted px-4 py-3">
                      {formatRelativeTime(sess.started_at, t)}
                    </td>
                    <td className="px-4 py-3 text-right">
                      {sess.can_kick ? (
                        <button
                          type="button"
                          disabled={kickingId === sess.session_id}
                          onClick={() => {
                            if (
                              window.confirm(
                                t("sessions.confirmKick", {
                                  peerId: sess.target_peer_id,
                                }),
                              )
                            ) {
                              kickMut.mutate(sess.session_id);
                            }
                          }}
                          className="inline-flex items-center gap-1 rounded-lg border border-rose-500/30 bg-rose-500/10 px-2.5 py-1 text-[11px] font-medium text-rose-600 hover:bg-rose-500/20 disabled:opacity-50 dark:text-rose-300"
                        >
                          <Ban className="h-3 w-3" />
                          {kickingId === sess.session_id
                            ? t("sessions.kicking")
                            : t("sessions.kick")}
                        </button>
                      ) : (
                        <span className="cinder-muted text-[11px]">
                          {t("common.readOnly")}
                        </span>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </div>
  );
}
