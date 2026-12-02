import { useEffect, useRef, useState, type FormEvent } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import {
  Check,
  ChevronLeft,
  ChevronRight,
  Copy,
  KeyRound,
  RefreshCw,
  Shield,
  SlidersHorizontal,
  Trash2,
  UserPlus,
  X,
} from "lucide-react";
import OidcProvidersPanel from "../components/OidcProvidersPanel";
import { PasswordStrengthMeter } from "../components/PasswordStrengthMeter";
import { useI18n } from "../i18n";
import { ApiError, adminApi } from "../lib/api";
import { formatRelativeTime } from "../lib/format";
import {
  DEFAULT_PASSWORD_POLICY,
  type PasswordPolicy,
  generateTemporaryPassword,
} from "../lib/passwordPolicy";
import { reconcileSavedPasswordPolicy } from "../lib/settingsPatch";
import { type AdminUser, useAuthStore } from "../store/auth";

const USERS_PAGE_SIZE = 100;

export default function UsersView() {
  const { t } = useI18n();
  const queryClient = useQueryClient();
  const currentUser = useAuthStore((s) => s.user);
  const userId = currentUser?.id ?? "anon";
  const [page, setPage] = useState(1);

  const usersQuery = useQuery({
    queryKey: ["users", userId, page],
    queryFn: () => adminApi.listUsers(undefined, page, USERS_PAGE_SIZE),
    enabled: currentUser?.role === "admin",
  });

  const settingsQuery = useQuery({
    queryKey: ["settings", userId],
    queryFn: () => adminApi.getSettings(),
    enabled: currentUser?.role === "admin",
  });

  const activePolicy =
    settingsQuery.data?.["auth.password_policy"] ?? DEFAULT_PASSWORD_POLICY;

  // M2-11: Automatically clamp back to the last valid page if deleting the final user
  // on page N shrinks total pages below N.
  useEffect(() => {
    if (!usersQuery.data) return;
    const maxPage = Math.max(
      1,
      Math.ceil(usersQuery.data.total / USERS_PAGE_SIZE),
    );
    if (page > maxPage) {
      setPage(maxPage);
    }
  }, [usersQuery.data, page]);

  // Create User form state
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [showCreatePassword, setShowCreatePassword] = useState(false);
  const [mustChangePassword, setMustChangePassword] = useState(true);
  const [displayName, setDisplayName] = useState("");
  const [role, setRole] = useState<"admin" | "operator" | "user">("user");
  const [formError, setFormError] = useState<string | null>(null);
  const [createdBanner, setCreatedBanner] = useState<{
    username: string;
    password: string;
    mustChange: boolean;
  } | null>(null);
  const [copiedSecret, setCopiedSecret] = useState(false);

  // Reset Password dialog state
  const [resetTarget, setResetTarget] = useState<AdminUser | null>(null);
  const [resetMode, setResetMode] = useState<"generate" | "custom">("generate");
  const [resetCustomPassword, setResetCustomPassword] = useState("");
  const [resetMustChange, setResetMustChange] = useState(true);
  const [resetError, setResetError] = useState<string | null>(null);
  const [resetResult, setResetResult] = useState<{
    username: string;
    temporaryPassword: string | null;
    mustChange: boolean;
  } | null>(null);

  // Password policy editor state (A02: never initialize editable state from hardcoded defaults
  // before server settings load, and reconcile save responses against live in-flight edits).
  const [policyDraft, setPolicyDraft] = useState<PasswordPolicy | null>(null);
  const [policyDirty, setPolicyDirty] = useState(false);
  const policyDraftRef = useRef<PasswordPolicy | null>(null);
  policyDraftRef.current = policyDraft;
  const [policyMessage, setPolicyMessage] = useState<{
    kind: "ok" | "err";
    text: string;
  } | null>(null);

  useEffect(() => {
    const serverPolicy = settingsQuery.data?.["auth.password_policy"];
    if (!serverPolicy) return;
    if (!policyDirty || policyDraftRef.current === null) {
      setPolicyDraft({ ...serverPolicy });
    }
  }, [settingsQuery.data, policyDirty]);

  const createMut = useMutation({
    mutationFn: () =>
      adminApi.createUser({
        username: username.trim(),
        password,
        role,
        display_name: displayName.trim() || undefined,
        must_change_password: mustChangePassword,
      }),
    onSuccess: (created) => {
      const issuedPassword = password;
      const issuedMustChange = mustChangePassword;
      setCreatedBanner({
        username: created.username,
        password: issuedPassword,
        mustChange: issuedMustChange,
      });
      setCopiedSecret(false);
      setUsername("");
      setPassword("");
      setShowCreatePassword(false);
      setMustChangePassword(true);
      setDisplayName("");
      setRole("user");
      setFormError(null);
      void queryClient.invalidateQueries({ queryKey: ["users", userId] });
    },
    onError: (err) => {
      setFormError(err instanceof ApiError ? err.message : t("users.errCreate"));
    },
  });

  const updateUserMut = useMutation({
    mutationFn: ({
      id,
      patch,
    }: {
      id: string;
      patch: { is_active?: boolean; role?: "admin" | "operator" | "user" };
    }) => adminApi.updateUser(id, patch),
    onSuccess: () => {
      void queryClient.invalidateQueries({ queryKey: ["users", userId] });
    },
  });

  const resetPasswordMut = useMutation({
    mutationFn: (vars: {
      id: string;
      username: string;
      mode: "generate" | "custom";
      password: string;
      mustChange: boolean;
    }) =>
      adminApi.resetUserPassword(
        vars.id,
        vars.mode === "generate"
          ? { generate_temporary: true, must_change_password: true }
          : { password: vars.password, must_change_password: vars.mustChange },
      ),
    onSuccess: (res, vars) => {
      setResetError(null);
      setResetResult({
        username: vars.username,
        temporaryPassword:
          res.temporary_password ??
          (vars.mode === "custom" ? vars.password : null),
        mustChange: res.user.must_change_password,
      });
      setCopiedSecret(false);
      void queryClient.invalidateQueries({ queryKey: ["users", userId] });
    },
    onError: (err) => {
      setResetError(err instanceof ApiError ? err.message : t("users.errReset"));
    },
  });

  const savePolicyMut = useMutation({
    mutationFn: (nextPolicy: PasswordPolicy) =>
      adminApi.patchSettings({ "auth.password_policy": nextPolicy }),
    onSuccess: (updated, submittedPolicy) => {
      // N03: Synchronously update the query cache BEFORE clearing dirty state so the
      // settings sync effect never briefly reverts the form draft to stale pre-save data.
      queryClient.setQueryData(["settings", userId], updated);
      const reconciled = reconcileSavedPasswordPolicy(
        updated["auth.password_policy"],
        policyDraftRef.current,
        submittedPolicy,
      );
      policyDraftRef.current = reconciled.draft;
      setPolicyDraft(reconciled.draft);
      setPolicyDirty(reconciled.dirty);
      setPolicyMessage({
        kind: "ok",
        text: reconciled.dirty
          ? t("users.policySavedMoreEdits")
          : t("users.policySaved"),
      });
      void queryClient.invalidateQueries({ queryKey: ["settings", userId] });
      void queryClient.invalidateQueries({
        queryKey: ["auth-password-policy"],
      });
    },
    onError: (err) => {
      setPolicyMessage({
        kind: "err",
        text:
          err instanceof ApiError ? err.message : t("users.errSavePolicy"),
      });
    },
  });

  const deleteMut = useMutation({
    mutationFn: (id: string) => adminApi.deleteUser(id),
    onSuccess: () => {
      void queryClient.invalidateQueries({ queryKey: ["users", userId] });
    },
  });

  const reset2faMut = useMutation({
    mutationFn: (id: string) => adminApi.resetUser2fa(id),
    onSuccess: () => {
      void queryClient.invalidateQueries({ queryKey: ["users", userId] });
    },
  });

  if (currentUser?.role !== "admin") {
    return (
      <div className="cinder-surface mx-auto max-w-3xl rounded-xl p-10 text-center text-sm text-rose-500">
        {t("users.noPermission")}
      </div>
    );
  }

  const copyText = async (value: string) => {
    try {
      await navigator.clipboard.writeText(value);
      setCopiedSecret(true);
    } catch {
      // Clipboard API may be restricted on plain HTTP remote hosts
    }
  };

  const handleCreate = (e: FormEvent) => {
    e.preventDefault();
    setFormError(null);
    if (!username.trim() || !password) {
      setFormError(t("users.errRequired"));
      return;
    }
    // R08: PasswordStrengthMeter provides advisory pre-check; the Rust backend is authoritative
    // across browser Unicode versions so valid server passwords are never blocked client-side.
    createMut.mutate();
  };

  const openResetDialog = (target: AdminUser) => {
    setResetTarget(target);
    setResetMode("generate");
    setResetCustomPassword("");
    setResetMustChange(true);
    setResetError(null);
    setResetResult(null);
    setCopiedSecret(false);
  };

  const handleResetSubmit = (e: FormEvent) => {
    e.preventDefault();
    if (!resetTarget) return;
    setResetError(null);
    if (resetMode === "custom" && !resetCustomPassword) {
      setResetError(t("users.errEnterNewPw"));
      return;
    }
    resetPasswordMut.mutate({
      id: resetTarget.id,
      username: resetTarget.username,
      mode: resetMode,
      password: resetCustomPassword,
      mustChange: resetMustChange,
    });
  };

  const roleLabel = (r: "admin" | "operator" | "user") => {
    if (r === "admin") return t("common.roleAdmin");
    if (r === "operator") return t("common.roleOperator");
    return t("common.roleUser");
  };

  return (
    <div className="mx-auto max-w-5xl space-y-5">
      <div>
        <h1 className="text-xl font-semibold tracking-tight">
          {t("users.title")}
        </h1>
        <p className="cinder-muted text-xs">{t("users.subtitle")}</p>
      </div>

      {/* Create User Form */}
      <form
        onSubmit={handleCreate}
        className="cinder-surface space-y-3 rounded-xl p-4"
      >
        <div className="grid gap-3 sm:grid-cols-5">
          <input
            type="text"
            required
            value={username}
            onChange={(e) => setUsername(e.target.value)}
            placeholder={t("users.usernamePlaceholder")}
            className="cinder-elevated rounded-lg px-3 py-2 text-xs outline-none focus:border-amber-500"
          />
          <div className="cinder-elevated flex items-center gap-1 rounded-lg px-2 py-1 focus-within:border-amber-500">
            <input
              type={showCreatePassword ? "text" : "password"}
              required
              minLength={8}
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              placeholder={
                mustChangePassword
                  ? t("users.tempPasswordPlaceholder")
                  : t("users.passwordPlaceholder")
              }
              className="w-full min-w-0 bg-transparent px-1 py-1 text-xs outline-none"
            />
            <button
              type="button"
              title={t("users.generateTempPwTitle")}
              onClick={() => {
                setPassword(generateTemporaryPassword(username.trim()));
                setMustChangePassword(true);
                setShowCreatePassword(true);
              }}
              className="cinder-muted shrink-0 rounded p-1 hover:bg-amber-500/15 hover:text-amber-500"
              aria-label={t("users.generateTempPwLabel")}
            >
              <RefreshCw className="h-3.5 w-3.5" />
            </button>
          </div>
          <input
            type="text"
            value={displayName}
            onChange={(e) => setDisplayName(e.target.value)}
            placeholder={t("users.displayNamePlaceholder")}
            className="cinder-elevated rounded-lg px-3 py-2 text-xs outline-none focus:border-amber-500"
          />
          <select
            aria-label={t("users.roleLabel")}
            value={role}
            onChange={(e) =>
              setRole(e.target.value as "admin" | "operator" | "user")
            }
            className="cinder-elevated rounded-lg px-3 py-2 text-xs outline-none"
          >
            <option value="user">{t("common.roleUser")}</option>
            <option value="operator">{t("common.roleOperator")}</option>
            <option value="admin">{t("common.roleAdmin")}</option>
          </select>
          <button
            type="submit"
            disabled={createMut.isPending || !username.trim() || !password}
            className="inline-flex items-center justify-center gap-1.5 rounded-lg bg-amber-500 px-3 py-2 text-xs font-semibold text-slate-950 hover:bg-amber-400 disabled:opacity-50"
          >
            <UserPlus className="h-3.5 w-3.5" />
            {t("users.createUser")}
          </button>
        </div>

        <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
          <label className="inline-flex cursor-pointer items-center gap-2">
            <input
              type="checkbox"
              checked={mustChangePassword}
              onChange={(e) => setMustChangePassword(e.target.checked)}
              className="h-3.5 w-3.5 accent-amber-500"
            />
            <span>{t("users.requirePwChangeFirstLogin")}</span>
          </label>
          <button
            type="button"
            onClick={() => setShowCreatePassword((v) => !v)}
            className="cinder-muted text-[11px] hover:text-[var(--text-primary)]"
          >
            {showCreatePassword
              ? t("users.hidePassword")
              : t("users.showPassword")}
          </button>
        </div>

        {password.length > 0 && (
          <PasswordStrengthMeter
            password={password}
            username={username.trim()}
            policy={activePolicy}
            mode={mustChangePassword ? "temporary" : "long_term"}
          />
        )}

        {formError && <p className="text-xs text-rose-500">{formError}</p>}

        {createdBanner && (
          <div className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-emerald-500/30 bg-emerald-500/10 px-3 py-2 text-xs text-emerald-700 dark:text-emerald-300">
            <div>
              {t("users.createdPrefix", { username: createdBanner.username })}{" "}
              <code className="rounded bg-black/15 px-1.5 py-0.5 font-mono font-semibold dark:bg-white/10">
                {createdBanner.password}
              </code>
              {createdBanner.mustChange && t("users.createdMustChange")}
            </div>
            <div className="flex items-center gap-2">
              <button
                type="button"
                onClick={() => void copyText(createdBanner.password)}
                className="inline-flex items-center gap-1 rounded bg-emerald-600/20 px-2 py-1 text-[11px] font-medium hover:bg-emerald-600/30"
              >
                {copiedSecret ? (
                  <Check className="h-3 w-3" />
                ) : (
                  <Copy className="h-3 w-3" />
                )}
                {copiedSecret ? t("common.copied") : t("common.copy")}
              </button>
              <button
                type="button"
                onClick={() => setCreatedBanner(null)}
                className="rounded p-1 hover:bg-black/10"
                aria-label={t("users.dismissBanner")}
              >
                <X className="h-3.5 w-3.5" />
              </button>
            </div>
          </div>
        )}
      </form>

      {/* Users Table */}
      <div className="cinder-surface overflow-hidden rounded-xl">
        {usersQuery.isLoading ? (
          <div className="cinder-muted p-10 text-center text-sm">
            {t("users.loading")}
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="cinder-elevated cinder-muted">
                <tr>
                  <th className="px-4 py-2.5 font-medium">
                    {t("users.colUser")}
                  </th>
                  <th className="px-4 py-2.5 font-medium">
                    {t("users.colRole")}
                  </th>
                  <th className="px-4 py-2.5 font-medium">
                    {t("users.colStatus")}
                  </th>
                  <th className="px-4 py-2.5 font-medium">
                    {t("users.colLastLogin")}
                  </th>
                  <th className="px-4 py-2.5 font-medium text-right">
                    {t("common.actions")}
                  </th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[var(--border-hairline)]">
                {(usersQuery.data?.data ?? []).map((u) => {
                  const isSelf = u.id === currentUser.id;
                  return (
                    <tr key={u.id}>
                      <td className="px-4 py-3">
                        <div className="font-semibold">
                          {u.display_name || u.username}
                        </div>
                        <div className="cinder-muted font-mono text-[11px]">
                          @{u.username}
                        </div>
                      </td>
                      <td className="px-4 py-3">
                        {isSelf ? (
                          <span className="cinder-elevated inline-flex items-center gap-1 rounded px-2 py-0.5 text-[11px] font-medium uppercase">
                            <Shield className="h-3 w-3 text-amber-500" />
                            {roleLabel(u.role)}
                          </span>
                        ) : (
                          <select
                            aria-label={t("users.roleForUser", {
                              username: u.username,
                            })}
                            value={u.role}
                            disabled={updateUserMut.isPending}
                            onChange={(e) =>
                              updateUserMut.mutate({
                                id: u.id,
                                patch: {
                                  role: e.target.value as
                                    | "admin"
                                    | "operator"
                                    | "user",
                                },
                              })
                            }
                            className="cinder-elevated rounded px-2 py-1 text-[11px] font-medium uppercase outline-none"
                          >
                            <option value="user">{t("common.roleUser")}</option>
                            <option value="operator">
                              {t("common.roleOperator")}
                            </option>
                            <option value="admin">
                              {t("common.roleAdmin")}
                            </option>
                          </select>
                        )}
                      </td>
                      <td className="px-4 py-3">
                        <div className="flex flex-wrap items-center gap-1.5">
                          <span
                            className={`inline-flex rounded-full px-2 py-0.5 text-[11px] font-medium ${
                              u.is_active
                                ? "bg-emerald-500/15 text-emerald-600 dark:text-emerald-300"
                                : "bg-rose-500/15 text-rose-600 dark:text-rose-300"
                            }`}
                          >
                            {u.is_active
                              ? t("common.active")
                              : t("common.disabled")}
                          </span>
                          {u.must_change_password && (
                            <span className="inline-flex rounded-full bg-amber-500/15 px-2 py-0.5 text-[11px] font-medium text-amber-700 dark:text-amber-300">
                              {t("users.pwResetPending")}
                            </span>
                          )}
                        </div>
                      </td>
                      <td className="cinder-muted px-4 py-3">
                        {formatRelativeTime(u.last_login_at, t)}
                      </td>
                      <td className="px-4 py-3 text-right">
                        <div className="inline-flex items-center gap-2">
                          {!isSelf && u.totp_enabled && (
                            <button
                              type="button"
                              disabled={reset2faMut.isPending}
                              onClick={() => {
                                if (
                                  window.confirm(
                                    t("users.confirmReset2fa", {
                                      username: u.username,
                                    }),
                                  )
                                ) {
                                  reset2faMut.mutate(u.id);
                                }
                              }}
                              className="cinder-elevated inline-flex items-center gap-1 rounded px-2.5 py-1 text-[11px] font-medium hover:border-amber-500/50"
                            >
                              <Shield className="h-3 w-3 text-amber-500" />
                              {t("users.reset2fa")}
                            </button>
                          )}
                          {!isSelf && (
                            <button
                              type="button"
                              onClick={() => openResetDialog(u)}
                              className="cinder-elevated inline-flex items-center gap-1 rounded px-2.5 py-1 text-[11px] font-medium hover:border-amber-500/50"
                            >
                              <KeyRound className="h-3 w-3 text-amber-500" />
                              {t("users.resetPassword")}
                            </button>
                          )}
                          {!isSelf && (
                            <button
                              type="button"
                              onClick={() =>
                                updateUserMut.mutate({
                                  id: u.id,
                                  patch: { is_active: !u.is_active },
                                })
                              }
                              className="cinder-elevated rounded px-2.5 py-1 text-[11px] font-medium hover:border-amber-500/50"
                            >
                              {u.is_active
                                ? t("common.disable")
                                : t("common.enable")}
                            </button>
                          )}
                          {!isSelf && (
                            <button
                              type="button"
                              onClick={() => {
                                if (
                                  window.confirm(
                                    t("users.confirmDelete", {
                                      username: u.username,
                                    }),
                                  )
                                ) {
                                  deleteMut.mutate(u.id);
                                }
                              }}
                              className="cinder-muted rounded p-1 hover:bg-rose-500/10 hover:text-rose-500"
                              aria-label={t("users.deleteUserLabel", {
                                username: u.username,
                              })}
                            >
                              <Trash2 className="h-3.5 w-3.5" />
                            </button>
                          )}
                        </div>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
        {usersQuery.data && usersQuery.data.total > USERS_PAGE_SIZE && (
          <div className="cinder-border flex items-center justify-between border-t px-4 py-2.5 text-xs">
            <span className="cinder-muted">
              {t("users.pageFooter", {
                page,
                totalPages: Math.ceil(usersQuery.data.total / USERS_PAGE_SIZE),
                total: usersQuery.data.total,
              })}
            </span>
            <div className="flex items-center gap-2">
              <button
                type="button"
                disabled={page <= 1}
                onClick={() => setPage((p) => Math.max(1, p - 1))}
                className="cinder-elevated inline-flex items-center gap-1 rounded-md px-2.5 py-1 disabled:opacity-40"
              >
                <ChevronLeft className="h-3.5 w-3.5" />
                {t("common.prev")}
              </button>
              <button
                type="button"
                disabled={
                  page >= Math.ceil(usersQuery.data.total / USERS_PAGE_SIZE)
                }
                onClick={() => setPage((p) => p + 1)}
                className="cinder-elevated inline-flex items-center gap-1 rounded-md px-2.5 py-1 disabled:opacity-40"
              >
                {t("common.next")}
                <ChevronRight className="h-3.5 w-3.5" />
              </button>
            </div>
          </div>
        )}
      </div>

      {/* Password Policy Settings Card */}
      <div className="cinder-surface space-y-4 rounded-xl p-5">
        <div className="flex items-center justify-between gap-2">
          <div className="flex items-center gap-2">
            <SlidersHorizontal className="h-4 w-4 text-amber-500" />
            <div>
              <h2 className="text-sm font-semibold">
                {t("users.policyTitle")}
              </h2>
              <p className="cinder-muted text-[11px]">
                {t("users.policyDesc")}
              </p>
            </div>
          </div>
        </div>

        {settingsQuery.isError ? (
          <div
            role="alert"
            className="flex flex-wrap items-center justify-between gap-3 rounded-lg border border-rose-500/30 bg-rose-500/10 px-3 py-2.5 text-xs text-rose-600 dark:text-rose-300"
          >
            <span>{t("users.policyLoadError")}</span>
            <button
              type="button"
              onClick={() => void settingsQuery.refetch()}
              className="cinder-elevated rounded-md px-2.5 py-1 text-[11px] font-medium"
            >
              {t("common.retry")}
            </button>
          </div>
        ) : !settingsQuery.isSuccess || !policyDraft ? (
          <div className="cinder-muted py-4 text-xs">
            {t("users.policyLoading")}
          </div>
        ) : (
          <>
            <div className="grid gap-4 sm:grid-cols-2">
              <div>
                <label
                  htmlFor="policy-min-length"
                  className="mb-1 block text-xs font-medium"
                >
                  {t("users.minLengthLabel")}
                </label>
                <input
                  id="policy-min-length"
                  type="number"
                  min={8}
                  max={64}
                  value={policyDraft.min_length}
                  onChange={(e) => {
                    setPolicyDirty(true);
                    setPolicyMessage(null);
                    setPolicyDraft((p) =>
                      p
                        ? {
                            ...p,
                            min_length: Number(e.target.value) || 8,
                          }
                        : p,
                    );
                  }}
                  className="cinder-elevated w-full rounded-lg px-3 py-2 text-xs outline-none focus:border-amber-500"
                />
              </div>

              <div>
                <label
                  htmlFor="policy-min-classes"
                  className="mb-1 block text-xs font-medium"
                >
                  {t("users.minClassesLabel")}
                </label>
                <select
                  id="policy-min-classes"
                  value={policyDraft.min_char_classes}
                  onChange={(e) => {
                    setPolicyDirty(true);
                    setPolicyMessage(null);
                    setPolicyDraft((p) =>
                      p
                        ? {
                            ...p,
                            min_char_classes: Number(e.target.value),
                          }
                        : p,
                    );
                  }}
                  className="cinder-elevated w-full rounded-lg px-3 py-2 text-xs outline-none"
                >
                  <option value={1}>{t("users.class1")}</option>
                  <option value={2}>{t("users.class2")}</option>
                  <option value={3}>{t("users.class3")}</option>
                  <option value={4}>{t("users.class4")}</option>
                </select>
              </div>
            </div>

            <div className="flex flex-wrap gap-5 text-xs">
              <label className="inline-flex cursor-pointer items-center gap-2">
                <input
                  type="checkbox"
                  checked={policyDraft.forbid_username}
                  onChange={(e) => {
                    setPolicyDirty(true);
                    setPolicyMessage(null);
                    setPolicyDraft((p) =>
                      p
                        ? {
                            ...p,
                            forbid_username: e.target.checked,
                          }
                        : p,
                    );
                  }}
                  className="h-3.5 w-3.5 accent-amber-500"
                />
                <span>{t("users.forbidUsername")}</span>
              </label>

              <label className="inline-flex cursor-pointer items-center gap-2">
                <input
                  type="checkbox"
                  checked={policyDraft.reject_common_passwords}
                  onChange={(e) => {
                    setPolicyDirty(true);
                    setPolicyMessage(null);
                    setPolicyDraft((p) =>
                      p
                        ? {
                            ...p,
                            reject_common_passwords: e.target.checked,
                          }
                        : p,
                    );
                  }}
                  className="h-3.5 w-3.5 accent-amber-500"
                />
                <span>{t("users.rejectCommon")}</span>
              </label>
            </div>

            {policyMessage && (
              <div
                role={policyMessage.kind === "err" ? "alert" : "status"}
                className={`rounded-lg border px-3 py-2 text-xs ${
                  policyMessage.kind === "ok"
                    ? "border-emerald-500/30 bg-emerald-500/10 text-emerald-700 dark:text-emerald-300"
                    : "border-rose-500/30 bg-rose-500/10 text-rose-600 dark:text-rose-300"
                }`}
              >
                {policyMessage.text}
              </div>
            )}

            <div className="flex justify-end">
              <button
                type="button"
                disabled={!policyDirty || savePolicyMut.isPending}
                onClick={() => savePolicyMut.mutate({ ...policyDraft })}
                className="rounded-lg bg-amber-500 px-4 py-2 text-xs font-semibold text-slate-950 hover:bg-amber-400 disabled:opacity-50"
              >
                {savePolicyMut.isPending
                  ? t("common.saving")
                  : t("users.savePolicy")}
              </button>
            </div>
          </>
        )}
      </div>

      {/* OIDC SSO Providers Management (Admin only) */}
      <OidcProvidersPanel />

      {/* Reset Password Dialog */}
      {resetTarget && (
        <div
          className="fixed inset-0 z-50 flex items-center justify-center bg-black/60 p-4 backdrop-blur-xs"
          role="dialog"
          aria-modal="true"
          aria-label={t("users.resetDialogLabel", {
            username: resetTarget.username,
          })}
          onClick={() => setResetTarget(null)}
        >
          <div
            className="cinder-surface w-full max-w-md space-y-4 rounded-2xl p-5 shadow-2xl"
            onClick={(e) => e.stopPropagation()}
          >
            <div className="flex items-center justify-between">
              <div>
                <h3 className="text-sm font-semibold">
                  {t("users.resetPassword")}
                </h3>
                <p className="cinder-muted font-mono text-xs">
                  @{resetTarget.username}
                </p>
              </div>
              <button
                type="button"
                onClick={() => setResetTarget(null)}
                className="cinder-muted rounded p-1 hover:text-[var(--text-primary)]"
                aria-label={t("users.closeDialog")}
              >
                <X className="h-4 w-4" />
              </button>
            </div>

            {resetResult ? (
              <div className="space-y-4 text-xs">
                <div className="rounded-lg border border-emerald-500/30 bg-emerald-500/10 p-3 text-emerald-700 dark:text-emerald-300">
                  <p className="font-semibold">{t("users.resetComplete")}</p>
                  <p className="mt-1 opacity-90">
                    {t("users.resetRevokedDesc", {
                      username: resetResult.username,
                    })}
                    {resetResult.mustChange ? t("users.resetMustChangeDesc") : ""}
                  </p>
                </div>

                {resetResult.temporaryPassword && (
                  <div className="cinder-elevated flex items-center justify-between gap-2 rounded-lg p-3">
                    <div>
                      <div className="cinder-muted text-[11px]">
                        {t("users.newPasswordOnce")}
                      </div>
                      <code className="font-mono text-sm font-semibold">
                        {resetResult.temporaryPassword}
                      </code>
                    </div>
                    <button
                      type="button"
                      onClick={() =>
                        void copyText(resetResult.temporaryPassword ?? "")
                      }
                      className="inline-flex items-center gap-1 rounded-lg bg-amber-500 px-3 py-1.5 text-xs font-semibold text-slate-950 hover:bg-amber-400"
                    >
                      {copiedSecret ? (
                        <Check className="h-3.5 w-3.5" />
                      ) : (
                        <Copy className="h-3.5 w-3.5" />
                      )}
                      {copiedSecret ? t("common.copied") : t("common.copy")}
                    </button>
                  </div>
                )}

                <div className="flex justify-end">
                  <button
                    type="button"
                    onClick={() => setResetTarget(null)}
                    className="cinder-elevated rounded-lg px-4 py-2 text-xs font-medium"
                  >
                    {t("common.done")}
                  </button>
                </div>
              </div>
            ) : (
              <form onSubmit={handleResetSubmit} className="space-y-4 text-xs">
                <div className="grid grid-cols-2 gap-2">
                  <button
                    type="button"
                    onClick={() => {
                      setResetMode("generate");
                      setResetMustChange(true);
                    }}
                    className={`rounded-lg border px-3 py-2 text-left font-medium ${
                      resetMode === "generate"
                        ? "border-amber-500 bg-amber-500/15 text-amber-600 dark:text-amber-300"
                        : "cinder-elevated"
                    }`}
                  >
                    {t("users.generateTemp8")}
                  </button>
                  <button
                    type="button"
                    onClick={() => setResetMode("custom")}
                    className={`rounded-lg border px-3 py-2 text-left font-medium ${
                      resetMode === "custom"
                        ? "border-amber-500 bg-amber-500/15 text-amber-600 dark:text-amber-300"
                        : "cinder-elevated"
                    }`}
                  >
                    {t("users.setCustomPw")}
                  </button>
                </div>

                {resetMode === "custom" && (
                  <div className="space-y-3">
                    <input
                      type="password"
                      required
                      value={resetCustomPassword}
                      onChange={(e) => setResetCustomPassword(e.target.value)}
                      placeholder={t("users.enterNewPw")}
                      className="cinder-elevated w-full rounded-lg px-3 py-2 text-xs outline-none focus:border-amber-500"
                    />
                    <PasswordStrengthMeter
                      password={resetCustomPassword}
                      username={resetTarget.username}
                      policy={activePolicy}
                      mode={resetMustChange ? "temporary" : "long_term"}
                    />
                  </div>
                )}

                <label
                  className={`inline-flex items-center gap-2 ${
                    resetMode === "generate"
                      ? "cursor-not-allowed opacity-80"
                      : "cursor-pointer"
                  }`}
                >
                  <input
                    type="checkbox"
                    checked={resetMode === "generate" ? true : resetMustChange}
                    disabled={resetMode === "generate"}
                    onChange={(e) => setResetMustChange(e.target.checked)}
                    className="h-3.5 w-3.5 accent-amber-500"
                  />
                  <span>
                    {t("users.requirePwChangeNext")}
                    {resetMode === "generate" && (
                      <span className="cinder-muted ml-1 text-[11px]">
                        {t("users.requiredForGenerated")}
                      </span>
                    )}
                  </span>
                </label>

                {resetError && (
                  <div
                    role="alert"
                    className="rounded-lg border border-rose-500/30 bg-rose-500/10 px-3 py-2 text-rose-600 dark:text-rose-300"
                  >
                    {resetError}
                  </div>
                )}

                <div className="flex justify-end gap-2">
                  <button
                    type="button"
                    onClick={() => setResetTarget(null)}
                    className="cinder-elevated rounded-lg px-3 py-2 font-medium"
                  >
                    {t("common.cancel")}
                  </button>
                  <button
                    type="submit"
                    disabled={
                      resetPasswordMut.isPending ||
                      (resetMode === "custom" && !resetCustomPassword)
                    }
                    className="rounded-lg bg-amber-500 px-4 py-2 font-semibold text-slate-950 hover:bg-amber-400 disabled:opacity-50"
                  >
                    {resetPasswordMut.isPending
                      ? t("users.resetting")
                      : t("users.resetPassword")}
                  </button>
                </div>
              </form>
            )}
          </div>
        </div>
      )}
    </div>
  );
}
