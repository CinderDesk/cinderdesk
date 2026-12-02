import { useEffect, useState, type FormEvent } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import {
  Check,
  CheckCircle2,
  Copy,
  KeyRound,
  Link2,
  Lock,
  ShieldAlert,
  ShieldCheck,
  Unlink,
} from "lucide-react";
import { PasswordStrengthMeter } from "../components/PasswordStrengthMeter";
import { useI18n } from "../i18n";
import {
  ApiError,
  type TotpSetupResponse,
  adminApi,
} from "../lib/api";
import { formatRelativeTime } from "../lib/format";
import { DEFAULT_PASSWORD_POLICY } from "../lib/passwordPolicy";
import { useAuthStore } from "../store/auth";

type LinkBanner =
  | { kind: "ok"; code: "oidc_linked" }
  | { kind: "ok"; code: "unlinked" }
  | { kind: "err"; code: "oidc_link_err"; reason: string }
  | { kind: "err"; code: "unlink_err" }
  | { kind: "err"; code: "start_oidc_link_err" }
  | { kind: "err"; code: "raw"; text: string };

export default function AccountView() {
  const { t } = useI18n();
  const queryClient = useQueryClient();
  const user = useAuthStore((s) => s.user);
  const [currentPassword, setCurrentPassword] = useState("");
  const [newPassword, setNewPassword] = useState("");
  const [confirmPassword, setConfirmPassword] = useState("");
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [success, setSuccess] = useState<string | null>(null);

  // TOTP 2FA state
  const [totpSetup, setTotpSetup] = useState<TotpSetupResponse | null>(null);
  const [totpCode, setTotpCode] = useState("");
  const [recoveryCodes, setRecoveryCodes] = useState<string[] | null>(null);
  const [disablePassword, setDisablePassword] = useState("");
  const [disableCode, setDisableCode] = useState("");
  const [totpBusy, setTotpBusy] = useState(false);
  const [totpError, setTotpError] = useState<string | null>(null);
  const [totpSuccess, setTotpSuccess] = useState<string | null>(null);
  const [copiedKey, setCopiedKey] = useState<string | null>(null);

  // OIDC Linked Identities state
  const [linkBanner, setLinkBanner] = useState<LinkBanner | null>(null);
  const [linkingProviderId, setLinkingProviderId] = useState<string | null>(
    null,
  );
  const [linkPassword, setLinkPassword] = useState("");
  const [linkBusy, setLinkBusy] = useState(false);

  useEffect(() => {
    const params = new URLSearchParams(window.location.search);
    const linked = params.get("oidc_linked");
    const oidcErr = params.get("oidc_error");
    if (linked === "1") {
      setLinkBanner({
        kind: "ok",
        code: "oidc_linked",
      });
      params.delete("oidc_linked");
    } else if (oidcErr) {
      setLinkBanner({
        kind: "err",
        code: "oidc_link_err",
        reason: oidcErr.replaceAll("_", " "),
      });
      params.delete("oidc_error");
    }
    if (linked || oidcErr) {
      const nextSearch = params.toString();
      window.history.replaceState(
        null,
        "",
        window.location.pathname + (nextSearch ? `?${nextSearch}` : ""),
      );
    }
  }, []);

  const policyQuery = useQuery({
    queryKey: ["auth-password-policy", user?.id ?? "anon"],
    queryFn: () => adminApi.getAuthPasswordPolicy(),
    enabled: Boolean(user?.has_password),
  });

  const identitiesQuery = useQuery({
    queryKey: ["auth-identities", user?.id ?? "anon"],
    queryFn: () => adminApi.listIdentities(),
    enabled: Boolean(user),
  });

  const publicOidcQuery = useQuery({
    queryKey: ["public-oidc-providers"],
    queryFn: () => adminApi.listPublicOidcProviders(),
    enabled: Boolean(user),
  });

  const unlinkMut = useMutation({
    mutationFn: (id: string) => adminApi.unlinkIdentity(id),
    onSuccess: () => {
      setLinkBanner({
        kind: "ok",
        code: "unlinked",
      });
      void queryClient.invalidateQueries({
        queryKey: ["auth-identities", user?.id ?? "anon"],
      });
    },
    onError: (err) => {
      setLinkBanner(
        err instanceof ApiError
          ? { kind: "err", code: "raw", text: err.message }
          : { kind: "err", code: "unlink_err" },
      );
    },
  });

  const policy = policyQuery.data ?? DEFAULT_PASSWORD_POLICY;
  const passwordsMatch =
    newPassword.length > 0 && newPassword === confirmPassword;

  const copyText = async (key: string, value: string) => {
    try {
      await navigator.clipboard.writeText(value);
      setCopiedKey(key);
      setTimeout(() => setCopiedKey((cur) => (cur === key ? null : cur)), 2000);
    } catch {
      // Clipboard may be unavailable on plain HTTP remote hosts
    }
  };

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault();
    setError(null);
    setSuccess(null);

    if (!currentPassword) {
      setError(t("account.errCurrentPw"));
      return;
    }
    if (!newPassword) {
      setError(t("login.errEnterNewPw"));
      return;
    }
    if (newPassword !== confirmPassword) {
      setError(t("login.errConfirmMismatch"));
      return;
    }
    if (newPassword === currentPassword) {
      setError(t("account.errSamePw"));
      return;
    }

    setSubmitting(true);
    try {
      await adminApi.changePassword(currentPassword, newPassword);
      setCurrentPassword("");
      setNewPassword("");
      setConfirmPassword("");
      setSuccess(t("account.pwUpdated"));
    } catch (err) {
      if (err instanceof ApiError) {
        setError(err.message);
      } else {
        setError(t("account.errChangePwNetwork"));
      }
    } finally {
      setSubmitting(false);
    }
  };

  const handleBeginTotp = async () => {
    setTotpError(null);
    setTotpSuccess(null);
    setRecoveryCodes(null);
    setTotpBusy(true);
    try {
      const setup = await adminApi.setupTotp();
      setTotpSetup(setup);
      setTotpCode("");
    } catch (err) {
      setTotpError(
        err instanceof ApiError ? err.message : t("account.errStartTotp"),
      );
    } finally {
      setTotpBusy(false);
    }
  };

  const handleConfirmTotp = async (e: FormEvent) => {
    e.preventDefault();
    if (!totpSetup) return;
    setTotpError(null);
    setTotpBusy(true);
    try {
      const res = await adminApi.confirmTotp(
        totpSetup.setup_id,
        totpCode.trim(),
      );
      setTotpSetup(null);
      setTotpCode("");
      setRecoveryCodes(res.recovery_codes);
      setTotpSuccess(t("account.totpEnabledOk"));
    } catch (err) {
      setTotpError(
        err instanceof ApiError ? err.message : t("account.errConfirmTotp"),
      );
    } finally {
      setTotpBusy(false);
    }
  };

  const handleDisableTotp = async (e: FormEvent) => {
    e.preventDefault();
    setTotpError(null);
    setTotpSuccess(null);
    setTotpBusy(true);
    try {
      await adminApi.disableTotp(disablePassword, disableCode.trim());
      setDisablePassword("");
      setDisableCode("");
      setRecoveryCodes(null);
      setTotpSuccess(t("account.totpDisabledOk"));
    } catch (err) {
      setTotpError(
        err instanceof ApiError ? err.message : t("account.errDisableTotp"),
      );
    } finally {
      setTotpBusy(false);
    }
  };

  const handleStartOidcLink = async (
    providerId: string,
    passwordInput?: string,
  ) => {
    setLinkBanner(null);
    setLinkBusy(true);
    try {
      const { authorization_url } = await adminApi.startOidcLink(
        providerId,
        passwordInput,
      );
      window.location.assign(authorization_url);
    } catch (err) {
      setLinkBanner(
        err instanceof ApiError
          ? { kind: "err", code: "raw", text: err.message }
          : { kind: "err", code: "start_oidc_link_err" },
      );
      setLinkBusy(false);
    }
  };

  if (!user) {
    return null;
  }

  const identities = identitiesQuery.data?.identities ?? [];
  const linkedProviderIds = new Set(identities.map((i) => i.provider_id));
  const linkableProviders = (publicOidcQuery.data?.providers ?? []).filter(
    (p) => !linkedProviderIds.has(p.id),
  );
  const linkBannerText = !linkBanner
    ? null
    : linkBanner.code === "oidc_linked"
      ? t("account.oidcLinkedOk")
      : linkBanner.code === "unlinked"
        ? t("account.unlinkedOk")
        : linkBanner.code === "oidc_link_err"
          ? t("account.oidcLinkErr", { reason: linkBanner.reason })
          : linkBanner.code === "unlink_err"
            ? t("account.unlinkErr")
            : linkBanner.code === "start_oidc_link_err"
              ? t("account.errStartOidcLink")
              : linkBanner.text;

  const roleLabel =
    user.role === "admin"
      ? t("common.roleAdmin")
      : user.role === "operator"
        ? t("common.roleOperator")
        : t("common.roleUser");

  return (
    <div className="mx-auto max-w-2xl space-y-5">
      <div>
        <h1 className="text-xl font-semibold tracking-tight">
          {t("account.title")}
        </h1>
        <p className="cinder-muted text-xs">{t("account.subtitle")}</p>
      </div>

      {/* Account Summary */}
      <div className="cinder-surface rounded-xl p-5">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div>
            <div className="text-sm font-semibold">
              {user.display_name || user.username}
            </div>
            <div className="cinder-muted font-mono text-xs">
              @{user.username}
            </div>
          </div>
          <span className="cinder-elevated inline-flex items-center gap-1.5 rounded-lg px-2.5 py-1 text-xs font-medium uppercase">
            <ShieldCheck className="h-3.5 w-3.5 text-amber-500" />
            {roleLabel}
          </span>
        </div>

        <dl className="cinder-border mt-4 grid gap-3 border-t pt-4 text-xs sm:grid-cols-3">
          <div>
            <dt className="cinder-muted">{t("account.localPassword")}</dt>
            <dd className="mt-0.5 font-medium">
              {user.has_password
                ? t("common.enabled")
                : t("account.disabledOidcOnly")}
            </dd>
          </div>
          <div>
            <dt className="cinder-muted">{t("account.twoFactorTotp")}</dt>
            <dd className="mt-0.5 font-medium">
              {user.totp_enabled ? t("common.enabled") : t("common.disabled")}
            </dd>
          </div>
          <div>
            <dt className="cinder-muted">{t("account.lastPasswordChange")}</dt>
            <dd className="mt-0.5 font-medium">
              {user.password_changed_at
                ? formatRelativeTime(user.password_changed_at, t)
                : t("account.neverRecorded")}
            </dd>
          </div>
        </dl>
      </div>

      {/* Two-Factor Authentication Card */}
      <div className="cinder-surface space-y-4 rounded-xl p-5">
        <div className="flex items-center justify-between gap-2">
          <div className="flex items-center gap-2">
            <ShieldAlert className="h-4 w-4 text-amber-500" />
            <h2 className="text-sm font-semibold">{t("account.totpTitle")}</h2>
          </div>
          {user.totp_enabled && (
            <span className="rounded bg-emerald-500/15 px-2 py-0.5 text-[11px] font-medium text-emerald-600 dark:text-emerald-300">
              {t("common.active")}
            </span>
          )}
        </div>

        {!user.has_password ? (
          <div className="cinder-elevated rounded-lg p-4 text-xs">
            {t("account.totpOidcOnly")}
          </div>
        ) : (
          <>
            {totpError && (
              <div
                role="alert"
                className="rounded-lg border border-rose-500/30 bg-rose-500/10 px-3 py-2 text-xs text-rose-600 dark:text-rose-300"
              >
                {totpError}
              </div>
            )}
            {totpSuccess && (
              <div
                role="status"
                className="flex items-start gap-2 rounded-lg border border-emerald-500/30 bg-emerald-500/10 px-3 py-2 text-xs text-emerald-700 dark:text-emerald-300"
              >
                <CheckCircle2 className="mt-0.5 h-4 w-4 shrink-0" />
                <span>{totpSuccess}</span>
              </div>
            )}

            {recoveryCodes && (
              <div className="cinder-elevated space-y-2 rounded-lg p-4 text-xs">
                <div className="flex items-center justify-between">
                  <span className="font-semibold">
                    {t("account.recoveryCodesTitle")}
                  </span>
                  <button
                    type="button"
                    onClick={() =>
                      void copyText("recovery", recoveryCodes.join("\n"))
                    }
                    className="inline-flex items-center gap-1 rounded bg-amber-500 px-2.5 py-1 text-[11px] font-semibold text-slate-950 hover:bg-amber-400"
                  >
                    {copiedKey === "recovery" ? (
                      <Check className="h-3 w-3" />
                    ) : (
                      <Copy className="h-3 w-3" />
                    )}
                    {copiedKey === "recovery"
                      ? t("common.copied")
                      : t("common.copyAll")}
                  </button>
                </div>
                <div className="grid grid-cols-2 gap-1.5 font-mono text-xs sm:grid-cols-5">
                  {recoveryCodes.map((c) => (
                    <code
                      key={c}
                      className="cinder-surface rounded px-2 py-1 text-center"
                    >
                      {c}
                    </code>
                  ))}
                </div>
              </div>
            )}

            {!user.totp_enabled ? (
              totpSetup ? (
                <form
                  onSubmit={(e) => void handleConfirmTotp(e)}
                  className="space-y-3 text-xs"
                >
                  <div className="cinder-elevated space-y-2 rounded-lg p-3">
                    <div className="cinder-muted text-[11px]">
                      {t("account.totpInstructions")}
                    </div>
                    <div className="flex items-center justify-between gap-2">
                      <code className="break-all font-mono text-xs font-semibold">
                        {totpSetup.secret}
                      </code>
                      <button
                        type="button"
                        onClick={() => void copyText("secret", totpSetup.secret)}
                        className="cinder-surface inline-flex shrink-0 items-center gap-1 rounded px-2 py-1 text-[11px]"
                      >
                        {copiedKey === "secret" ? (
                          <Check className="h-3 w-3 text-emerald-500" />
                        ) : (
                          <Copy className="h-3 w-3" />
                        )}
                        {t("account.secret")}
                      </button>
                    </div>
                    <div className="flex items-center justify-between gap-2 pt-1">
                      <code className="cinder-muted truncate font-mono text-[11px]">
                        {totpSetup.otpauth_uri}
                      </code>
                      <button
                        type="button"
                        onClick={() =>
                          void copyText("uri", totpSetup.otpauth_uri)
                        }
                        className="cinder-surface inline-flex shrink-0 items-center gap-1 rounded px-2 py-1 text-[11px]"
                      >
                        {copiedKey === "uri" ? (
                          <Check className="h-3 w-3 text-emerald-500" />
                        ) : (
                          <Copy className="h-3 w-3" />
                        )}
                        {t("account.uri")}
                      </button>
                    </div>
                  </div>

                  <div className="flex items-center gap-2">
                    <input
                      type="text"
                      inputMode="numeric"
                      required
                      value={totpCode}
                      onChange={(e) => setTotpCode(e.target.value)}
                      placeholder={t("account.verifyCodePlaceholder")}
                      className="cinder-elevated flex-1 rounded-lg px-3 py-2 font-mono text-xs outline-none focus:border-amber-500"
                    />
                    <button
                      type="submit"
                      disabled={totpBusy || !totpCode.trim()}
                      className="rounded-lg bg-amber-500 px-4 py-2 text-xs font-semibold text-slate-950 hover:bg-amber-400 disabled:opacity-50"
                    >
                      {totpBusy ? t("login.verifying") : t("account.enable2fa")}
                    </button>
                    <button
                      type="button"
                      onClick={() => setTotpSetup(null)}
                      className="cinder-elevated rounded-lg px-3 py-2 text-xs"
                    >
                      {t("common.cancel")}
                    </button>
                  </div>
                </form>
              ) : (
                <div className="flex items-center justify-between gap-3 text-xs">
                  <p className="cinder-muted">{t("account.setup2faDesc")}</p>
                  <button
                    type="button"
                    disabled={totpBusy}
                    onClick={() => void handleBeginTotp()}
                    className="shrink-0 rounded-lg bg-amber-500 px-4 py-2 text-xs font-semibold text-slate-950 hover:bg-amber-400 disabled:opacity-50"
                  >
                    {totpBusy ? t("account.starting") : t("account.setup2fa")}
                  </button>
                </div>
              )
            ) : (
              <form
                onSubmit={(e) => void handleDisableTotp(e)}
                className="space-y-3 text-xs"
              >
                <p className="cinder-muted">{t("account.disable2faDesc")}</p>
                <div className="grid gap-2 sm:grid-cols-2">
                  <input
                    type="password"
                    required
                    value={disablePassword}
                    onChange={(e) => setDisablePassword(e.target.value)}
                    placeholder={t("account.currentPasswordPlaceholder")}
                    className="cinder-elevated rounded-lg px-3 py-2 text-xs outline-none focus:border-amber-500"
                  />
                  <input
                    type="text"
                    required
                    value={disableCode}
                    onChange={(e) => setDisableCode(e.target.value)}
                    placeholder={t("account.codeOrRecoveryPlaceholder")}
                    className="cinder-elevated rounded-lg px-3 py-2 font-mono text-xs outline-none focus:border-amber-500"
                  />
                </div>
                <div className="flex justify-end">
                  <button
                    type="submit"
                    disabled={totpBusy || !disablePassword || !disableCode.trim()}
                    className="rounded-lg border border-rose-500/40 bg-rose-500/10 px-4 py-2 text-xs font-semibold text-rose-600 hover:bg-rose-500/20 disabled:opacity-50 dark:text-rose-300"
                  >
                    {totpBusy ? t("account.disabling") : t("account.disable2fa")}
                  </button>
                </div>
              </form>
            )}
          </>
        )}
      </div>

      {/* Linked OIDC Identities Card */}
      <div className="cinder-surface space-y-4 rounded-xl p-5">
        <div className="flex items-center gap-2">
          <Link2 className="h-4 w-4 text-amber-500" />
          <h2 className="text-sm font-semibold">
            {t("account.linkedSsoTitle")}
          </h2>
        </div>

        {linkBanner && linkBannerText && (
          <div
            role={linkBanner.kind === "err" ? "alert" : "status"}
            className={`rounded-lg border px-3 py-2 text-xs ${
              linkBanner.kind === "ok"
                ? "border-emerald-500/30 bg-emerald-500/10 text-emerald-700 dark:text-emerald-300"
                : "border-rose-500/30 bg-rose-500/10 text-rose-600 dark:text-rose-300"
            }`}
          >
            {linkBannerText}
          </div>
        )}

        {identities.length === 0 ? (
          <p className="cinder-muted text-xs">{t("account.noLinkedSso")}</p>
        ) : (
          <div className="space-y-2">
            {identities.map((ident) => (
              <div
                key={ident.id}
                className="cinder-elevated flex items-center justify-between gap-3 rounded-lg px-3 py-2.5 text-xs"
              >
                <div>
                  <div className="font-medium">{ident.provider_name}</div>
                  <div className="cinder-muted font-mono text-[11px]">
                    {ident.email ?? ident.subject}
                  </div>
                </div>
                <button
                  type="button"
                  disabled={unlinkMut.isPending}
                  onClick={() => {
                    if (
                      window.confirm(
                        t("account.confirmUnlink", {
                          name: ident.provider_name,
                        }),
                      )
                    ) {
                      unlinkMut.mutate(ident.id);
                    }
                  }}
                  className="cinder-surface inline-flex items-center gap-1 rounded px-2.5 py-1 text-[11px] font-medium hover:border-rose-500/50 hover:text-rose-500 disabled:opacity-50"
                >
                  <Unlink className="h-3 w-3" />
                  {t("account.unlink")}
                </button>
              </div>
            ))}
          </div>
        )}

        {linkableProviders.length > 0 && (
          <div className="cinder-border space-y-2 border-t pt-3 text-xs">
            <div className="cinder-muted text-[11px] font-medium">
              {t("account.linkAnother")}
            </div>
            {linkingProviderId ? (
              <form
                onSubmit={(e) => {
                  e.preventDefault();
                  void handleStartOidcLink(linkingProviderId, linkPassword);
                }}
                className="flex flex-wrap items-center gap-2"
              >
                <input
                  type="password"
                  required
                  value={linkPassword}
                  onChange={(e) => setLinkPassword(e.target.value)}
                  placeholder={t("account.confirmPwToLink")}
                  className="cinder-elevated flex-1 rounded-lg px-3 py-2 text-xs outline-none focus:border-amber-500"
                />
                <button
                  type="submit"
                  disabled={linkBusy || !linkPassword}
                  className="rounded-lg bg-amber-500 px-3 py-2 text-xs font-semibold text-slate-950 hover:bg-amber-400 disabled:opacity-50"
                >
                  {linkBusy ? t("account.redirecting") : t("account.continue")}
                </button>
                <button
                  type="button"
                  onClick={() => {
                    setLinkingProviderId(null);
                    setLinkPassword("");
                  }}
                  className="cinder-elevated rounded-lg px-3 py-2 text-xs"
                >
                  {t("common.cancel")}
                </button>
              </form>
            ) : (
              <div className="flex flex-wrap gap-2">
                {linkableProviders.map((p) => (
                  <button
                    key={p.id}
                    type="button"
                    disabled={linkBusy}
                    onClick={() => {
                      if (user.has_password) {
                        setLinkingProviderId(p.id);
                        setLinkPassword("");
                      } else {
                        void handleStartOidcLink(p.id);
                      }
                    }}
                    className="cinder-elevated inline-flex items-center gap-1.5 rounded-lg px-3 py-1.5 text-xs font-medium hover:border-amber-500/60"
                  >
                    <Link2 className="h-3.5 w-3.5 text-amber-500" />
                    {t("account.linkProvider", { name: p.name })}
                  </button>
                ))}
              </div>
            )}
          </div>
        )}
      </div>

      {/* Change Password Card */}
      <div className="cinder-surface rounded-xl p-5">
        <div className="mb-4 flex items-center gap-2">
          <KeyRound className="h-4 w-4 text-amber-500" />
          <h2 className="text-sm font-semibold">
            {t("account.changePasswordTitle")}
          </h2>
        </div>

        {!user.has_password ? (
          <div className="cinder-elevated rounded-lg p-4 text-xs">
            {t("account.changePwOidcOnly")}
          </div>
        ) : (
          <form onSubmit={(e) => void handleSubmit(e)} className="space-y-4">
            <div>
              <label
                htmlFor="account-current-password"
                className="mb-1.5 block text-xs font-medium"
              >
                {t("account.currentPassword")}
              </label>
              <div className="cinder-elevated flex items-center gap-2 rounded-lg px-3 py-2 focus-within:border-amber-500">
                <Lock className="cinder-muted h-4 w-4 shrink-0" />
                <input
                  id="account-current-password"
                  type="password"
                  autoComplete="current-password"
                  required
                  value={currentPassword}
                  onChange={(e) => setCurrentPassword(e.target.value)}
                  className="w-full bg-transparent text-sm outline-none"
                />
              </div>
            </div>

            <div>
              <label
                htmlFor="account-new-password"
                className="mb-1.5 block text-xs font-medium"
              >
                {t("login.newPassword")}
              </label>
              <div className="cinder-elevated flex items-center gap-2 rounded-lg px-3 py-2 focus-within:border-amber-500">
                <KeyRound className="cinder-muted h-4 w-4 shrink-0" />
                <input
                  id="account-new-password"
                  type="password"
                  autoComplete="new-password"
                  required
                  value={newPassword}
                  onChange={(e) => setNewPassword(e.target.value)}
                  className="w-full bg-transparent text-sm outline-none"
                />
              </div>
            </div>

            <PasswordStrengthMeter
              password={newPassword}
              username={user.username}
              policy={policy}
              mode="long_term"
            />

            <div>
              <label
                htmlFor="account-confirm-password"
                className="mb-1.5 block text-xs font-medium"
              >
                {t("login.confirmNewPassword")}
              </label>
              <div className="cinder-elevated flex items-center gap-2 rounded-lg px-3 py-2 focus-within:border-amber-500">
                <KeyRound className="cinder-muted h-4 w-4 shrink-0" />
                <input
                  id="account-confirm-password"
                  type="password"
                  autoComplete="new-password"
                  required
                  value={confirmPassword}
                  onChange={(e) => setConfirmPassword(e.target.value)}
                  className="w-full bg-transparent text-sm outline-none"
                />
              </div>
              {confirmPassword.length > 0 && !passwordsMatch && (
                <p className="mt-1 text-[11px] text-rose-500">
                  {t("login.passwordsMismatch")}
                </p>
              )}
            </div>

            {error && (
              <div
                role="alert"
                className="rounded-lg border border-rose-500/30 bg-rose-500/10 px-3 py-2 text-xs text-rose-600 dark:text-rose-300"
              >
                {error}
              </div>
            )}

            {success && (
              <div
                role="status"
                className="flex items-start gap-2 rounded-lg border border-emerald-500/30 bg-emerald-500/10 px-3 py-2 text-xs text-emerald-700 dark:text-emerald-300"
              >
                <CheckCircle2 className="mt-0.5 h-4 w-4 shrink-0" />
                <span>{success}</span>
              </div>
            )}

            <div className="flex items-center justify-between gap-3 pt-1">
              <p className="cinder-muted text-[11px]">
                {t("account.changePwNote")}
              </p>
              <button
                type="submit"
                disabled={submitting || !currentPassword || !passwordsMatch}
                className="shrink-0 rounded-lg bg-amber-500 px-4 py-2 text-xs font-semibold text-slate-950 transition-colors hover:bg-amber-400 disabled:opacity-50"
              >
                {submitting
                  ? t("account.updating")
                  : t("account.updatePassword")}
              </button>
            </div>
          </form>
        )}
      </div>
    </div>
  );
}
