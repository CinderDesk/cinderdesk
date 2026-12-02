import { useEffect, useState, type FormEvent } from "react";
import {
  ArrowLeft,
  Flame,
  KeyRound,
  Lock,
  LogIn,
  Moon,
  ShieldCheck,
  Sun,
  User,
} from "lucide-react";
import { LanguageSelector } from "../components/LanguageSelector";
import { PasswordStrengthMeter } from "../components/PasswordStrengthMeter";
import { type TranslationKey, useI18n } from "../i18n";
import { ApiError, type PublicOidcProvider, adminApi } from "../lib/api";
import type { PasswordPolicy } from "../lib/passwordPolicy";
import { useAuthStore } from "../store/auth";

interface PasswordChangeChallenge {
  challengeToken: string;
  username: string;
  policy: PasswordPolicy;
}

interface MfaChallenge {
  challengeToken: string;
  username: string;
}

type LoginError =
  | { kind: "key"; key: TranslationKey }
  | { kind: "raw"; text: string };

const OIDC_ERROR_KEYS: Record<string, TranslationKey> = {
  account_not_found: "login.oidc.account_not_found",
  email_conflict: "login.oidc.email_conflict",
  account_disabled: "login.oidc.account_disabled",
  csrf_mismatch: "login.oidc.csrf_mismatch",
  session_expired: "login.oidc.session_expired",
  provider_disabled: "login.oidc.provider_disabled",
  idp_denied: "login.oidc.idp_denied",
};

export function LoginView({
  onAuthenticated,
}: {
  onAuthenticated: () => void;
}) {
  const { t } = useI18n();
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [error, setError] = useState<LoginError | null>(null);
  const [submitting, setSubmitting] = useState(false);

  const [mfaChallenge, setMfaChallenge] = useState<MfaChallenge | null>(null);
  const [mfaCode, setMfaCode] = useState("");

  const [challenge, setChallenge] = useState<PasswordChangeChallenge | null>(
    null,
  );
  const [newPassword, setNewPassword] = useState("");
  const [confirmPassword, setConfirmPassword] = useState("");

  const [oidcProviders, setOidcProviders] = useState<PublicOidcProvider[]>([]);
  const [oidcBusyId, setOidcBusyId] = useState<string | null>(null);

  const setSession = useAuthStore((s) => s.setSession);
  const theme = useAuthStore((s) => s.theme);
  const toggleTheme = useAuthStore((s) => s.toggleTheme);

  useEffect(() => {
    const params = new URLSearchParams(window.location.search);
    const oidcErr = params.get("oidc_error");
    if (oidcErr) {
      const errKey = OIDC_ERROR_KEYS[oidcErr];
      setError({ kind: "key", key: errKey ?? "login.errSsoGeneric" });
      params.delete("oidc_error");
      const nextSearch = params.toString();
      window.history.replaceState(
        null,
        "",
        window.location.pathname + (nextSearch ? `?${nextSearch}` : ""),
      );
    }

    let cancelled = false;
    adminApi
      .listPublicOidcProviders()
      .then((res) => {
        if (!cancelled) {
          setOidcProviders(res.providers);
        }
      })
      .catch(() => {
        // Ignore if OIDC is unconfigured or offline
      });
    return () => {
      cancelled = true;
    };
  }, []);

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault();
    setError(null);
    setSubmitting(true);
    try {
      const res = await adminApi.login(username.trim(), password);
      if (res.kind === "authenticated") {
        setSession(res.access_token, res.user);
        onAuthenticated();
      } else if (res.kind === "mfa_required") {
        setPassword("");
        setMfaCode("");
        setMfaChallenge({
          challengeToken: res.challenge_token,
          username: res.username ?? username.trim(),
        });
      } else if (res.kind === "password_change_required") {
        setPassword("");
        setNewPassword("");
        setConfirmPassword("");
        setChallenge({
          challengeToken: res.challenge_token,
          username: res.username,
          policy: res.password_policy,
        });
      }
    } catch (err) {
      if (err instanceof ApiError) {
        setError({ kind: "raw", text: err.message });
      } else {
        setError({ kind: "key", key: "login.errNetwork" });
      }
    } finally {
      setSubmitting(false);
    }
  };

  const handleVerifyMfa = async (e: FormEvent) => {
    e.preventDefault();
    if (!mfaChallenge) return;
    setError(null);
    setSubmitting(true);
    try {
      const res = await adminApi.verifyMfa(
        mfaChallenge.challengeToken,
        mfaCode.trim(),
      );
      if (res.kind === "authenticated") {
        setSession(res.access_token, res.user);
        onAuthenticated();
      } else if (res.kind === "password_change_required") {
        setMfaChallenge(null);
        setMfaCode("");
        setNewPassword("");
        setConfirmPassword("");
        setChallenge({
          challengeToken: res.challenge_token,
          username: res.username,
          policy: res.password_policy,
        });
      }
    } catch (err) {
      if (err instanceof ApiError) {
        setError({ kind: "raw", text: err.message });
      } else {
        setError({ kind: "key", key: "login.errMfaNetwork" });
      }
    } finally {
      setSubmitting(false);
    }
  };

  const handleStartOidc = async (providerId: string) => {
    setError(null);
    setOidcBusyId(providerId);
    try {
      const { authorization_url } = await adminApi.startOidcLogin(providerId);
      window.location.assign(authorization_url);
    } catch (err) {
      setError(
        err instanceof ApiError
          ? { kind: "raw", text: err.message }
          : { kind: "key", key: "login.errSsoStart" },
      );
      setOidcBusyId(null);
    }
  };

  const confirmMatches =
    newPassword.length > 0 && newPassword === confirmPassword;

  const handleCompletePasswordChange = async (e: FormEvent) => {
    e.preventDefault();
    if (!challenge) return;
    setError(null);

    if (!newPassword) {
      setError({ kind: "key", key: "login.errEnterNewPw" });
      return;
    }
    if (!confirmMatches) {
      setError({ kind: "key", key: "login.errConfirmMismatch" });
      return;
    }

    setSubmitting(true);
    try {
      const res = await adminApi.completePasswordChange(
        challenge.challengeToken,
        newPassword,
      );
      if (res.kind === "authenticated") {
        setSession(res.access_token, res.user);
        onAuthenticated();
      }
    } catch (err) {
      if (err instanceof ApiError) {
        setError({ kind: "raw", text: err.message });
      } else {
        setError({ kind: "key", key: "login.errUpdatePwNetwork" });
      }
    } finally {
      setSubmitting(false);
    }
  };

  const errorText = error
    ? error.kind === "key"
      ? t(error.key)
      : error.text
    : null;

  return (
    <div className="relative flex min-h-screen items-center justify-center p-4">
      <div className="absolute top-4 right-4 flex items-center gap-2">
        <LanguageSelector />
        <button
          type="button"
          onClick={toggleTheme}
          className="cinder-elevated rounded-lg p-2"
          aria-label={t("nav.toggleTheme")}
        >
          {theme === "dark" ? (
            <Sun className="h-4 w-4 text-amber-400" />
          ) : (
            <Moon className="h-4 w-4 text-slate-700" />
          )}
        </button>
      </div>

      <div className="cinder-surface w-full max-w-sm rounded-2xl p-6 shadow-xl">
        <div className="mb-6 flex items-center gap-3">
          <div className="flex h-10 w-10 items-center justify-center rounded-xl bg-amber-500/15 text-amber-500">
            <Flame className="h-6 w-6" />
          </div>
          <div>
            <h1 className="text-lg font-semibold tracking-tight">CinderDesk</h1>
            <p className="cinder-muted text-xs">{t("login.subtitle")}</p>
          </div>
        </div>

        {mfaChallenge ? (
          <form
            onSubmit={(e) => void handleVerifyMfa(e)}
            className="space-y-4"
          >
            <div className="rounded-lg border border-amber-500/30 bg-amber-500/10 px-3 py-2.5 text-xs text-amber-700 dark:text-amber-300">
              <div className="font-semibold">{t("login.mfaTitle")}</div>
              <p className="mt-0.5 opacity-90">
                {t("login.mfaDesc", { username: mfaChallenge.username })}
              </p>
            </div>

            <div>
              <label
                htmlFor="login-mfa-code"
                className="mb-1.5 block text-xs font-medium"
              >
                {t("login.mfaLabel")}
              </label>
              <div className="cinder-elevated flex items-center gap-2 rounded-lg px-3 py-2 focus-within:border-amber-500">
                <ShieldCheck className="cinder-muted h-4 w-4 shrink-0" />
                <input
                  id="login-mfa-code"
                  type="text"
                  autoComplete="one-time-code"
                  required
                  value={mfaCode}
                  onChange={(e) => setMfaCode(e.target.value)}
                  placeholder={t("login.mfaPlaceholder")}
                  className="w-full bg-transparent font-mono text-sm outline-none"
                />
              </div>
            </div>

            {errorText && (
              <div
                role="alert"
                className="rounded-lg border border-rose-500/30 bg-rose-500/10 px-3 py-2 text-xs text-rose-600 dark:text-rose-300"
              >
                {errorText}
              </div>
            )}

            <button
              type="submit"
              disabled={submitting || !mfaCode.trim()}
              className="w-full rounded-lg bg-amber-500 px-4 py-2.5 text-sm font-semibold text-slate-950 transition-colors hover:bg-amber-400 disabled:opacity-50"
            >
              {submitting ? t("login.verifying") : t("login.verifySignIn")}
            </button>

            <button
              type="button"
              disabled={submitting}
              onClick={() => {
                setMfaChallenge(null);
                setMfaCode("");
                setError(null);
              }}
              className="cinder-muted flex w-full items-center justify-center gap-1.5 rounded-lg py-1.5 text-xs hover:text-[var(--text-primary)]"
            >
              <ArrowLeft className="h-3.5 w-3.5" />
              {t("login.backToSignIn")}
            </button>
          </form>
        ) : challenge ? (
          <form
            onSubmit={(e) => void handleCompletePasswordChange(e)}
            className="space-y-4"
          >
            <div className="rounded-lg border border-amber-500/30 bg-amber-500/10 px-3 py-2.5 text-xs text-amber-700 dark:text-amber-300">
              <div className="font-semibold">{t("login.pwChangeTitle")}</div>
              <p className="mt-0.5 opacity-90">
                {t("login.pwChangeDesc", { username: challenge.username })}
              </p>
            </div>

            <div>
              <label
                htmlFor="login-new-password"
                className="mb-1.5 block text-xs font-medium"
              >
                {t("login.newPassword")}
              </label>
              <div className="cinder-elevated flex items-center gap-2 rounded-lg px-3 py-2 focus-within:border-amber-500">
                <KeyRound className="cinder-muted h-4 w-4 shrink-0" />
                <input
                  id="login-new-password"
                  type="password"
                  autoComplete="new-password"
                  required
                  value={newPassword}
                  onChange={(e) => setNewPassword(e.target.value)}
                  placeholder={t("login.newPasswordPlaceholder")}
                  className="w-full bg-transparent text-sm outline-none"
                />
              </div>
            </div>

            <PasswordStrengthMeter
              password={newPassword}
              username={challenge.username}
              policy={challenge.policy}
              mode="long_term"
            />

            <div>
              <label
                htmlFor="login-confirm-password"
                className="mb-1.5 block text-xs font-medium"
              >
                {t("login.confirmNewPassword")}
              </label>
              <div className="cinder-elevated flex items-center gap-2 rounded-lg px-3 py-2 focus-within:border-amber-500">
                <Lock className="cinder-muted h-4 w-4 shrink-0" />
                <input
                  id="login-confirm-password"
                  type="password"
                  autoComplete="new-password"
                  required
                  value={confirmPassword}
                  onChange={(e) => setConfirmPassword(e.target.value)}
                  placeholder={t("login.confirmPlaceholder")}
                  className="w-full bg-transparent text-sm outline-none"
                />
              </div>
              {confirmPassword.length > 0 && !confirmMatches && (
                <p className="mt-1 text-[11px] text-rose-500">
                  {t("login.passwordsMismatch")}
                </p>
              )}
            </div>

            {errorText && (
              <div
                role="alert"
                className="rounded-lg border border-rose-500/30 bg-rose-500/10 px-3 py-2 text-xs text-rose-600 dark:text-rose-300"
              >
                {errorText}
              </div>
            )}

            <button
              type="submit"
              disabled={submitting || !confirmMatches}
              className="w-full rounded-lg bg-amber-500 px-4 py-2.5 text-sm font-semibold text-slate-950 transition-colors hover:bg-amber-400 disabled:opacity-50"
            >
              {submitting
                ? t("login.updatingPassword")
                : t("login.setPasswordSignIn")}
            </button>

            <button
              type="button"
              disabled={submitting}
              onClick={() => {
                setChallenge(null);
                setError(null);
                setNewPassword("");
                setConfirmPassword("");
              }}
              className="cinder-muted flex w-full items-center justify-center gap-1.5 rounded-lg py-1.5 text-xs hover:text-[var(--text-primary)]"
            >
              <ArrowLeft className="h-3.5 w-3.5" />
              {t("login.backToSignIn")}
            </button>
          </form>
        ) : (
          <div className="space-y-4">
            <form onSubmit={(e) => void handleSubmit(e)} className="space-y-4">
              <div>
                <label
                  htmlFor="login-username"
                  className="mb-1.5 block text-xs font-medium"
                >
                  {t("login.username")}
                </label>
                <div className="cinder-elevated flex items-center gap-2 rounded-lg px-3 py-2 focus-within:border-amber-500">
                  <User className="cinder-muted h-4 w-4 shrink-0" />
                  <input
                    id="login-username"
                    type="text"
                    autoComplete="username"
                    required
                    value={username}
                    onChange={(e) => setUsername(e.target.value)}
                    placeholder="admin"
                    className="w-full bg-transparent text-sm outline-none"
                  />
                </div>
              </div>

              <div>
                <label
                  htmlFor="login-password"
                  className="mb-1.5 block text-xs font-medium"
                >
                  {t("login.password")}
                </label>
                <div className="cinder-elevated flex items-center gap-2 rounded-lg px-3 py-2 focus-within:border-amber-500">
                  <Lock className="cinder-muted h-4 w-4 shrink-0" />
                  <input
                    id="login-password"
                    type="password"
                    autoComplete="current-password"
                    required
                    value={password}
                    onChange={(e) => setPassword(e.target.value)}
                    placeholder="••••••••"
                    className="w-full bg-transparent text-sm outline-none"
                  />
                </div>
              </div>

              {errorText && (
                <div
                  role="alert"
                  className="rounded-lg border border-rose-500/30 bg-rose-500/10 px-3 py-2 text-xs text-rose-600 dark:text-rose-300"
                >
                  {errorText}
                </div>
              )}

              <button
                type="submit"
                disabled={submitting}
                className="w-full rounded-lg bg-amber-500 px-4 py-2.5 text-sm font-semibold text-slate-950 transition-colors hover:bg-amber-400 disabled:opacity-60"
              >
                {submitting ? t("login.signingIn") : t("login.signIn")}
              </button>
            </form>

            {oidcProviders.length > 0 && (
              <div className="cinder-border space-y-2 border-t pt-4">
                <div className="cinder-muted text-center text-[11px] font-medium uppercase tracking-wide">
                  {t("login.orSso")}
                </div>
                {oidcProviders.map((p) => (
                  <button
                    key={p.id}
                    type="button"
                    disabled={oidcBusyId !== null}
                    onClick={() => void handleStartOidc(p.id)}
                    className="cinder-elevated flex w-full items-center justify-center gap-2 rounded-lg px-4 py-2 text-xs font-medium transition-colors hover:border-amber-500/60 disabled:opacity-50"
                  >
                    <LogIn className="h-3.5 w-3.5 text-amber-500" />
                    {oidcBusyId === p.id
                      ? t("login.redirectingTo", { name: p.name })
                      : t("login.signInWith", { name: p.name })}
                  </button>
                ))}
              </div>
            )}
          </div>
        )}
      </div>
    </div>
  );
}
