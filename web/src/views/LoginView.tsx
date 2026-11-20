import { useState, type FormEvent } from "react";
import { Flame, Lock, Moon, Sun, User } from "lucide-react";
import { ApiError, adminApi } from "../lib/api";
import { useAuthStore } from "../store/auth";

export function LoginView({
  onAuthenticated,
}: {
  onAuthenticated: () => void;
}) {
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [mfaNotice, setMfaNotice] = useState<string | null>(null);
  const [submitting, setSubmitting] = useState(false);

  const setSession = useAuthStore((s) => s.setSession);
  const theme = useAuthStore((s) => s.theme);
  const toggleTheme = useAuthStore((s) => s.toggleTheme);

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault();
    setError(null);
    setMfaNotice(null);
    setSubmitting(true);
    try {
      const res = await adminApi.login(username.trim(), password);
      if (res.kind === "authenticated") {
        setSession(res.access_token, res.user);
        onAuthenticated();
      } else {
        setMfaNotice(
          "Two-factor authentication challenge received (Phase 2 TOTP verification).",
        );
      }
    } catch (err) {
      if (err instanceof ApiError) {
        setError(err.message);
      } else {
        setError("Network error while signing in.");
      }
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div className="relative flex min-h-screen items-center justify-center p-4">
      <button
        type="button"
        onClick={toggleTheme}
        className="cinder-elevated absolute top-4 right-4 rounded-lg p-2"
        aria-label="Toggle theme"
      >
        {theme === "dark" ? (
          <Sun className="h-4 w-4 text-amber-400" />
        ) : (
          <Moon className="h-4 w-4 text-slate-700" />
        )}
      </button>

      <div className="cinder-surface w-full max-w-sm rounded-2xl p-6 shadow-xl">
        <div className="mb-6 flex items-center gap-3">
          <div className="flex h-10 w-10 items-center justify-center rounded-xl bg-amber-500/15 text-amber-500">
            <Flame className="h-6 w-6" />
          </div>
          <div>
            <h1 className="text-lg font-semibold tracking-tight">CinderDesk</h1>
            <p className="cinder-muted text-xs">
              RustDesk Server & Control Plane
            </p>
          </div>
        </div>

        <form onSubmit={(e) => void handleSubmit(e)} className="space-y-4">
          <div>
            <label
              htmlFor="login-username"
              className="mb-1.5 block text-xs font-medium"
            >
              Username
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
              Password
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

          {error && (
            <div
              role="alert"
              className="rounded-lg border border-rose-500/30 bg-rose-500/10 px-3 py-2 text-xs text-rose-600 dark:text-rose-300"
            >
              {error}
            </div>
          )}

          {mfaNotice && (
            <div
              role="status"
              className="rounded-lg border border-amber-500/30 bg-amber-500/10 px-3 py-2 text-xs text-amber-700 dark:text-amber-300"
            >
              {mfaNotice}
            </div>
          )}

          <button
            type="submit"
            disabled={submitting}
            className="w-full rounded-lg bg-amber-500 px-4 py-2.5 text-sm font-semibold text-slate-950 transition-colors hover:bg-amber-400 disabled:opacity-60"
          >
            {submitting ? "Signing in..." : "Sign in"}
          </button>
        </form>
      </div>
    </div>
  );
}
