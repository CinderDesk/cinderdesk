import { create } from "zustand";
import { queryClient } from "../lib/queryClient";
import { useFleetUiStore } from "./fleetUi";
import { usePresenceStore } from "./presence";

export interface AdminUser {
  id: string;
  username: string;
  display_name: string | null;
  email: string | null;
  role: "admin" | "operator" | "user";
  is_active: boolean;
  totp_enabled: boolean;
  must_change_password: boolean;
  has_password: boolean;
  password_changed_at: string | null;
  note: string | null;
  last_login_at: string | null;
  created_at: string;
}

export type ThemeMode = "dark" | "light";

interface AuthState {
  accessToken: string | null;
  user: AdminUser | null;
  bootstrapped: boolean;
  theme: ThemeMode;
  setSession: (accessToken: string, user: AdminUser) => void;
  clearSession: () => void;
  setBootstrapped: () => void;
  toggleTheme: () => void;
}

function readInitialTheme(): ThemeMode {
  try {
    const saved = localStorage.getItem("cinderdesk.theme");
    if (saved === "light" || saved === "dark") return saved;
  } catch {
    // Ignore storage errors in restricted environments
  }
  return "dark";
}

function applyThemeClass(theme: ThemeMode): void {
  const root = document.documentElement;
  if (theme === "dark") {
    root.classList.add("dark");
  } else {
    root.classList.remove("dark");
  }
}

/**
 * M2-03: Cancels in-flight queries and wipes all private query caches, presence state,
 * and saved Fleet UI filters/focus whenever signing out or switching authenticated identity.
 */
function purgeIdentityScopedState(): void {
  void queryClient.cancelQueries();
  queryClient.clear();
  usePresenceStore.getState().reset();
  useFleetUiStore.getState().reset();
}

const initialTheme = readInitialTheme();
applyThemeClass(initialTheme);

export const useAuthStore = create<AuthState>((set, get) => ({
  accessToken: null,
  user: null,
  bootstrapped: false,
  theme: initialTheme,
  setSession: (accessToken, user) => {
    const prevUserId = get().user?.id ?? null;
    if (prevUserId !== null && prevUserId !== user.id) {
      purgeIdentityScopedState();
    }
    set({ accessToken, user, bootstrapped: true });
  },
  clearSession: () => {
    purgeIdentityScopedState();
    set({ accessToken: null, user: null, bootstrapped: true });
  },
  setBootstrapped: () => set({ bootstrapped: true }),
  toggleTheme: () =>
    set((s) => {
      const next: ThemeMode = s.theme === "dark" ? "light" : "dark";
      applyThemeClass(next);
      try {
        localStorage.setItem("cinderdesk.theme", next);
      } catch {
        // Ignore storage errors
      }
      return { theme: next };
    }),
}));
