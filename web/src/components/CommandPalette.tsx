import { useEffect, useRef, useState } from "react";
import {
  Activity,
  BookUser,
  FileSearch,
  KeyRound,
  Layers,
  Monitor,
  Moon,
  Search,
  Settings,
  Sun,
  Terminal,
  Users,
} from "lucide-react";
import { useAuthStore } from "../store/auth";

interface CommandItem {
  id: string;
  label: string;
  hint: string;
  icon: typeof Monitor;
  action: () => void;
}

export function CommandPalette({
  open,
  onClose,
  navigate,
}: {
  open: boolean;
  onClose: () => void;
  navigate: (path: string) => void;
}) {
  const [query, setQuery] = useState("");
  const [selectedIdx, setSelectedIdx] = useState(0);
  const dialogRef = useRef<HTMLDivElement>(null);
  const inputRef = useRef<HTMLInputElement>(null);
  const previousFocusRef = useRef<HTMLElement | null>(null);
  const user = useAuthStore((s) => s.user);
  const theme = useAuthStore((s) => s.theme);
  const toggleTheme = useAuthStore((s) => s.toggleTheme);

  const items: CommandItem[] = [
    {
      id: "fleet",
      label: "Go to Fleet Devices",
      hint: "View live devices & status",
      icon: Monitor,
      action: () => navigate("/devices"),
    },
    ...(user?.role === "admin" || user?.role === "operator"
      ? [
          {
            id: "sessions",
            label: "Go to Active Relay Sessions",
            hint: "Monitor & kick live relayed sessions",
            icon: Activity,
            action: () => navigate("/sessions"),
          },
          {
            id: "audits",
            label: "Go to Audit Logs",
            hint: "Search & export connection, file, and security audits",
            icon: FileSearch,
            action: () => navigate("/audits"),
          },
        ]
      : []),
    {
      id: "ab",
      label: "Go to Address Books",
      hint: "Personal & shared address books, peers & tags",
      icon: BookUser,
      action: () => navigate("/address-book"),
    },
    ...(user?.role === "admin" || user?.role === "operator"
      ? [
          {
            id: "groups",
            label: "Go to Groups & Device ACLs",
            hint: "User groups, device groups & ACL permissions",
            icon: Layers,
            action: () => navigate("/groups"),
          },
        ]
      : []),
    ...(user?.role === "admin"
      ? [
          {
            id: "users",
            label: "Go to Users",
            hint: "Create & manage accounts",
            icon: Users,
            action: () => navigate("/users"),
          },
          {
            id: "settings",
            label: "Go to System Settings",
            hint: "Admission, retention, password policy & OIDC SSO",
            icon: Settings,
            action: () => navigate("/settings"),
          },
        ]
      : []),
    {
      id: "account",
      label: "Go to Account & Security",
      hint: "Change password & review account info",
      icon: KeyRound,
      action: () => navigate("/account"),
    },
    {
      id: "setup",
      label: "Go to Setup Guide & Activity",
      hint: "ID/Relay key, sessions & audits",
      icon: Terminal,
      action: () => navigate("/setup"),
    },
    {
      id: "theme",
      label: `Switch to ${theme === "dark" ? "Light" : "Dark"} Theme`,
      hint: "Toggle console appearance",
      icon: theme === "dark" ? Sun : Moon,
      action: () => toggleTheme(),
    },
  ];

  const q = query.trim().toLowerCase();
  const filtered = q
    ? items.filter(
        (i) =>
          i.label.toLowerCase().includes(q) || i.hint.toLowerCase().includes(q),
      )
    : items;

  // M2-14: Save trigger focus on open, trap Tab/Shift+Tab inside dialog, handle global Escape,
  // and restore previous focus cleanly on close.
  useEffect(() => {
    if (!open) return;

    previousFocusRef.current =
      document.activeElement instanceof HTMLElement
        ? document.activeElement
        : null;

    setQuery("");
    setSelectedIdx(0);
    const focusTimer = window.setTimeout(() => inputRef.current?.focus(), 0);

    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === "Escape") {
        e.preventDefault();
        onClose();
        return;
      }
      if (e.key === "Tab" && dialogRef.current) {
        const focusables = dialogRef.current.querySelectorAll<HTMLElement>(
          'input, button:not([disabled]), [tabindex]:not([tabindex="-1"])',
        );
        if (focusables.length === 0) return;
        const first = focusables[0];
        const last = focusables[focusables.length - 1];
        if (!first || !last) return;
        if (e.shiftKey) {
          if (document.activeElement === first || !dialogRef.current.contains(document.activeElement)) {
            e.preventDefault();
            last.focus();
          }
        } else if (
          document.activeElement === last ||
          !dialogRef.current.contains(document.activeElement)
        ) {
          e.preventDefault();
          first.focus();
        }
      }
    };

    window.addEventListener("keydown", onKeyDown);
    return () => {
      window.clearTimeout(focusTimer);
      window.removeEventListener("keydown", onKeyDown);
      const prev = previousFocusRef.current;
      previousFocusRef.current = null;
      if (prev && prev.isConnected) {
        window.requestAnimationFrame(() => prev.focus());
      }
    };
  }, [open, onClose]);

  if (!open) return null;

  const clampedIdx = Math.min(selectedIdx, Math.max(0, filtered.length - 1));

  return (
    <div
      className="fixed inset-0 z-50 flex items-start justify-center bg-black/60 px-4 pt-24 backdrop-blur-xs"
      role="dialog"
      aria-modal="true"
      aria-label="Command Palette"
      onClick={onClose}
    >
      <div
        ref={dialogRef}
        className="cinder-surface w-full max-w-lg overflow-hidden rounded-xl shadow-2xl"
        onClick={(e) => e.stopPropagation()}
      >
        <div className="cinder-border flex items-center gap-2.5 border-b px-4 py-3">
          <Search className="cinder-muted h-4 w-4 shrink-0" />
          <input
            ref={inputRef}
            type="text"
            value={query}
            onChange={(e) => {
              setQuery(e.target.value);
              setSelectedIdx(0);
            }}
            onKeyDown={(e) => {
              if (e.key === "ArrowDown") {
                e.preventDefault();
                setSelectedIdx((i) => Math.min(i + 1, filtered.length - 1));
              } else if (e.key === "ArrowUp") {
                e.preventDefault();
                setSelectedIdx((i) => Math.max(i - 1, 0));
              } else if (e.key === "Enter" && filtered[clampedIdx]) {
                e.preventDefault();
                filtered[clampedIdx].action();
                onClose();
              }
            }}
            placeholder="Jump to view or run action..."
            className="w-full bg-transparent text-sm outline-none"
          />
          <kbd className="cinder-elevated cinder-muted rounded px-1.5 py-0.5 text-[11px]">
            ESC
          </kbd>
        </div>
        <div className="max-h-72 overflow-y-auto p-1.5">
          {filtered.length === 0 ? (
            <p className="cinder-muted px-3 py-6 text-center text-sm">
              No matching commands
            </p>
          ) : (
            filtered.map((item, idx) => {
              const Icon = item.icon;
              const active = idx === clampedIdx;
              return (
                <button
                  key={item.id}
                  type="button"
                  onMouseEnter={() => setSelectedIdx(idx)}
                  onClick={() => {
                    item.action();
                    onClose();
                  }}
                  className={`flex w-full items-center justify-between rounded-lg px-3 py-2.5 text-left text-sm transition-colors ${
                    active
                      ? "bg-amber-500/15 text-amber-600 dark:text-amber-300"
                      : "hover:bg-black/5 dark:hover:bg-white/5"
                  }`}
                >
                  <span className="flex items-center gap-2.5 font-medium">
                    <Icon className="h-4 w-4 shrink-0" />
                    {item.label}
                  </span>
                  <span className="cinder-muted text-xs">{item.hint}</span>
                </button>
              );
            })
          )}
        </div>
      </div>
    </div>
  );
}
