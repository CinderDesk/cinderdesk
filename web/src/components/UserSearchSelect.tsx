import { useEffect, useState } from "react";
import { useQuery } from "@tanstack/react-query";
import { adminApi } from "../lib/api";
import { type AdminUser, useAuthStore } from "../store/auth";

const PICKER_PAGE_SIZE = 50;

export interface UserSearchSelectProps {
  id?: string;
  value: string;
  selectedLabel?: string;
  onChange: (userId: string) => void;
  placeholder?: string;
  emptyOptionLabel?: string;
  showRole?: boolean;
  disabled?: boolean;
  className?: string;
}

function formatUserLabel(u: AdminUser, showRole: boolean): string {
  const base = u.display_name
    ? `@${u.username} — ${u.display_name}`
    : `@${u.username}`;
  return showRole ? `${base} (${u.role})` : base;
}

/**
 * Remote-searchable paginated user selector backed by `/admin/api/users?search=...` (F16).
 * Handles organizations with >200 users cleanly without silently truncating to page 1.
 */
export default function UserSearchSelect({
  id,
  value,
  selectedLabel,
  onChange,
  placeholder = "Search users by username, name, or email...",
  emptyOptionLabel = "Select a user...",
  showRole = false,
  disabled = false,
  className = "",
}: UserSearchSelectProps) {
  const authUserId = useAuthStore((s) => s.user?.id ?? "anon");
  const isAdmin = useAuthStore((s) => s.user?.role === "admin");

  const [searchInput, setSearchInput] = useState("");
  const [debouncedSearch, setDebouncedSearch] = useState("");
  const [page, setPage] = useState(1);
  const [knownLabels, setKnownLabels] = useState<Record<string, string>>({});

  useEffect(() => {
    const timer = window.setTimeout(() => {
      const next = searchInput.trim();
      setDebouncedSearch(next);
      setPage(1);
    }, 200);
    return () => window.clearTimeout(timer);
  }, [searchInput]);

  const usersQuery = useQuery({
    queryKey: [
      "users-remote-picker",
      authUserId,
      debouncedSearch,
      page,
      PICKER_PAGE_SIZE,
    ],
    queryFn: () =>
      adminApi.listUsers(debouncedSearch || undefined, page, PICKER_PAGE_SIZE),
    enabled: isAdmin && !disabled,
    placeholderData: (prev) => prev,
  });

  const items = usersQuery.data?.data ?? [];
  const total = usersQuery.data?.total ?? 0;
  const totalPages = Math.max(1, Math.ceil(total / PICKER_PAGE_SIZE));
  const displayPage = Math.min(page, totalPages);

  useEffect(() => {
    if (
      usersQuery.isSuccess &&
      !usersQuery.isPlaceholderData &&
      page > totalPages
    ) {
      setPage(totalPages);
    }
  }, [usersQuery.isSuccess, usersQuery.isPlaceholderData, page, totalPages]);

  const selectedInPage = items.some((u) => u.id === value);
  const fallbackSelectedLabel =
    value && !selectedInPage
      ? (knownLabels[value] ?? selectedLabel ?? value)
      : null;

  return (
    <div className={`space-y-1.5 ${className}`}>
      <div className="flex items-center gap-1.5">
        <input
          type="search"
          value={searchInput}
          disabled={disabled}
          onChange={(e) => setSearchInput(e.target.value)}
          placeholder={placeholder}
          aria-label={placeholder}
          className="cinder-elevated min-w-0 flex-1 rounded-lg px-2.5 py-1 text-xs outline-none focus:border-amber-500"
        />
        {total > PICKER_PAGE_SIZE && (
          <div className="inline-flex shrink-0 items-center gap-1 text-[11px]">
            <button
              type="button"
              disabled={displayPage <= 1 || usersQuery.isFetching}
              onClick={() => setPage((p) => Math.max(1, Math.min(p, totalPages) - 1))}
              className="cinder-elevated rounded px-1.5 py-1 disabled:opacity-40"
              aria-label="Previous user page"
            >
              Prev
            </button>
            <span className="cinder-muted font-mono">
              {displayPage}/{totalPages}
            </span>
            <button
              type="button"
              disabled={displayPage >= totalPages || usersQuery.isFetching}
              onClick={() => setPage((p) => Math.min(totalPages, p + 1))}
              className="cinder-elevated rounded px-1.5 py-1 disabled:opacity-40"
              aria-label="Next user page"
            >
              Next
            </button>
          </div>
        )}
      </div>

      <select
        id={id}
        value={value}
        disabled={disabled}
        onChange={(e) => {
          const nextId = e.target.value;
          const picked = items.find((u) => u.id === nextId);
          if (picked) {
            setKnownLabels((prev) => ({
              ...prev,
              [picked.id]: formatUserLabel(picked, showRole),
            }));
          }
          onChange(nextId);
        }}
        className="cinder-elevated w-full rounded-lg px-2.5 py-1.5 text-xs outline-none focus:border-amber-500"
      >
        <option value="">{emptyOptionLabel}</option>
        {fallbackSelectedLabel && (
          <option value={value}>{fallbackSelectedLabel}</option>
        )}
        {items.map((u) => (
          <option key={u.id} value={u.id}>
            {formatUserLabel(u, showRole)}
          </option>
        ))}
      </select>

      {usersQuery.isError && (
        <p className="text-[11px] text-rose-500">
          Failed to search users. Try again.
        </p>
      )}
      {total > PICKER_PAGE_SIZE && (
        <p className="cinder-muted text-[10px]">
          Showing {items.length} of {total} matching users — type to filter.
        </p>
      )}
    </div>
  );
}
