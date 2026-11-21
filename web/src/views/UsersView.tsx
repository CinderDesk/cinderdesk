import { useEffect, useState, type FormEvent } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { ChevronLeft, ChevronRight, Shield, Trash2, UserPlus } from "lucide-react";
import { ApiError, adminApi } from "../lib/api";
import { formatRelativeTime } from "../lib/format";
import { useAuthStore } from "../store/auth";

const USERS_PAGE_SIZE = 100;

export default function UsersView() {
  const queryClient = useQueryClient();
  const currentUser = useAuthStore((s) => s.user);
  const userId = currentUser?.id ?? "anon";
  const [page, setPage] = useState(1);

  const usersQuery = useQuery({
    queryKey: ["users", userId, page],
    queryFn: () => adminApi.listUsers(undefined, page, USERS_PAGE_SIZE),
    enabled: currentUser?.role === "admin",
  });

  // M2-11: Automatically clamp back to the last valid page if deleting the final user
  // on page N shrinks total pages below N.
  useEffect(() => {
    if (!usersQuery.data) return;
    const maxPage = Math.max(1, Math.ceil(usersQuery.data.total / USERS_PAGE_SIZE));
    if (page > maxPage) {
      setPage(maxPage);
    }
  }, [usersQuery.data, page]);

  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [displayName, setDisplayName] = useState("");
  const [role, setRole] = useState<"admin" | "operator" | "user">("user");
  const [formError, setFormError] = useState<string | null>(null);

  const createMut = useMutation({
    mutationFn: () =>
      adminApi.createUser({
        username: username.trim(),
        password,
        role,
        display_name: displayName.trim() || undefined,
      }),
    onSuccess: () => {
      setUsername("");
      setPassword("");
      setDisplayName("");
      setRole("user");
      setFormError(null);
      void queryClient.invalidateQueries({ queryKey: ["users", userId] });
    },
    onError: (err) => {
      setFormError(err instanceof ApiError ? err.message : "Failed to create user");
    },
  });

  const toggleActiveMut = useMutation({
    mutationFn: ({ id, is_active }: { id: string; is_active: boolean }) =>
      adminApi.updateUser(id, { is_active }),
    onSuccess: () => {
      void queryClient.invalidateQueries({ queryKey: ["users", userId] });
    },
  });

  const deleteMut = useMutation({
    mutationFn: (id: string) => adminApi.deleteUser(id),
    onSuccess: () => {
      void queryClient.invalidateQueries({ queryKey: ["users", userId] });
    },
  });

  if (currentUser?.role !== "admin") {
    return (
      <div className="cinder-surface mx-auto max-w-3xl rounded-xl p-10 text-center text-sm text-rose-500">
        Administrator privileges are required to manage users.
      </div>
    );
  }

  const handleCreate = (e: FormEvent) => {
    e.preventDefault();
    setFormError(null);
    createMut.mutate();
  };

  return (
    <div className="mx-auto max-w-5xl space-y-5">
      <div>
        <h1 className="text-xl font-semibold tracking-tight">Users</h1>
        <p className="cinder-muted text-xs">
          Manage local accounts, RBAC roles, and active status (deactivating revokes active tokens immediately)
        </p>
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
            placeholder="Username"
            className="cinder-elevated rounded-lg px-3 py-2 text-xs outline-none focus:border-amber-500"
          />
          <input
            type="password"
            required
            minLength={8}
            value={password}
            onChange={(e) => setPassword(e.target.value)}
            placeholder="Password (8+ chars)"
            className="cinder-elevated rounded-lg px-3 py-2 text-xs outline-none focus:border-amber-500"
          />
          <input
            type="text"
            value={displayName}
            onChange={(e) => setDisplayName(e.target.value)}
            placeholder="Display Name"
            className="cinder-elevated rounded-lg px-3 py-2 text-xs outline-none focus:border-amber-500"
          />
          <select
            aria-label="User role"
            value={role}
            onChange={(e) =>
              setRole(e.target.value as "admin" | "operator" | "user")
            }
            className="cinder-elevated rounded-lg px-3 py-2 text-xs outline-none"
          >
            <option value="user">User</option>
            <option value="operator">Operator</option>
            <option value="admin">Admin</option>
          </select>
          <button
            type="submit"
            disabled={createMut.isPending}
            className="inline-flex items-center justify-center gap-1.5 rounded-lg bg-amber-500 px-3 py-2 text-xs font-semibold text-slate-950 hover:bg-amber-400 disabled:opacity-60"
          >
            <UserPlus className="h-3.5 w-3.5" />
            Create User
          </button>
        </div>
        {formError && <p className="text-xs text-rose-500">{formError}</p>}
      </form>

      {/* Users Table */}
      <div className="cinder-surface overflow-hidden rounded-xl">
        {usersQuery.isLoading ? (
          <div className="cinder-muted p-10 text-center text-sm">
            Loading users...
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="cinder-elevated cinder-muted">
                <tr>
                  <th className="px-4 py-2.5 font-medium">User</th>
                  <th className="px-4 py-2.5 font-medium">Role</th>
                  <th className="px-4 py-2.5 font-medium">Status</th>
                  <th className="px-4 py-2.5 font-medium">Last Login</th>
                  <th className="px-4 py-2.5 font-medium text-right">Actions</th>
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
                        <span className="cinder-elevated inline-flex items-center gap-1 rounded px-2 py-0.5 text-[11px] font-medium uppercase">
                          <Shield className="h-3 w-3 text-amber-500" />
                          {u.role}
                        </span>
                      </td>
                      <td className="px-4 py-3">
                        <span
                          className={`inline-flex rounded-full px-2 py-0.5 text-[11px] font-medium ${
                            u.is_active
                              ? "bg-emerald-500/15 text-emerald-600 dark:text-emerald-300"
                              : "bg-rose-500/15 text-rose-600 dark:text-rose-300"
                          }`}
                        >
                          {u.is_active ? "Active" : "Disabled"}
                        </span>
                      </td>
                      <td className="cinder-muted px-4 py-3">
                        {formatRelativeTime(u.last_login_at)}
                      </td>
                      <td className="px-4 py-3 text-right">
                        <div className="inline-flex items-center gap-2">
                          {!isSelf && (
                            <button
                              type="button"
                              onClick={() =>
                                toggleActiveMut.mutate({
                                  id: u.id,
                                  is_active: !u.is_active,
                                })
                              }
                              className="cinder-elevated rounded px-2.5 py-1 text-[11px] font-medium hover:border-amber-500/50"
                            >
                              {u.is_active ? "Disable" : "Enable"}
                            </button>
                          )}
                          {!isSelf && (
                            <button
                              type="button"
                              onClick={() => {
                                if (window.confirm(`Delete user '${u.username}'?`)) {
                                  deleteMut.mutate(u.id);
                                }
                              }}
                              className="cinder-muted rounded p-1 hover:bg-rose-500/10 hover:text-rose-500"
                              aria-label={`Delete ${u.username}`}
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
              Page {page} of {Math.ceil(usersQuery.data.total / USERS_PAGE_SIZE)} ({usersQuery.data.total} users)
            </span>
            <div className="flex items-center gap-2">
              <button
                type="button"
                disabled={page <= 1}
                onClick={() => setPage((p) => Math.max(1, p - 1))}
                className="cinder-elevated inline-flex items-center gap-1 rounded-md px-2.5 py-1 disabled:opacity-40"
              >
                <ChevronLeft className="h-3.5 w-3.5" />
                Prev
              </button>
              <button
                type="button"
                disabled={page >= Math.ceil(usersQuery.data.total / USERS_PAGE_SIZE)}
                onClick={() => setPage((p) => p + 1)}
                className="cinder-elevated inline-flex items-center gap-1 rounded-md px-2.5 py-1 disabled:opacity-40"
              >
                Next
                <ChevronRight className="h-3.5 w-3.5" />
              </button>
            </div>
          </div>
        )}
      </div>
    </div>
  );
}
