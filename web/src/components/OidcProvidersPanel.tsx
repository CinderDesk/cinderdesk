import { useState, type FormEvent } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Globe, Pencil, Plus, Trash2, X } from "lucide-react";
import {
  ApiError,
  type OidcProviderItem,
  type OidcTokenEndpointAuthMethod,
  adminApi,
} from "../lib/api";
import { useAuthStore } from "../store/auth";

type AuthMethodOption = "" | OidcTokenEndpointAuthMethod;

function formatTokenAuthMethod(
  method: OidcTokenEndpointAuthMethod | null | undefined,
): string {
  switch (method) {
    case "client_secret_basic":
      return "client_secret_basic";
    case "client_secret_post":
      return "client_secret_post";
    case "none":
      return "none (PKCE)";
    default:
      return "auto";
  }
}

export default function OidcProvidersPanel() {
  const queryClient = useQueryClient();
  const userId = useAuthStore((s) => s.user?.id ?? "anon");

  const providersQuery = useQuery({
    queryKey: ["oidc-providers", userId],
    queryFn: () => adminApi.listOidcProviders(),
  });

  const [name, setName] = useState("");
  const [issuerUrl, setIssuerUrl] = useState("");
  const [clientId, setClientId] = useState("");
  const [clientSecret, setClientSecret] = useState("");
  const [tokenAuthMethod, setTokenAuthMethod] = useState<AuthMethodOption>("");
  const [scopes, setScopes] = useState("openid email profile");
  const [autoRegister, setAutoRegister] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [statusMsg, setStatusMsg] = useState<string | null>(null);

  // Inline edit state for an existing provider (A04)
  const [editingId, setEditingId] = useState<string | null>(null);
  const [editName, setEditName] = useState("");
  const [editClientId, setEditClientId] = useState("");
  const [editTokenAuthMethod, setEditTokenAuthMethod] =
    useState<AuthMethodOption>("");
  const [editSecretMode, setEditSecretMode] = useState<
    "keep" | "replace" | "clear"
  >("keep");
  const [editClientSecret, setEditClientSecret] = useState("");
  const [editScopes, setEditScopes] = useState("");

  const startEdit = (p: OidcProviderItem) => {
    setEditingId(p.id);
    setEditName(p.name);
    setEditClientId(p.client_id);
    setEditTokenAuthMethod(p.token_endpoint_auth_method ?? "");
    setEditSecretMode("keep");
    setEditClientSecret("");
    setEditScopes(p.scopes ?? "");
    setError(null);
    setStatusMsg(null);
  };

  const createMut = useMutation({
    mutationFn: () =>
      adminApi.createOidcProvider({
        name: name.trim(),
        issuer_url: issuerUrl.trim(),
        client_id: clientId.trim(),
        client_secret: clientSecret,
        token_endpoint_auth_method: tokenAuthMethod || null,
        scopes: scopes.trim() || undefined,
        auto_register: autoRegister,
        is_enabled: true,
      }),
    onSuccess: (res) => {
      setName("");
      setIssuerUrl("");
      setClientId("");
      setClientSecret("");
      setTokenAuthMethod("");
      setScopes("openid email profile");
      setAutoRegister(false);
      setError(null);
      setStatusMsg(`OIDC provider "${res.provider.name}" created.`);
      void queryClient.invalidateQueries({ queryKey: ["oidc-providers", userId] });
    },
    onError: (err) => {
      setStatusMsg(null);
      setError(
        err instanceof ApiError ? err.message : "Failed to create OIDC provider",
      );
    },
  });

  const updateMut = useMutation({
    mutationFn: ({
      id,
      patch,
    }: {
      id: string;
      patch: {
        name?: string;
        client_id?: string;
        client_secret?: string;
        token_endpoint_auth_method?: OidcTokenEndpointAuthMethod | null;
        scopes?: string | null;
        is_enabled?: boolean;
        auto_register?: boolean;
      };
    }) => adminApi.updateOidcProvider(id, patch),
    onSuccess: (res) => {
      setError(null);
      if (editingId === res.provider.id) {
        setEditingId(null);
        setStatusMsg(`OIDC provider "${res.provider.name}" updated.`);
      }
      void queryClient.invalidateQueries({ queryKey: ["oidc-providers", userId] });
    },
    onError: (err) => {
      setStatusMsg(null);
      setError(
        err instanceof ApiError ? err.message : "Failed to update OIDC provider",
      );
    },
  });

  const deleteMut = useMutation({
    mutationFn: (id: string) => adminApi.deleteOidcProvider(id),
    onSuccess: () => {
      setError(null);
      setStatusMsg("OIDC provider deleted and bound sessions revoked.");
      void queryClient.invalidateQueries({ queryKey: ["oidc-providers", userId] });
    },
    onError: (err) => {
      setError(
        err instanceof ApiError ? err.message : "Failed to delete OIDC provider",
      );
    },
  });

  const handleCreate = (e: FormEvent) => {
    e.preventDefault();
    setError(null);
    setStatusMsg(null);
    createMut.mutate();
  };

  const handleSaveEdit = (e: FormEvent, provider: OidcProviderItem) => {
    e.preventDefault();
    setError(null);
    setStatusMsg(null);
    const patch: {
      name?: string;
      client_id?: string;
      client_secret?: string;
      token_endpoint_auth_method?: OidcTokenEndpointAuthMethod | null;
      scopes?: string | null;
    } = {
      name: editName.trim(),
      client_id: editClientId.trim(),
      token_endpoint_auth_method: editTokenAuthMethod || null,
      scopes: editScopes.trim() || null,
    };
    if (editSecretMode === "replace") {
      patch.client_secret = editClientSecret;
    } else if (editSecretMode === "clear") {
      patch.client_secret = "";
    }
    updateMut.mutate({ id: provider.id, patch });
  };

  const providers: OidcProviderItem[] = providersQuery.data?.providers ?? [];
  const editingProvider =
    editingId != null ? providers.find((p) => p.id === editingId) ?? null : null;

  return (
    <div className="cinder-surface space-y-4 rounded-xl p-5">
      <div className="flex items-center gap-2">
        <Globe className="h-4 w-4 text-amber-500" />
        <div>
          <h2 className="text-sm font-semibold">OIDC Single Sign-On Providers</h2>
          <p className="cinder-muted text-[11px]">
            Configure OpenID Connect identity providers (PKCE S256). Issuer URL is
            immutable after creation; disabling a provider immediately revokes all
            sessions bound to it.
          </p>
        </div>
      </div>

      <form
        onSubmit={handleCreate}
        className="cinder-elevated grid gap-3 rounded-lg p-4 sm:grid-cols-2"
      >
        <input
          type="text"
          required
          value={name}
          onChange={(e) => setName(e.target.value)}
          placeholder="Provider name (e.g. Authentik, Okta)"
          className="cinder-surface rounded-lg px-3 py-2 text-xs outline-none focus:border-amber-500"
        />
        <input
          type="url"
          required
          value={issuerUrl}
          onChange={(e) => setIssuerUrl(e.target.value)}
          placeholder="Issuer URL (https://idp.example.com/...)"
          className="cinder-surface rounded-lg px-3 py-2 font-mono text-xs outline-none focus:border-amber-500"
        />
        <input
          type="text"
          required
          value={clientId}
          onChange={(e) => setClientId(e.target.value)}
          placeholder="Client ID"
          className="cinder-surface rounded-lg px-3 py-2 font-mono text-xs outline-none focus:border-amber-500"
        />
        <input
          type="password"
          value={clientSecret}
          onChange={(e) => setClientSecret(e.target.value)}
          placeholder="Client Secret (optional for public PKCE clients)"
          className="cinder-surface rounded-lg px-3 py-2 text-xs outline-none focus:border-amber-500"
        />
        <select
          aria-label="Token endpoint authentication method"
          value={tokenAuthMethod}
          onChange={(e) =>
            setTokenAuthMethod(e.target.value as AuthMethodOption)
          }
          className="cinder-surface rounded-lg px-3 py-2 text-xs outline-none focus:border-amber-500"
        >
          <option value="">Token Auth: Auto (Discovery Default)</option>
          <option value="client_secret_basic">
            Token Auth: client_secret_basic (HTTP Basic)
          </option>
          <option value="client_secret_post">
            Token Auth: client_secret_post (Form Body)
          </option>
          <option value="none">Token Auth: none (Public PKCE Client)</option>
        </select>
        <input
          type="text"
          value={scopes}
          onChange={(e) => setScopes(e.target.value)}
          placeholder="Scopes (default: openid email profile)"
          className="cinder-surface rounded-lg px-3 py-2 font-mono text-xs outline-none focus:border-amber-500"
        />
        <div className="flex items-center justify-between gap-3 sm:col-span-2">
          <label className="inline-flex cursor-pointer items-center gap-2 text-xs">
            <input
              type="checkbox"
              checked={autoRegister}
              onChange={(e) => setAutoRegister(e.target.checked)}
              className="h-3.5 w-3.5 accent-amber-500"
            />
            <span>Auto-register new users (JIT)</span>
          </label>
          <button
            type="submit"
            disabled={createMut.isPending}
            className="inline-flex shrink-0 items-center gap-1 rounded-lg bg-amber-500 px-3 py-2 text-xs font-semibold text-slate-950 hover:bg-amber-400 disabled:opacity-50"
          >
            <Plus className="h-3.5 w-3.5" />
            {createMut.isPending ? "Validating..." : "Add Provider"}
          </button>
        </div>
      </form>

      {error && (
        <div
          role="alert"
          className="rounded-lg border border-rose-500/30 bg-rose-500/10 px-3 py-2 text-xs text-rose-600 dark:text-rose-300"
        >
          {error}
        </div>
      )}
      {statusMsg && (
        <div
          role="status"
          className="rounded-lg border border-emerald-500/30 bg-emerald-500/10 px-3 py-2 text-xs text-emerald-700 dark:text-emerald-300"
        >
          {statusMsg}
        </div>
      )}

      {editingProvider && (
        <form
          onSubmit={(e) => handleSaveEdit(e, editingProvider)}
          className="space-y-3 rounded-lg border border-amber-500/40 bg-amber-500/5 p-4"
        >
          <div className="flex items-center justify-between">
            <div className="text-xs font-semibold">
              Edit OIDC Provider: {editingProvider.name}
            </div>
            <button
              type="button"
              onClick={() => setEditingId(null)}
              className="cinder-muted rounded p-1 hover:text-[var(--text-primary)]"
              aria-label="Cancel editing provider"
            >
              <X className="h-3.5 w-3.5" />
            </button>
          </div>
          <div className="grid gap-3 sm:grid-cols-2">
            <input
              type="text"
              required
              value={editName}
              onChange={(e) => setEditName(e.target.value)}
              placeholder="Provider name"
              className="cinder-surface rounded-lg px-3 py-2 text-xs outline-none focus:border-amber-500"
            />
            <input
              type="text"
              required
              value={editClientId}
              onChange={(e) => setEditClientId(e.target.value)}
              placeholder="Client ID"
              className="cinder-surface rounded-lg px-3 py-2 font-mono text-xs outline-none focus:border-amber-500"
            />
            <select
              aria-label="Edit token endpoint authentication method"
              value={editTokenAuthMethod}
              onChange={(e) =>
                setEditTokenAuthMethod(e.target.value as AuthMethodOption)
              }
              className="cinder-surface rounded-lg px-3 py-2 text-xs outline-none focus:border-amber-500"
            >
              <option value="">Token Auth: Auto (Discovery Default)</option>
              <option value="client_secret_basic">
                Token Auth: client_secret_basic (HTTP Basic)
              </option>
              <option value="client_secret_post">
                Token Auth: client_secret_post (Form Body)
              </option>
              <option value="none">
                Token Auth: none (Public PKCE Client)
              </option>
            </select>
            <input
              type="text"
              value={editScopes}
              onChange={(e) => setEditScopes(e.target.value)}
              placeholder="Scopes (leave empty for default)"
              className="cinder-surface rounded-lg px-3 py-2 font-mono text-xs outline-none focus:border-amber-500"
            />
            <select
              aria-label="Client secret update action"
              value={editSecretMode}
              onChange={(e) =>
                setEditSecretMode(
                  e.target.value as "keep" | "replace" | "clear",
                )
              }
              className="cinder-surface rounded-lg px-3 py-2 text-xs outline-none focus:border-amber-500"
            >
              <option value="keep">
                Client Secret: Keep existing (
                {editingProvider.has_client_secret ? "configured" : "none"})
              </option>
              <option value="replace">
                Client Secret: Set / Rotate secret
              </option>
              <option value="clear">
                Client Secret: Clear secret (public PKCE)
              </option>
            </select>
            {editSecretMode === "replace" && (
              <input
                type="password"
                required
                value={editClientSecret}
                onChange={(e) => setEditClientSecret(e.target.value)}
                placeholder="New client secret"
                className="cinder-surface rounded-lg px-3 py-2 text-xs outline-none focus:border-amber-500"
              />
            )}
          </div>
          <div className="flex justify-end gap-2">
            <button
              type="button"
              onClick={() => setEditingId(null)}
              className="cinder-elevated rounded-lg px-3 py-1.5 text-xs font-medium"
            >
              Cancel
            </button>
            <button
              type="submit"
              disabled={updateMut.isPending}
              className="rounded-lg bg-amber-500 px-3 py-1.5 text-xs font-semibold text-slate-950 hover:bg-amber-400 disabled:opacity-50"
            >
              {updateMut.isPending ? "Saving..." : "Save Changes"}
            </button>
          </div>
        </form>
      )}

      {providers.length === 0 ? (
        <p className="cinder-muted text-xs">No OIDC providers configured yet.</p>
      ) : (
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="cinder-border cinder-muted border-b text-[11px] uppercase">
              <tr>
                <th className="py-2 pr-3">Provider</th>
                <th className="py-2 pr-3">Issuer URL (immutable)</th>
                <th className="py-2 pr-3">Client ID</th>
                <th className="py-2 pr-3">Token Auth</th>
                <th className="py-2 pr-3">JIT</th>
                <th className="py-2 pr-3">Status</th>
                <th className="py-2 text-right">Actions</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[var(--border-hairline)]">
              {providers.map((p) => (
                <tr key={p.id}>
                  <td className="py-2.5 pr-3 font-medium">{p.name}</td>
                  <td className="cinder-muted py-2.5 pr-3 font-mono text-[11px]">
                    {p.issuer_url}
                  </td>
                  <td className="cinder-muted py-2.5 pr-3 font-mono text-[11px]">
                    {p.client_id}
                  </td>
                  <td className="cinder-muted py-2.5 pr-3 font-mono text-[11px]">
                    <span>{formatTokenAuthMethod(p.token_endpoint_auth_method)}</span>
                    <span className="ml-1 opacity-70">
                      ({p.has_client_secret ? "secret" : "public"})
                    </span>
                  </td>
                  <td className="py-2.5 pr-3">
                    <button
                      type="button"
                      disabled={updateMut.isPending}
                      onClick={() =>
                        updateMut.mutate({
                          id: p.id,
                          patch: { auto_register: !p.auto_register },
                        })
                      }
                      className="cinder-elevated rounded px-2 py-0.5 text-[11px] hover:border-amber-500/50"
                    >
                      {p.auto_register ? "On" : "Off"}
                    </button>
                  </td>
                  <td className="py-2.5 pr-3">
                    <span
                      className={`inline-flex rounded px-2 py-0.5 text-[11px] font-medium ${
                        p.is_enabled
                          ? "bg-emerald-500/15 text-emerald-600 dark:text-emerald-300"
                          : "bg-slate-500/15 text-slate-500"
                      }`}
                    >
                      {p.is_enabled ? "Enabled" : "Disabled"}
                    </span>
                  </td>
                  <td className="py-2.5 text-right">
                    <div className="inline-flex items-center gap-2">
                      <button
                        type="button"
                        disabled={updateMut.isPending}
                        onClick={() => startEdit(p)}
                        className="cinder-elevated inline-flex items-center gap-1 rounded px-2 py-1 text-[11px] font-medium hover:border-amber-500/50"
                        aria-label={`Edit ${p.name}`}
                      >
                        <Pencil className="h-3 w-3" />
                        Edit
                      </button>
                      <button
                        type="button"
                        disabled={updateMut.isPending}
                        onClick={() => {
                          if (
                            !p.is_enabled ||
                            window.confirm(
                              `Disable '${p.name}'? All sessions signed in via '${p.name}' will be revoked immediately.`,
                            )
                          ) {
                            updateMut.mutate({
                              id: p.id,
                              patch: { is_enabled: !p.is_enabled },
                            });
                          }
                        }}
                        className="cinder-elevated rounded px-2.5 py-1 text-[11px] font-medium hover:border-amber-500/50"
                      >
                        {p.is_enabled ? "Disable" : "Enable"}
                      </button>
                      <button
                        type="button"
                        disabled={deleteMut.isPending}
                        onClick={() => {
                          if (
                            window.confirm(
                              `Delete OIDC provider '${p.name}'? Linked identities and active sessions for this provider will be permanently removed.`,
                            )
                          ) {
                            deleteMut.mutate(p.id);
                          }
                        }}
                        className="cinder-muted rounded p-1 hover:bg-rose-500/10 hover:text-rose-500"
                        aria-label={`Delete ${p.name}`}
                      >
                        <Trash2 className="h-3.5 w-3.5" />
                      </button>
                    </div>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
}
