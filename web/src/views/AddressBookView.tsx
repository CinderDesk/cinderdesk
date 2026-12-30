import { useEffect, useState, type FormEvent } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import {
  BookUser,
  ChevronLeft,
  ChevronRight,
  Lock,
  Monitor,
  Pencil,
  Plus,
  Share2,
  Tag,
  Trash2,
} from "lucide-react";
import {
  ClientHealthBadge,
  ConnectivityBadge,
} from "../components/StatusBadges";
import UserSearchSelect from "../components/UserSearchSelect";
import { useI18n } from "../i18n";
import {
  adminApi,
  type AbPeerItem,
  type SharedAbSummaryItem,
} from "../lib/api";
import { useAuthStore } from "../store/auth";
import { resolveConnectivity, usePresenceStore } from "../store/presence";

const AB_PAGE_SIZE = 200;

function AbPeerRow({
  peer,
  canWriteContent,
  onSelectDevice,
  onConnectBrowser,
  onDelete,
}: {
  peer: AbPeerItem;
  canWriteContent: boolean;
  onSelectDevice?: (peerId: string) => void;
  onConnectBrowser?: (peerId: string) => void;
  onDelete: (peerId: string) => void;
}) {
  const { t } = useI18n();
  const live = usePresenceStore((s) => s.byPeerId[peer.peer_id]);
  const freshness = usePresenceStore((s) => s.freshness);
  const connectivity = resolveConnectivity(live, freshness);
  const stale = freshness !== "live";
  const disconnected = freshness === "disconnected";
  const health = peer.client_health ?? "healthy";
  const canInspectDevice = Boolean(onSelectDevice && peer.device_status);
  const canConnect =
    Boolean(onConnectBrowser) &&
    connectivity === "online" &&
    Boolean(peer.can_connect_browser) &&
    health !== "unsupported_version";
  const hostPlatform =
    [
      peer.hostname || peer.device_hostname,
      peer.platform || peer.device_platform,
    ]
      .filter(Boolean)
      .join(" · ") || "—";

  return (
    <tr className="transition-colors hover:bg-amber-500/5">
      <td className="px-4 py-3 font-mono font-medium">
        {canInspectDevice ? (
          <button
            type="button"
            onClick={() => onSelectDevice?.(peer.peer_id)}
            className="text-left underline-offset-2 hover:text-amber-600 hover:underline dark:hover:text-amber-300"
          >
            {peer.peer_id}
          </button>
        ) : (
          peer.peer_id
        )}
      </td>
      <td className="px-4 py-3 font-medium">{peer.alias || "—"}</td>
      <td className="px-4 py-3">
        <div className="flex flex-wrap items-center gap-1.5">
          <ConnectivityBadge
            state={connectivity}
            stale={stale}
            disconnected={disconnected}
          />
          <ClientHealthBadge health={health} compact />
        </div>
      </td>
      <td className="cinder-muted px-4 py-3">{hostPlatform}</td>
      <td className="px-4 py-3">
        <div className="flex flex-wrap gap-1">
          {peer.tags.map((tag) => (
            <span
              key={tag}
              className="rounded-full bg-amber-500/15 px-2 py-0.5 text-[11px] font-medium text-amber-700 dark:text-amber-300"
            >
              {tag}
            </span>
          ))}
        </div>
      </td>
      <td className="px-4 py-3">
        {peer.has_password ? (
          <span className="cinder-muted inline-flex items-center gap-1 text-[11px]">
            <Lock className="h-3 w-3" />
            {t("common.saved")}
          </span>
        ) : (
          <span className="cinder-muted text-[11px]">—</span>
        )}
      </td>
      <td className="px-4 py-3 text-right">
        <div className="inline-flex items-center justify-end gap-2">
          {onConnectBrowser && (
            <div className="flex w-10 shrink-0 justify-end sm:w-20">
              {canConnect && (
                <button
                  type="button"
                  onClick={() => onConnectBrowser(peer.peer_id)}
                  aria-label={t("fleet.connectInBrowserTo", {
                    peerId: peer.peer_id,
                  })}
                  className="inline-flex shrink-0 items-center gap-1 rounded-md border border-amber-500/40 bg-amber-500/15 px-2.5 py-1 text-[11px] font-semibold text-amber-600 hover:bg-amber-500/25 dark:text-amber-300"
                >
                  <Monitor className="h-3 w-3" />
                  <span className="hidden sm:inline">{t("fleet.connect")}</span>
                </button>
              )}
            </div>
          )}
          {canWriteContent && (
            <button
              type="button"
              onClick={() => onDelete(peer.peer_id)}
              className="cinder-muted inline-flex items-center gap-1 rounded px-2 py-1 hover:bg-rose-500/10 hover:text-rose-500"
              aria-label={t("ab.removePeer", {
                peerId: peer.peer_id,
              })}
            >
              <Trash2 className="h-3.5 w-3.5" />
            </button>
          )}
        </div>
      </td>
    </tr>
  );
}

export default function AddressBookView({
  onSelectDevice,
  onConnectBrowser,
}: {
  onSelectDevice?: (peerId: string) => void;
  onConnectBrowser?: (peerId: string) => void;
} = {}) {
  const { t } = useI18n();
  const queryClient = useQueryClient();

  const ruleLabel = (rule: number): string => {
    if (rule >= 3) return t("ab.ruleFull");
    if (rule === 2) return t("ab.ruleRw");
    return t("ab.ruleRo");
  };
  const user = useAuthStore((s) => s.user);
  const userId = user?.id ?? "anon";
  const isAdmin = user?.role === "admin";
  const canListGroups = isAdmin || user?.role === "operator";

  const [mode, setMode] = useState<"personal" | "shared">("personal");
  const [page, setPage] = useState(1);
  const [selectedSharedGuid, setSelectedSharedGuid] = useState<string | null>(
    null,
  );

  // Personal AB query
  const personalQuery = useQuery({
    queryKey: ["personal-ab", userId, page],
    queryFn: () => adminApi.personalAb(page, AB_PAGE_SIZE),
    enabled: mode === "personal",
  });

  // Shared AB list query
  const sharedListQuery = useQuery({
    queryKey: ["shared-abs", userId],
    queryFn: () => adminApi.listSharedAbs(),
  });

  const activeSharedSummary: SharedAbSummaryItem | null =
    sharedListQuery.data?.data.find((b) => b.guid === selectedSharedGuid) ??
    sharedListQuery.data?.data[0] ??
    null;

  const activeGuid =
    mode === "shared" ? (activeSharedSummary?.guid ?? null) : null;

  const sharedDetailQuery = useQuery({
    queryKey: ["shared-ab-detail", userId, activeGuid, page],
    queryFn: () => adminApi.getSharedAb(activeGuid!, page, AB_PAGE_SIZE),
    enabled: mode === "shared" && Boolean(activeGuid),
  });

  const activeBook =
    mode === "shared"
      ? (sharedDetailQuery.data?.book ?? activeSharedSummary)
      : null;

  const canWriteContent =
    mode === "personal" ? true : (activeBook?.rule ?? 0) >= 2;
  const canEditBookMeta = mode === "shared" && (activeBook?.rule ?? 0) >= 3;
  const canManageRules =
    mode === "shared" && Boolean(activeBook?.can_manage_rules);

  const sharedRulesQuery = useQuery({
    queryKey: ["shared-ab-rules", userId, activeGuid],
    queryFn: () => adminApi.listSharedAbRules(activeGuid!),
    enabled: canManageRules && Boolean(activeGuid),
  });

  const userGroupsQuery = useQuery({
    queryKey: ["user-groups", userId, "ab-rules-picker"],
    queryFn: () => adminApi.listUserGroups(),
    enabled: canManageRules && canListGroups,
  });

  const activeData =
    mode === "personal" ? personalQuery.data : sharedDetailQuery.data;

  // M2-11: Clamp page back to max valid page when deletions shrink totals.
  useEffect(() => {
    if (!activeData) return;
    const maxPage = Math.max(1, Math.ceil(activeData.total / AB_PAGE_SIZE));
    if (page > maxPage) {
      setPage(maxPage);
    }
  }, [activeData, page]);

  // Peer & tag form state
  const [peerId, setPeerId] = useState("");
  const [alias, setAlias] = useState("");
  const [note, setNote] = useState("");
  const [tagsInput, setTagsInput] = useState("");
  const [newTag, setNewTag] = useState("");
  const [renamingTag, setRenamingTag] = useState<string | null>(null);
  const [renameTagValue, setRenameTagValue] = useState("");

  // Shared book create/edit & rule form state
  const [newBookName, setNewBookName] = useState("");
  const [newBookNote, setNewBookNote] = useState("");
  const [editBookName, setEditBookName] = useState("");
  const [editBookNote, setEditBookNote] = useState("");
  const [rulePrincipalType, setRulePrincipalType] = useState<
    "user" | "user_group" | "everyone"
  >("everyone");
  const [rulePrincipalId, setRulePrincipalId] = useState("");
  const [ruleLevel, setRuleLevel] = useState<number>(1);

  const activeBookName = activeBook?.name ?? "";
  const activeBookNote = activeBook?.note ?? "";
  useEffect(() => {
    if (activeGuid) {
      setEditBookName(activeBookName);
      setEditBookNote(activeBookNote);
    }
  }, [activeGuid, activeBookName, activeBookNote]);

  const invalidateCurrentAb = () => {
    if (mode === "personal") {
      void queryClient.invalidateQueries({ queryKey: ["personal-ab", userId] });
    } else {
      void queryClient.invalidateQueries({
        queryKey: ["shared-ab-detail", userId, activeGuid],
      });
      void queryClient.invalidateQueries({ queryKey: ["shared-abs", userId] });
    }
    void queryClient.invalidateQueries({ queryKey: ["devices", userId] });
    void queryClient.invalidateQueries({ queryKey: ["device", userId] });
  };

  const addPeerMut = useMutation({
    mutationFn: () => {
      const payload = {
        peer_id: peerId.trim(),
        alias: alias.trim() || undefined,
        note: note.trim() || undefined,
        tags: tagsInput
          .split(",")
          .map((tag) => tag.trim())
          .filter(Boolean),
      };
      return mode === "personal"
        ? adminApi.addPersonalAbPeer(payload)
        : adminApi.addSharedAbPeer(activeGuid!, payload);
    },
    onSuccess: () => {
      setPeerId("");
      setAlias("");
      setNote("");
      setTagsInput("");
      invalidateCurrentAb();
    },
  });

  const deletePeerMut = useMutation({
    mutationFn: (id: string) =>
      mode === "personal"
        ? adminApi.deletePersonalAbPeer(id)
        : adminApi.deleteSharedAbPeer(activeGuid!, id),
    onSuccess: invalidateCurrentAb,
  });

  const addTagMut = useMutation({
    mutationFn: (name: string) =>
      mode === "personal"
        ? adminApi.addPersonalAbTag(name)
        : adminApi.addSharedAbTag(activeGuid!, name),
    onSuccess: () => {
      setNewTag("");
      invalidateCurrentAb();
    },
  });

  const renameTagMut = useMutation({
    mutationFn: ({ oldName, nextName }: { oldName: string; nextName: string }) =>
      mode === "personal"
        ? adminApi.updatePersonalAbTag(oldName, { name: nextName })
        : adminApi.updateSharedAbTag(activeGuid!, oldName, { name: nextName }),
    onSuccess: () => {
      setRenamingTag(null);
      setRenameTagValue("");
      invalidateCurrentAb();
    },
  });

  const deleteTagMut = useMutation({
    mutationFn: (name: string) =>
      mode === "personal"
        ? adminApi.deletePersonalAbTag(name)
        : adminApi.deleteSharedAbTag(activeGuid!, name),
    onSuccess: invalidateCurrentAb,
  });

  const createBookMut = useMutation({
    mutationFn: () =>
      adminApi.createSharedAb({
        name: newBookName.trim(),
        note: newBookNote.trim() || undefined,
      }),
    onSuccess: (created) => {
      setNewBookName("");
      setNewBookNote("");
      setSelectedSharedGuid(created.guid);
      setMode("shared");
      setPage(1);
      void queryClient.invalidateQueries({ queryKey: ["shared-abs", userId] });
    },
  });

  const updateBookMut = useMutation({
    mutationFn: () =>
      adminApi.updateSharedAb(activeGuid!, {
        name: editBookName.trim(),
        note: editBookNote.trim() || null,
      }),
    onSuccess: () => {
      void queryClient.invalidateQueries({ queryKey: ["shared-abs", userId] });
      void queryClient.invalidateQueries({
        queryKey: ["shared-ab-detail", userId, activeGuid],
      });
    },
  });

  const deleteBookMut = useMutation({
    mutationFn: (guid: string) => adminApi.deleteSharedAb(guid),
    onSuccess: () => {
      setSelectedSharedGuid(null);
      setPage(1);
      void queryClient.invalidateQueries({ queryKey: ["shared-abs", userId] });
    },
  });

  const upsertRuleMut = useMutation({
    mutationFn: () =>
      adminApi.upsertSharedAbRule(activeGuid!, {
        principal_type: rulePrincipalType,
        principal_id:
          rulePrincipalType === "everyone"
            ? undefined
            : rulePrincipalId.trim(),
        rule: ruleLevel,
      }),
    onSuccess: () => {
      setRulePrincipalId("");
      void queryClient.invalidateQueries({
        queryKey: ["shared-ab-rules", userId, activeGuid],
      });
    },
  });

  const deleteRuleMut = useMutation({
    mutationFn: (ruleId: string) =>
      adminApi.deleteSharedAbRule(activeGuid!, ruleId),
    onSuccess: () => {
      void queryClient.invalidateQueries({
        queryKey: ["shared-ab-rules", userId, activeGuid],
      });
    },
  });

  const handleAddPeer = (e: FormEvent) => {
    e.preventDefault();
    if (!peerId.trim()) return;
    addPeerMut.mutate();
  };

  const isLoading =
    mode === "personal"
      ? personalQuery.isLoading
      : sharedListQuery.isLoading ||
        (Boolean(activeGuid) && sharedDetailQuery.isLoading);
  const isError =
    mode === "personal" ? personalQuery.isError : sharedDetailQuery.isError;
  const errorObj =
    mode === "personal" ? personalQuery.error : sharedDetailQuery.error;

  return (
    <div className="mx-auto max-w-6xl space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-xl font-semibold tracking-tight">
            {t("ab.title")}
          </h1>
          <p className="cinder-muted text-xs">{t("ab.subtitle")}</p>
        </div>

        <div className="cinder-surface inline-flex rounded-lg p-1 text-xs">
          <button
            type="button"
            onClick={() => {
              setMode("personal");
              setPage(1);
            }}
            className={`inline-flex items-center gap-1.5 rounded-md px-3 py-1.5 font-medium transition-colors ${
              mode === "personal"
                ? "bg-amber-500 text-slate-950"
                : "cinder-muted hover:text-[var(--text-primary)]"
            }`}
          >
            <BookUser className="h-3.5 w-3.5" />
            {t("ab.personal")}
          </button>
          <button
            type="button"
            onClick={() => {
              setMode("shared");
              setPage(1);
            }}
            className={`inline-flex items-center gap-1.5 rounded-md px-3 py-1.5 font-medium transition-colors ${
              mode === "shared"
                ? "bg-amber-500 text-slate-950"
                : "cinder-muted hover:text-[var(--text-primary)]"
            }`}
          >
            <Share2 className="h-3.5 w-3.5" />
            {t("ab.sharedCount", { count: sharedListQuery.data?.total ?? 0 })}
          </button>
        </div>
      </div>

      {mode === "shared" && (
        <div className="grid gap-4 lg:grid-cols-3">
          {/* Create Shared Book */}
          <form
            onSubmit={(e) => {
              e.preventDefault();
              if (newBookName.trim()) createBookMut.mutate();
            }}
            className="cinder-surface space-y-2.5 rounded-xl p-4"
          >
            <h2 className="text-xs font-semibold">
              {t("ab.createSharedTitle")}
            </h2>
            <input
              type="text"
              required
              value={newBookName}
              onChange={(e) => setNewBookName(e.target.value)}
              placeholder={t("ab.bookNamePlaceholder")}
              className="cinder-elevated w-full rounded-lg px-3 py-1.5 text-xs outline-none focus:border-amber-500"
            />
            <input
              type="text"
              value={newBookNote}
              onChange={(e) => setNewBookNote(e.target.value)}
              placeholder={t("ab.optionalNotePlaceholder")}
              className="cinder-elevated w-full rounded-lg px-3 py-1.5 text-xs outline-none focus:border-amber-500"
            />
            {createBookMut.isError && (
              <p className="text-xs text-rose-500">
                {(createBookMut.error as Error).message}
              </p>
            )}
            <button
              type="submit"
              disabled={createBookMut.isPending}
              className="inline-flex w-full items-center justify-center gap-1.5 rounded-lg bg-amber-500 px-3 py-1.5 text-xs font-semibold text-slate-950 hover:bg-amber-400 disabled:opacity-60"
            >
              <Plus className="h-3.5 w-3.5" />
              {t("ab.createBook")}
            </button>
          </form>

          {/* Shared Books Selector */}
          <div className="cinder-surface overflow-hidden rounded-xl lg:col-span-2">
            <div className="cinder-border border-b px-4 py-2.5 text-xs font-semibold">
              {t("ab.visibleSharedTitle")}
            </div>
            {(sharedListQuery.data?.data ?? []).length === 0 ? (
              <div className="cinder-muted p-6 text-center text-xs">
                {t("ab.noShared")}
              </div>
            ) : (
              <div className="grid gap-2 p-3 sm:grid-cols-2">
                {(sharedListQuery.data?.data ?? []).map((b) => (
                  <button
                    key={b.guid}
                    type="button"
                    onClick={() => {
                      setSelectedSharedGuid(b.guid);
                      setPage(1);
                    }}
                    className={`rounded-lg border px-3 py-2.5 text-left text-xs transition-colors ${
                      activeGuid === b.guid
                        ? "border-amber-500/60 bg-amber-500/15"
                        : "cinder-border hover:bg-black/5 dark:hover:bg-white/5"
                    }`}
                  >
                    <div className="flex items-center justify-between gap-2">
                      <span className="truncate font-semibold">{b.name}</span>
                      <span className="cinder-elevated shrink-0 rounded-full px-2 py-0.5 text-[10px] font-medium">
                        {ruleLabel(b.rule)}
                      </span>
                    </div>
                    <div className="cinder-muted mt-1 flex items-center justify-between text-[11px]">
                      <span className="truncate">
                        {t("ab.ownerPrefix", {
                          owner: b.owner_username || "—",
                        })}
                        {b.is_owner ? t("ab.youSuffix") : ""}
                      </span>
                      <span>{t("ab.peersCount", { count: b.peer_count })}</span>
                    </div>
                  </button>
                ))}
              </div>
            )}
          </div>
        </div>
      )}

      {/* Selected Shared Book Metadata & Rules */}
      {mode === "shared" && activeBook && (
        <div className="cinder-surface space-y-4 rounded-xl p-4">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div>
              <h2 className="text-sm font-semibold">{activeBook.name}</h2>
              <p className="cinder-muted font-mono text-[11px]">
                {t("ab.effectiveAccess", {
                  guid: activeBook.guid,
                  rule: ruleLabel(activeBook.rule),
                })}
              </p>
            </div>
            {canManageRules && (
              <button
                type="button"
                disabled={deleteBookMut.isPending}
                onClick={() => {
                  if (
                    window.confirm(
                      t("ab.confirmDeleteBook", { name: activeBook.name }),
                    )
                  ) {
                    deleteBookMut.mutate(activeBook.guid);
                  }
                }}
                className="inline-flex items-center gap-1 rounded-lg border border-rose-500/30 bg-rose-500/10 px-2.5 py-1.5 text-xs font-medium text-rose-600 hover:bg-rose-500/20 dark:text-rose-400"
              >
                <Trash2 className="h-3.5 w-3.5" />
                {t("ab.deleteBook")}
              </button>
            )}
          </div>

          {canEditBookMeta && (
            <form
              onSubmit={(e) => {
                e.preventDefault();
                if (editBookName.trim()) updateBookMut.mutate();
              }}
              className="grid gap-2 sm:grid-cols-3"
            >
              <input
                type="text"
                required
                value={editBookName}
                onChange={(e) => setEditBookName(e.target.value)}
                placeholder={t("ab.bookNameInput")}
                className="cinder-elevated rounded-lg px-3 py-1.5 text-xs outline-none focus:border-amber-500"
              />
              <input
                type="text"
                value={editBookNote}
                onChange={(e) => setEditBookNote(e.target.value)}
                placeholder={t("ab.bookNoteInput")}
                className="cinder-elevated rounded-lg px-3 py-1.5 text-xs outline-none focus:border-amber-500"
              />
              <button
                type="submit"
                disabled={updateBookMut.isPending}
                className="cinder-elevated rounded-lg px-3 py-1.5 text-xs font-medium hover:border-amber-500/50"
              >
                {updateBookMut.isPending
                  ? t("common.saving")
                  : t("ab.updateBookDetails")}
              </button>
            </form>
          )}

          {canManageRules && (
            <div className="cinder-border space-y-3 border-t pt-3">
              <h3 className="text-xs font-semibold">{t("ab.sharingRules")}</h3>
              <form
                onSubmit={(e) => {
                  e.preventDefault();
                  if (
                    rulePrincipalType === "everyone" ||
                    rulePrincipalId.trim()
                  ) {
                    upsertRuleMut.mutate();
                  }
                }}
                className="grid items-end gap-2 sm:grid-cols-4"
              >
                <select
                  value={rulePrincipalType}
                  onChange={(e) => {
                    setRulePrincipalType(
                      e.target.value as "user" | "user_group" | "everyone",
                    );
                    setRulePrincipalId("");
                  }}
                  className="cinder-elevated rounded-lg px-2.5 py-1.5 text-xs outline-none focus:border-amber-500"
                >
                  <option value="everyone">{t("ab.everyone")}</option>
                  <option value="user_group">{t("ab.userGroup")}</option>
                  <option value="user">{t("ab.directUser")}</option>
                </select>
                {rulePrincipalType === "everyone" ? (
                  <div className="cinder-elevated cinder-muted flex items-center rounded-lg px-2.5 py-1.5 text-xs">
                    {t("ab.allAuthUsers")}
                  </div>
                ) : rulePrincipalType === "user" && isAdmin ? (
                  <UserSearchSelect
                    value={rulePrincipalId}
                    onChange={setRulePrincipalId}
                    emptyOptionLabel={t("ab.selectUser")}
                  />
                ) : rulePrincipalType === "user_group" && canListGroups ? (
                  <select
                    value={rulePrincipalId}
                    onChange={(e) => setRulePrincipalId(e.target.value)}
                    className="cinder-elevated rounded-lg px-2.5 py-1.5 text-xs outline-none focus:border-amber-500"
                  >
                    <option value="">{t("ab.selectUserGroup")}</option>
                    {(userGroupsQuery.data?.data ?? []).map((ug) => (
                      <option key={ug.id} value={ug.id}>
                        {ug.name}
                      </option>
                    ))}
                  </select>
                ) : (
                  <input
                    type="text"
                    value={rulePrincipalId}
                    onChange={(e) => setRulePrincipalId(e.target.value)}
                    placeholder={t("ab.targetUuidPlaceholder", {
                      type: rulePrincipalType,
                    })}
                    className="cinder-elevated rounded-lg px-2.5 py-1.5 font-mono text-xs outline-none focus:border-amber-500"
                  />
                )}
                <select
                  value={ruleLevel}
                  onChange={(e) => setRuleLevel(Number(e.target.value))}
                  className="cinder-elevated rounded-lg px-2.5 py-1.5 text-xs outline-none focus:border-amber-500"
                >
                  <option value={1}>{t("ab.ruleOpt1")}</option>
                  <option value={2}>{t("ab.ruleOpt2")}</option>
                  <option value={3}>{t("ab.ruleOpt3")}</option>
                </select>
                <button
                  type="submit"
                  disabled={upsertRuleMut.isPending}
                  className="rounded-lg bg-amber-500 px-3 py-1.5 text-xs font-semibold text-slate-950 hover:bg-amber-400 disabled:opacity-50"
                >
                  {t("ab.saveRule")}
                </button>
              </form>
              {upsertRuleMut.isError && (
                <p className="text-xs text-rose-500">
                  {(upsertRuleMut.error as Error).message}
                </p>
              )}
              {(sharedRulesQuery.data?.data ?? []).length > 0 && (
                <div className="flex flex-wrap gap-2">
                  {(sharedRulesQuery.data?.data ?? []).map((r) => (
                    <span
                      key={r.id}
                      className="cinder-elevated inline-flex items-center gap-2 rounded-full px-3 py-1 text-xs"
                    >
                      <span>
                        <strong>
                          {r.principal_type === "everyone"
                            ? t("ab.everyone")
                            : r.principal_type === "user_group"
                              ? t("ab.userGroup")
                              : t("ab.directUser")}
                        </strong>
                        :{" "}
                        {r.principal_type === "everyone"
                          ? t("ab.allUsers")
                          : r.principal_name || r.principal_id}{" "}
                        ({ruleLabel(r.rule)})
                      </span>
                      <button
                        type="button"
                        onClick={() => deleteRuleMut.mutate(r.id)}
                        className="cinder-muted hover:text-rose-500"
                        aria-label={t("ab.deleteRule")}
                      >
                        ×
                      </button>
                    </span>
                  ))}
                </div>
              )}
            </div>
          )}
        </div>
      )}

      {/* Content Area (Personal OR Active Shared Book) */}
      {(mode === "personal" || activeBook) && (
        <>
          {/* Add Peer Form */}
          {canWriteContent && (
            <form
              onSubmit={handleAddPeer}
              className="cinder-surface grid gap-3 rounded-xl p-4 sm:grid-cols-4"
            >
              <input
                type="text"
                required
                value={peerId}
                onChange={(e) => setPeerId(e.target.value)}
                placeholder={t("ab.peerIdPlaceholder")}
                className="cinder-elevated rounded-lg px-3 py-2 font-mono text-xs outline-none focus:border-amber-500"
              />
              <input
                type="text"
                value={alias}
                onChange={(e) => setAlias(e.target.value)}
                placeholder={t("ab.aliasPlaceholder")}
                className="cinder-elevated rounded-lg px-3 py-2 text-xs outline-none focus:border-amber-500"
              />
              <input
                type="text"
                value={tagsInput}
                onChange={(e) => setTagsInput(e.target.value)}
                placeholder={t("ab.tagsPlaceholder")}
                className="cinder-elevated rounded-lg px-3 py-2 text-xs outline-none focus:border-amber-500"
              />
              <button
                type="submit"
                disabled={addPeerMut.isPending}
                className="inline-flex items-center justify-center gap-1.5 rounded-lg bg-amber-500 px-3 py-2 text-xs font-semibold text-slate-950 hover:bg-amber-400 disabled:opacity-60"
              >
                <Plus className="h-3.5 w-3.5" />
                {t("ab.addContact")}
              </button>
            </form>
          )}

          {/* Tags Bar */}
          <div className="cinder-surface flex flex-wrap items-center gap-2 rounded-xl p-4">
            <span className="cinder-muted inline-flex items-center gap-1 text-xs font-medium">
              <Tag className="h-3.5 w-3.5" />
              {t("ab.tagsLabel")}
            </span>
            {(activeData?.tags ?? []).map((tagItem) =>
              renamingTag === tagItem.name ? (
                <form
                  key={tagItem.name}
                  onSubmit={(e) => {
                    e.preventDefault();
                    if (renameTagValue.trim()) {
                      renameTagMut.mutate({
                        oldName: tagItem.name,
                        nextName: renameTagValue.trim(),
                      });
                    }
                  }}
                  className="inline-flex items-center gap-1"
                >
                  <input
                    type="text"
                    value={renameTagValue}
                    onChange={(e) => setRenameTagValue(e.target.value)}
                    className="cinder-elevated w-28 rounded px-2 py-0.5 text-xs outline-none focus:border-amber-500"
                    autoFocus
                  />
                  <button
                    type="submit"
                    className="rounded bg-amber-500 px-2 py-0.5 text-[11px] font-semibold text-slate-950"
                  >
                    {t("common.save")}
                  </button>
                  <button
                    type="button"
                    onClick={() => setRenamingTag(null)}
                    className="cinder-muted text-[11px]"
                  >
                    {t("common.cancel")}
                  </button>
                </form>
              ) : (
                <span
                  key={tagItem.name}
                  className="cinder-elevated inline-flex items-center gap-1.5 rounded-full px-2.5 py-0.5 text-xs"
                >
                  <span>{tagItem.name}</span>
                  {canWriteContent && (
                    <>
                      <button
                        type="button"
                        onClick={() => {
                          setRenamingTag(tagItem.name);
                          setRenameTagValue(tagItem.name);
                        }}
                        className="cinder-muted hover:text-amber-500"
                        aria-label={t("ab.renameTag", { name: tagItem.name })}
                      >
                        <Pencil className="h-2.5 w-2.5" />
                      </button>
                      <button
                        type="button"
                        onClick={() => deleteTagMut.mutate(tagItem.name)}
                        className="cinder-muted hover:text-rose-500"
                        aria-label={t("ab.deleteTag", { name: tagItem.name })}
                      >
                        ×
                      </button>
                    </>
                  )}
                </span>
              ),
            )}
            {canWriteContent && (
              <form
                onSubmit={(e) => {
                  e.preventDefault();
                  if (newTag.trim()) addTagMut.mutate(newTag.trim());
                }}
                className="ml-auto flex items-center gap-1.5"
              >
                <input
                  type="text"
                  value={newTag}
                  onChange={(e) => setNewTag(e.target.value)}
                  placeholder={t("ab.newTagPlaceholder")}
                  className="cinder-elevated w-32 rounded-lg px-2.5 py-1 text-xs outline-none focus:border-amber-500"
                />
                <button
                  type="submit"
                  className="cinder-elevated rounded-lg px-2.5 py-1 text-xs font-medium hover:border-amber-500/50"
                >
                  {t("common.add")}
                </button>
              </form>
            )}
          </div>

          {/* Contacts Table */}
          <div className="cinder-surface overflow-hidden rounded-xl">
            {isLoading ? (
              <div className="cinder-muted p-10 text-center text-sm">
                {t("ab.loading")}
              </div>
            ) : isError ? (
              <div
                role="alert"
                className="flex flex-col items-center justify-center gap-3 p-10 text-center text-sm text-rose-600 dark:text-rose-400"
              >
                <p>
                  {t("ab.loadError", {
                    msg:
                      errorObj instanceof Error
                        ? errorObj.message
                        : t("common.unexpectedError"),
                  })}
                </p>
                <button
                  type="button"
                  onClick={() =>
                    void (mode === "personal"
                      ? personalQuery.refetch()
                      : sharedDetailQuery.refetch())
                  }
                  className="cinder-elevated rounded-lg px-3 py-1.5 text-xs font-medium"
                >
                  {t("common.retry")}
                </button>
              </div>
            ) : !activeData || activeData.peers.length === 0 ? (
              <div className="cinder-muted p-10 text-center text-sm">
                {t("ab.empty")}
              </div>
            ) : (
              <div className="overflow-x-auto">
                <table className="w-full text-left text-xs">
                  <thead className="cinder-elevated cinder-muted">
                    <tr>
                      <th className="px-4 py-2.5 font-medium">
                        {t("ab.colPeerId")}
                      </th>
                      <th className="px-4 py-2.5 font-medium">
                        {t("ab.colAlias")}
                      </th>
                      <th className="px-4 py-2.5 font-medium">
                        {t("common.status")}
                      </th>
                      <th className="px-4 py-2.5 font-medium">
                        {t("ab.colHostPlatform")}
                      </th>
                      <th className="px-4 py-2.5 font-medium">
                        {t("ab.colTags")}
                      </th>
                      <th className="px-4 py-2.5 font-medium">
                        {t("ab.colCredential")}
                      </th>
                      <th className="px-4 py-2.5 text-right font-medium">
                        {t("common.actions")}
                      </th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-[var(--border-hairline)]">
                    {activeData.peers.map((p) => (
                      <AbPeerRow
                        key={p.id}
                        peer={p}
                        canWriteContent={canWriteContent}
                        onSelectDevice={onSelectDevice}
                        onConnectBrowser={onConnectBrowser}
                        onDelete={(pid) => deletePeerMut.mutate(pid)}
                      />
                    ))}
                  </tbody>
                </table>
              </div>
            )}
            {activeData && activeData.total > AB_PAGE_SIZE && (
              <div className="cinder-border flex items-center justify-between border-t px-4 py-2.5 text-xs">
                <span className="cinder-muted">
                  {t("ab.pageFooter", {
                    page,
                    totalPages: Math.ceil(activeData.total / AB_PAGE_SIZE),
                    total: activeData.total,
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
                    disabled={page >= Math.ceil(activeData.total / AB_PAGE_SIZE)}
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
        </>
      )}
    </div>
  );
}
