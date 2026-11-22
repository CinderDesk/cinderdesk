import { useEffect, useState, type FormEvent } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { ChevronLeft, ChevronRight, Plus, Tag, Trash2 } from "lucide-react";
import { adminApi } from "../lib/api";
import { useAuthStore } from "../store/auth";

const AB_PAGE_SIZE = 200;

export default function AddressBookView() {
  const queryClient = useQueryClient();
  const userId = useAuthStore((s) => s.user?.id ?? "anon");
  const [page, setPage] = useState(1);

  const abQuery = useQuery({
    queryKey: ["personal-ab", userId, page],
    queryFn: () => adminApi.personalAb(page, AB_PAGE_SIZE),
  });

  // M2-11: Automatically clamp back to the last valid page if deleting the final item
  // on page N shrinks total pages below N.
  useEffect(() => {
    if (!abQuery.data) return;
    const maxPage = Math.max(1, Math.ceil(abQuery.data.total / AB_PAGE_SIZE));
    if (page > maxPage) {
      setPage(maxPage);
    }
  }, [abQuery.data, page]);

  const [peerId, setPeerId] = useState("");
  const [alias, setAlias] = useState("");
  const [note, setNote] = useState("");
  const [tagsInput, setTagsInput] = useState("");
  const [newTag, setNewTag] = useState("");

  const addPeerMut = useMutation({
    mutationFn: () =>
      adminApi.addPersonalAbPeer({
        peer_id: peerId.trim(),
        alias: alias.trim() || undefined,
        note: note.trim() || undefined,
        tags: tagsInput
          .split(",")
          .map((t) => t.trim())
          .filter(Boolean),
      }),
    onSuccess: () => {
      setPeerId("");
      setAlias("");
      setNote("");
      setTagsInput("");
      void queryClient.invalidateQueries({ queryKey: ["personal-ab", userId] });
    },
  });

  const deletePeerMut = useMutation({
    mutationFn: (id: string) => adminApi.deletePersonalAbPeer(id),
    onSuccess: () => {
      void queryClient.invalidateQueries({ queryKey: ["personal-ab", userId] });
    },
  });

  const addTagMut = useMutation({
    mutationFn: (name: string) => adminApi.addPersonalAbTag(name),
    onSuccess: () => {
      setNewTag("");
      void queryClient.invalidateQueries({ queryKey: ["personal-ab", userId] });
    },
  });

  const deleteTagMut = useMutation({
    mutationFn: (name: string) => adminApi.deletePersonalAbTag(name),
    onSuccess: () => {
      void queryClient.invalidateQueries({ queryKey: ["personal-ab", userId] });
    },
  });

  const handleAddPeer = (e: FormEvent) => {
    e.preventDefault();
    if (!peerId.trim()) return;
    addPeerMut.mutate();
  };

  return (
    <div className="mx-auto max-w-5xl space-y-5">
      <div>
        <h1 className="text-xl font-semibold tracking-tight">
          Personal Address Book
        </h1>
        <p className="cinder-muted text-xs">
          Changes here sync automatically with your signed-in RustDesk 1.4.1+ / 1.5.x clients
        </p>
      </div>

      {/* Add Peer Form */}
      <form
        onSubmit={handleAddPeer}
        className="cinder-surface grid gap-3 rounded-xl p-4 sm:grid-cols-4"
      >
        <input
          type="text"
          required
          value={peerId}
          onChange={(e) => setPeerId(e.target.value)}
          placeholder="Peer ID (e.g. 185669937)"
          className="cinder-elevated rounded-lg px-3 py-2 font-mono text-xs outline-none focus:border-amber-500"
        />
        <input
          type="text"
          value={alias}
          onChange={(e) => setAlias(e.target.value)}
          placeholder="Alias (optional)"
          className="cinder-elevated rounded-lg px-3 py-2 text-xs outline-none focus:border-amber-500"
        />
        <input
          type="text"
          value={tagsInput}
          onChange={(e) => setTagsInput(e.target.value)}
          placeholder="Tags (comma-separated)"
          className="cinder-elevated rounded-lg px-3 py-2 text-xs outline-none focus:border-amber-500"
        />
        <button
          type="submit"
          disabled={addPeerMut.isPending}
          className="inline-flex items-center justify-center gap-1.5 rounded-lg bg-amber-500 px-3 py-2 text-xs font-semibold text-slate-950 hover:bg-amber-400 disabled:opacity-60"
        >
          <Plus className="h-3.5 w-3.5" />
          Add Contact
        </button>
      </form>

      {/* Tags Bar */}
      <div className="cinder-surface flex flex-wrap items-center gap-2 rounded-xl p-4">
        <span className="cinder-muted inline-flex items-center gap-1 text-xs font-medium">
          <Tag className="h-3.5 w-3.5" />
          Tags:
        </span>
        {(abQuery.data?.tags ?? []).map((t) => (
          <span
            key={t.name}
            className="cinder-elevated inline-flex items-center gap-1.5 rounded-full px-2.5 py-0.5 text-xs"
          >
            <span>{t.name}</span>
            <button
              type="button"
              onClick={() => deleteTagMut.mutate(t.name)}
              className="cinder-muted hover:text-rose-500"
              aria-label={`Delete tag ${t.name}`}
            >
              ×
            </button>
          </span>
        ))}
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
            placeholder="New tag..."
            className="cinder-elevated w-32 rounded-lg px-2.5 py-1 text-xs outline-none focus:border-amber-500"
          />
          <button
            type="submit"
            className="cinder-elevated rounded-lg px-2.5 py-1 text-xs font-medium hover:border-amber-500/50"
          >
            Add
          </button>
        </form>
      </div>

      {/* Contacts Table */}
      <div className="cinder-surface overflow-hidden rounded-xl">
        {abQuery.isLoading ? (
          <div className="cinder-muted p-10 text-center text-sm">
            Loading address book...
          </div>
        ) : abQuery.isError ? (
          <div
            role="alert"
            className="flex flex-col items-center justify-center gap-3 p-10 text-center text-sm text-rose-600 dark:text-rose-400"
          >
            <p>
              Failed to load address book:{" "}
              {abQuery.error instanceof Error
                ? abQuery.error.message
                : "unexpected error"}
            </p>
            <button
              type="button"
              onClick={() => void abQuery.refetch()}
              className="cinder-elevated rounded-lg px-3 py-1.5 text-xs font-medium"
            >
              Retry
            </button>
          </div>
        ) : !abQuery.data || abQuery.data.peers.length === 0 ? (
          <div className="cinder-muted p-10 text-center text-sm">
            Your personal address book is empty.
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="cinder-elevated cinder-muted">
                <tr>
                  <th className="px-4 py-2.5 font-medium">Peer ID</th>
                  <th className="px-4 py-2.5 font-medium">Alias</th>
                  <th className="px-4 py-2.5 font-medium">Host / Platform</th>
                  <th className="px-4 py-2.5 font-medium">Tags</th>
                  <th className="px-4 py-2.5 font-medium text-right">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[var(--border-hairline)]">
                {abQuery.data.peers.map((p) => (
                  <tr key={p.id}>
                    <td className="px-4 py-3 font-mono font-medium">
                      {p.peer_id}
                    </td>
                    <td className="px-4 py-3">{p.alias || "—"}</td>
                    <td className="cinder-muted px-4 py-3">
                      {[p.hostname, p.platform].filter(Boolean).join(" · ") || "—"}
                    </td>
                    <td className="px-4 py-3">
                      <div className="flex flex-wrap gap-1">
                        {p.tags.map((tag) => (
                          <span
                            key={tag}
                            className="rounded-full bg-amber-500/15 px-2 py-0.5 text-[11px] font-medium text-amber-700 dark:text-amber-300"
                          >
                            {tag}
                          </span>
                        ))}
                      </div>
                    </td>
                    <td className="px-4 py-3 text-right">
                      <button
                        type="button"
                        onClick={() => deletePeerMut.mutate(p.peer_id)}
                        className="cinder-muted inline-flex items-center gap-1 rounded px-2 py-1 hover:bg-rose-500/10 hover:text-rose-500"
                        aria-label={`Remove ${p.peer_id}`}
                      >
                        <Trash2 className="h-3.5 w-3.5" />
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
        {abQuery.data && abQuery.data.total > AB_PAGE_SIZE && (
          <div className="cinder-border flex items-center justify-between border-t px-4 py-2.5 text-xs">
            <span className="cinder-muted">
              Page {page} of {Math.ceil(abQuery.data.total / AB_PAGE_SIZE)} ({abQuery.data.total} peers)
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
                disabled={page >= Math.ceil(abQuery.data.total / AB_PAGE_SIZE)}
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
