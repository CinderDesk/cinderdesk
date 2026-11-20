import { create } from "zustand";

export type OnlineFilter = "all" | "online" | "offline";

interface FleetUiState {
  search: string;
  onlineFilter: OnlineFilter;
  statusFilter: string;
  page: number;
  scrollTop: number;
  focusedPeerId: string | null;
  lastFocusedIndex: number;
  setSearch: (search: string) => void;
  setOnlineFilter: (onlineFilter: OnlineFilter) => void;
  setStatusFilter: (statusFilter: string) => void;
  setPage: (page: number) => void;
  setScrollTop: (scrollTop: number) => void;
  setFocusedPeer: (peerId: string | null, index?: number) => void;
  reset: () => void;
}

const initialFleetUi = {
  search: "",
  onlineFilter: "all" as OnlineFilter,
  statusFilter: "",
  page: 1,
  scrollTop: 0,
  focusedPeerId: null as string | null,
  lastFocusedIndex: -1,
};

export const useFleetUiStore = create<FleetUiState>((set) => ({
  ...initialFleetUi,
  setSearch: (search) => set({ search, page: 1 }),
  setOnlineFilter: (onlineFilter) => set({ onlineFilter }),
  setStatusFilter: (statusFilter) => set({ statusFilter, page: 1 }),
  setPage: (page) => set({ page }),
  setScrollTop: (scrollTop) => set({ scrollTop }),
  setFocusedPeer: (focusedPeerId, index) =>
    set((s) => ({
      focusedPeerId,
      lastFocusedIndex: index !== undefined ? index : s.lastFocusedIndex,
    })),
  reset: () => set({ ...initialFleetUi }),
}));
