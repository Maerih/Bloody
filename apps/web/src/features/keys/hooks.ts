import { useQuery, useQueryClient } from "@tanstack/react-query";
import { useCallback, useState } from "react";
import { api, errorMessage, type ApiError } from "../../api/client";
import { queryKeys, useMe } from "../../api/hooks";
import type { SessionMethod } from "../../api/types";
import { rememberWay, type MyKey, type Way } from "./api";

export interface MySession {
  id: string;
  current: boolean;
  method: SessionMethod;
  browser: string;
  /** Name of the key it was opened with. */
  key: string | null;
  ip: string | null;
  createdAt: string;
  lastSeenAt: string;
}

const keysKey = ["auth", "keys"] as const;
const sessionsKey = ["auth", "sessions"] as const;
const items = <T>(path: string) => ({ signal }: { signal: AbortSignal }) => api.get<{ items: T[] }>(path, { signal }).then((r) => r.items);

/** `watch` looks again every few seconds: a key made on another device shows up by itself. */
export const useMyKeys = (opts: { enabled?: boolean; watch?: boolean } = {}) =>
  useQuery<MyKey[], ApiError>({ queryKey: keysKey, queryFn: items<MyKey>("/auth/keys"), enabled: opts.enabled ?? true, refetchInterval: opts.watch ? 4_000 : false });
export const useMySessions = () => useQuery<MySession[], ApiError>({ queryKey: sessionsKey, queryFn: items<MySession>("/auth/sessions") });

/** Fetch again what a change to someone's way in touches. */
export function useRefreshAccount(): () => void {
  const qc = useQueryClient();
  return useCallback(() => {
    for (const queryKey of [queryKeys.me, keysKey, sessionsKey]) void qc.invalidateQueries({ queryKey });
  }, [qc]);
}

/** After signing in: forget whatever an earlier person left in memory, and load this one's profile. */
export function useEnter(): (way: Way) => Promise<void> {
  const qc = useQueryClient();
  const { refetch } = useMe();
  return useCallback(
    async (way) => {
      rememberWay(way);
      qc.removeQueries({ predicate: (q) => q.queryKey[1] !== "me" });
      await refetch();
    },
    [qc, refetch],
  );
}

/** Runs something, stays busy while it does, and keeps what went wrong in words for the person. */
export function useAttempt() {
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const run = useCallback(async (work: () => Promise<unknown>, onProblem?: (err: unknown) => boolean | void): Promise<boolean> => {
    setBusy(true);
    setError("");
    try {
      await work();
      return true;
    } catch (err) {
      if (!onProblem?.(err)) setError(errorMessage(err));
      return false;
    } finally {
      setBusy(false);
    }
  }, []);
  const clear = useCallback(() => setError(""), []);
  return { busy, error, run, clear };
}
