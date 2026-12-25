"use client";

import { useCallback, useEffect, useRef, useState } from "react";

export function usePoll<T>(path: string, everyMs = 2000, initial?: T) {
  const [data, setData] = useState<T | undefined>(initial);
  const [error, setError] = useState<string | null>(null);
  const alive = useRef(true);

  const load = useCallback(async () => {
    try {
      const res = await fetch(path, { cache: "no-store" });
      if (!res.ok) throw new Error(`${res.status}`);
      const body = (await res.json()) as T;
      if (alive.current) {
        setData(body);
        setError(null);
      }
    } catch (e) {
      if (alive.current) setError(`could not reach the case store (${(e as Error).message})`);
    }
  }, [path]);

  useEffect(() => {
    alive.current = true;
    load();
    const id = setInterval(() => {
      if (document.visibilityState === "visible") load();
    }, everyMs);
    return () => {
      alive.current = false;
      clearInterval(id);
    };
  }, [load, everyMs]);

  return { data, error, reload: load };
}
