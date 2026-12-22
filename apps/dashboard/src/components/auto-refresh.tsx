"use client";

import { useEffect, useState } from "react";
import { useRouter } from "next/navigation";

export function AutoRefresh() {
  const router = useRouter();
  const [paused, setPaused] = useState(false);

  useEffect(() => {
    if (paused) return;
    const timer = window.setInterval(() => router.refresh(), 10_000);
    return () => window.clearInterval(timer);
  }, [paused, router]);

  return (
    <button className="quiet-button refresh-button" type="button" aria-pressed={paused} onClick={() => setPaused((value) => !value)}>
      Auto-refresh {paused ? "paused" : "on"} · {paused ? "Resume" : "Pause"}
    </button>
  );
}
