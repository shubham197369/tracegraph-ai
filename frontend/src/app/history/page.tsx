"use client";

import Link from "next/link";
import React, { useEffect, useState } from "react";

const API_BASE = process.env.NEXT_PUBLIC_API_URL || "http://127.0.0.1:8000";
const BG_IMAGE_PATH = "ai-agents.jpg";

interface HistorySummaryItem {
  trace_id: string;
  tenant_id?: string;
  cache_key?: string;
  query: string;
  anchor_node?: string | null;
  culprit_node?: string | null;
  verification_status?: string | null;
  created_at?: string | null;
}

export default function AnalysisHistoryPage() {
  const [items, setItems] = useState<HistorySummaryItem[]>([]);
  const [search, setSearch] = useState("");
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  async function fetchHistory(queryText = "") {
    setLoading(true);
    setError(null);
    try {
      const url = new URL(`${API_BASE}/api/history`);
      url.searchParams.set("limit", "100");
      if (queryText.trim()) {
        url.searchParams.set("q", queryText.trim());
      }
      const res = await fetch(url.toString());
      if (!res.ok) {
        throw new Error(`HTTP ${res.status}`);
      }
      const data = await res.json();
      setItems(Array.isArray(data.items) ? data.items : []);
    } catch (err: unknown) {
      setError(err instanceof Error ? err.message : "Failed to load history.");
    } finally {
      setLoading(false);
    }
  }

  useEffect(() => {
    fetchHistory();
  }, []);

  return (
    <main className="relative min-h-screen bg-[#040711] text-slate-100 overflow-x-hidden selection:bg-fuchsia-500/30 selection:text-fuchsia-100">
      <div
        className="pointer-events-none fixed inset-0 bg-cover bg-center bg-no-repeat"
        style={{ backgroundImage: `url("/${BG_IMAGE_PATH}")` }}
      />
      <div className="pointer-events-none fixed inset-0 bg-[#040711]/75 backdrop-blur-[2px]" />

      <div className="relative z-10 max-w-6xl mx-auto px-4 sm:px-6 lg:px-8 py-8 space-y-6">
        <header className="rounded-2xl bg-slate-900/75 backdrop-blur-2xl border border-cyan-400/20 p-5 flex flex-wrap items-center justify-between gap-4">
          <div className="space-y-1">
            <span className="inline-block px-2.5 py-0.5 rounded-full text-[10px] font-mono uppercase tracking-wider bg-emerald-500/15 text-emerald-300 border border-emerald-400/30">
              Token-Saving Cache & Trace Archive
            </span>
            <h1 className="text-2xl sm:text-3xl font-extrabold text-white">
              Analysis History & Cached Traces
            </h1>
            <p className="text-xs sm:text-sm text-slate-400">
              Past incident queries are cached so re-opening them costs 0 LLM tokens.
            </p>
          </div>

          <div className="flex items-center gap-2 text-xs font-mono">
            <button
              type="button"
              onClick={() => fetchHistory(search)}
              className="px-3.5 py-2 rounded-xl bg-slate-800 hover:bg-slate-700 text-cyan-200 border border-slate-700 cursor-pointer"
            >
              Refresh
            </button>
            <Link
              href="/"
              className="px-4 py-2 rounded-xl bg-gradient-to-r from-cyan-500 to-indigo-500 text-white font-bold"
            >
              ← Back to Console
            </Link>
          </div>
        </header>

        <section className="rounded-2xl bg-slate-900/75 backdrop-blur-xl border border-slate-800 p-4 flex flex-col sm:flex-row gap-3">
          <input
            type="text"
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            onKeyDown={(e) => {
              if (e.key === "Enter") fetchHistory(search);
            }}
            placeholder="Search by query, culprit node, anchor, or trace ID..."
            className="flex-1 rounded-xl bg-slate-950 border border-slate-700 px-4 py-2.5 text-sm text-white placeholder-slate-500 focus:outline-none focus:border-cyan-400"
          />
          <button
            type="button"
            onClick={() => fetchHistory(search)}
            className="px-5 py-2.5 rounded-xl bg-cyan-500/20 hover:bg-cyan-500/30 text-cyan-200 border border-cyan-400/40 text-xs font-mono font-bold cursor-pointer"
          >
            Search History
          </button>
        </section>

        {error && (
          <div className="rounded-xl bg-rose-500/15 border border-rose-500/40 p-4 text-xs font-mono text-rose-200">
            Error: {error}
          </div>
        )}

        {loading ? (
          <div className="rounded-2xl bg-slate-900/60 border border-slate-800 p-10 text-center font-mono text-xs text-slate-400">
            Loading cached history...
          </div>
        ) : items.length === 0 ? (
          <div className="rounded-2xl bg-slate-900/60 border border-dashed border-slate-800 p-10 text-center space-y-2">
            <div className="font-mono text-xs text-cyan-300 uppercase">No History Entries Yet</div>
            <p className="text-sm text-slate-400">
              Run a trace on the main console to save it here for instant zero-token viewing.
            </p>
          </div>
        ) : (
          <div className="space-y-3">
            {items.map((item) => (
              <div
                key={item.trace_id}
                className="rounded-2xl bg-slate-900/80 border border-slate-800 p-4 sm:p-5 flex flex-col lg:flex-row lg:items-center justify-between gap-4"
              >
                <div className="space-y-1.5 min-w-0">
                  <div className="flex flex-wrap items-center gap-2 text-[11px] font-mono">
                    <span className="px-2 py-0.5 rounded bg-emerald-500/15 text-emerald-200 border border-emerald-400/30">
                      0 TOKENS ON RE-OPEN
                    </span>
                    <span className="text-slate-400">{item.trace_id}</span>
                    {item.created_at && (
                      <span className="text-slate-500">
                        • {new Date(item.created_at).toLocaleString()}
                      </span>
                    )}
                  </div>

                  <div className="text-sm sm:text-base font-bold text-white break-words">
                    {item.query}
                  </div>

                  <div className="flex flex-wrap items-center gap-2 text-xs font-mono text-slate-300">
                    {item.anchor_node && (
                      <span className="px-2 py-0.5 rounded bg-slate-950 border border-slate-800 text-cyan-200">
                        Anchor: {item.anchor_node}
                      </span>
                    )}
                    {item.culprit_node && (
                      <span className="px-2 py-0.5 rounded bg-slate-950 border border-slate-800 text-fuchsia-200">
                        Culprit: {item.culprit_node}
                      </span>
                    )}
                    {item.verification_status && (
                      <span className="px-2 py-0.5 rounded bg-slate-950 border border-slate-800 text-emerald-200">
                        {item.verification_status}
                      </span>
                    )}
                  </div>
                </div>

                <div className="flex items-center gap-2 shrink-0 text-xs font-mono">
                  <Link
                    href={`/?traceId=${encodeURIComponent(item.trace_id)}`}
                    className="px-3.5 py-2 rounded-xl bg-cyan-500/20 hover:bg-cyan-500/30 text-cyan-200 border border-cyan-400/40"
                  >
                    Open Cached Result
                  </Link>
                </div>
              </div>
            ))}
          </div>
        )}
      </div>
    </main>
  );
}