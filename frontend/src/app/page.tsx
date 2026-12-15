"use client";

import Link from "next/link";
import React, { useEffect, useMemo, useState } from "react";

const API_BASE = process.env.NEXT_PUBLIC_API_URL || "http://127.0.0.1:8000";
const BG_IMAGE_PATH = "ai-agents.jpg";

const USERS_STORAGE_KEY = "tracegraph_registered_users_v1";
const SESSION_STORAGE_KEY = "tracegraph_active_session_v1";
const LOCKOUT_STORAGE_KEY = "tracegraph_login_guard_v1";

const MAX_FAILED_ATTEMPTS = 5;
const LOCKOUT_DURATION_MS = 60_000;

type UserRole = "owner" | "management" | "local_admin" | "staff";

interface StoredUser {
  id: string;
  name: string;
  email: string;
  departmentStage: string;
  role: UserRole;
  salt: string;
  passwordHash: string;
  createdAt: string;
}

interface ActiveSession {
  userId: string;
  name: string;
  email: string;
  departmentStage: string;
  role: UserRole;
  loggedInAt: string;
}

interface LockoutEntry {
  failedCount: number;
  lockedUntil: number;
}

const DEPARTMENT_STAGES = [
  "Executive & Leadership",
  "Platform & Infrastructure",
  "SRE & Incident Operations",
  "Application Engineering",
  "Security & Compliance",
  "Support & Operations",
];

const ROLE_LABELS: Record<UserRole, string> = {
  owner: "Owner",
  management: "Management",
  local_admin: "Local Admin",
  staff: "Staff",
};

const INJECTION_PATTERN =
  /(\b(SELECT|INSERT|UPDATE|DELETE|DROP|UNION|ALTER|CREATE|EXEC|EXECUTE)\b|--|\/\*|\*\/|;|'|"|<script|<\/script|javascript:|onerror=|onload=)/i;

function normalizeEmail(raw: string): string {
  return raw.trim().toLowerCase();
}

function isValidStandardEmail(email: string): boolean {
  return /^[a-z0-9._%+-]+@[a-z0-9.-]+\.[a-z]{2,}$/i.test(email);
}

function hasSuspiciousInput(value: string): boolean {
  return INJECTION_PATTERN.test(value);
}

function generateSalt(): string {
  const bytes = new Uint8Array(16);
  if (typeof window !== "undefined" && window.crypto?.getRandomValues) {
    window.crypto.getRandomValues(bytes);
  } else {
    for (let i = 0; i < bytes.length; i++) {
      bytes[i] = Math.floor(Math.random() * 256);
    }
  }
  return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
}

async function hashPasswordWithSalt(password: string, salt: string): Promise<string> {
  const payload = new TextEncoder().encode(`${salt}:${password}`);
  if (typeof window !== "undefined" && window.crypto?.subtle) {
    const digest = await window.crypto.subtle.digest("SHA-256", payload);
    return Array.from(new Uint8Array(digest), (b) => b.toString(16).padStart(2, "0")).join("");
  }
  let h = 2166136261;
  for (let i = 0; i < payload.length; i++) {
    h ^= payload[i];
    h = Math.imul(h, 16777619);
  }
  return (h >>> 0).toString(16).padStart(8, "0");
}

function loadRegisteredUsers(): StoredUser[] {
  if (typeof window === "undefined") return [];
  try {
    const raw = localStorage.getItem(USERS_STORAGE_KEY);
    if (!raw) return [];
    const parsed = JSON.parse(raw);
    return Array.isArray(parsed) ? (parsed as StoredUser[]) : [];
  } catch {
    return [];
  }
}

function saveRegisteredUsers(users: StoredUser[]): void {
  if (typeof window === "undefined") return;
  localStorage.setItem(USERS_STORAGE_KEY, JSON.stringify(users));
}

function loadActiveSession(): ActiveSession | null {
  if (typeof window === "undefined") return null;
  try {
    const raw = localStorage.getItem(SESSION_STORAGE_KEY);
    if (!raw) return null;
    const parsed = JSON.parse(raw) as ActiveSession;
    if (!parsed?.email || !parsed?.role) return null;
    return parsed;
  } catch {
    return null;
  }
}

function loadLockoutMap(): Record<string, LockoutEntry> {
  if (typeof window === "undefined") return {};
  try {
    const raw = localStorage.getItem(LOCKOUT_STORAGE_KEY);
    if (!raw) return {};
    return JSON.parse(raw) as Record<string, LockoutEntry>;
  } catch {
    return {};
  }
}

function saveLockoutMap(map: Record<string, LockoutEntry>): void {
  if (typeof window === "undefined") return;
  localStorage.setItem(LOCKOUT_STORAGE_KEY, JSON.stringify(map));
}

interface HealthResponse {
  status: string;
  graph_nodes: number;
  graph_edges: number;
  indexed_vectors: number;
  sample_queries?: string[];
  default_threshold?: number;
}

interface ToolInvocationItem {
  tool: string;
  arguments?: Record<string, unknown>;
  result?: unknown;
}

interface AnalyzeResponse {
  trace_id?: string;
  query: string;
  early_exit: boolean;
  agents_executed: string[];
  llm_providers_used: string[];
  fallback_mode: string;
  cached?: boolean;
  cache_hit?: boolean;
  tokens_saved?: boolean;
  cached_at?: string;
  lookup?: {
    anchor_node: string | null;
    distance: number | null;
    is_weak: boolean;
    reason: string;
    upstream_paths: string[][];
    downstream_paths: string[][];
    node_details?: Record<string, unknown>;
  };
  triage?: {
    triage_status: string;
    summary: string;
    confidence_note: string;
  } | null;
  investigation?: {
    culprit_node: string;
    causal_chain: string[];
    propagation_summary: string;
    verification_status?: string;
    evidence_nodes?: string[];
    tools_invoked?: ToolInvocationItem[];
  } | null;
  report?: {
    root_cause: string;
    culprit_node: string;
    affected_chain: string[];
    impacted_teams: string[];
    severity: string;
    recommended_fix: string;
    verification_status?: string;
    evidence_nodes?: string[];
    tools_invoked?: ToolInvocationItem[];
  } | null;
}

interface TraceHistoryItem {
  id: string;
  query: string;
  timestamp: string;
  latencyMs: number;
  response: AnalyzeResponse;
}

function FullScreenBg() {
  return (
    <>
      <div
        className="pointer-events-none fixed inset-0 bg-cover bg-center bg-no-repeat"
        style={{ backgroundImage: `url("${BG_IMAGE_PATH}")` }}
      />
      <div className="pointer-events-none fixed inset-0 bg-[#040711]/75 backdrop-blur-[2px]" />
    </>
  );
}

export default function TraceGraphDashboard() {
  const [query, setQuery] = useState("");
  const [threshold, setThreshold] = useState(1.25);
  const [suggestedQueries, setSuggestedQueries] = useState<string[]>([]);
  const [health, setHealth] = useState<HealthResponse | null>(null);
  const [backendState, setBackendState] = useState<"checking" | "online" | "waking" | "offline">("checking");
  const [result, setResult] = useState<AnalyzeResponse | null>(null);
  const [latencyMs, setLatencyMs] = useState<number | null>(null);
  const [loading, setLoading] = useState(false);
  const [coldStartNotice, setColdStartNotice] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [selectedNode, setSelectedNode] = useState<string | null>(null);
  const [activeTab, setActiveTab] = useState<"console" | "topology" | "json">("console");
  const [copiedKey, setCopiedKey] = useState<string | null>(null);
  const [history, setHistory] = useState<TraceHistoryItem[]>([]);

  // Strict Landing / Auth / RBAC states
  const [session, setSession] = useState<ActiveSession | null>(null);
  const [sessionHydrated, setSessionHydrated] = useState(false);
  const [authScreen, setAuthScreen] = useState<"landing" | "login" | "register">("landing");
  const [authName, setAuthName] = useState("");
  const [authEmail, setAuthEmail] = useState("");
  const [authPassword, setAuthPassword] = useState("");
  const [authConfirmPassword, setAuthConfirmPassword] = useState("");
  const [authDepartmentStage, setAuthDepartmentStage] = useState(DEPARTMENT_STAGES[0]);
  const [authRole, setAuthRole] = useState<UserRole>("staff");
  const [authError, setAuthError] = useState<string | null>(null);
  const [authNotice, setAuthNotice] = useState<string | null>(null);
  const [authSubmitting, setAuthSubmitting] = useState(false);

  const canAddData = session?.role === "owner" || session?.role === "management";

  // Ingestion panel states (text/JSON + PDF)
  const [showIngestPanel, setShowIngestPanel] = useState(false);
  const [ingestText, setIngestText] = useState("");
  const [ingestOwner, setIngestOwner] = useState("Platform Engineering");
  const [pdfFile, setPdfFile] = useState<File | null>(null);
  const [ingesting, setIngesting] = useState(false);
  const [ingestStatus, setIngestStatus] = useState<string | null>(null);

  const apiHostLabel = useMemo(() => {
    try {
      const parsed = new URL(API_BASE);
      return parsed.host;
    } catch {
      return API_BASE;
    }
  }, []);

  async function checkBackendHealth() {
    setBackendState((prev) => (prev === "online" ? "online" : "checking"));
    const slowTimer = setTimeout(() => {
      setBackendState((prev) => (prev === "online" ? "online" : "waking"));
    }, 2500);

    try {
      const res = await fetch(`${API_BASE}/health`);
      clearTimeout(slowTimer);
      if (res.ok) {
        const data: HealthResponse = await res.json();
        setHealth(data);
        setBackendState("online");

        if (typeof data.default_threshold === "number" && !Number.isNaN(data.default_threshold)) {
          setThreshold(data.default_threshold);
        }

        if (Array.isArray(data.sample_queries) && data.sample_queries.length > 0) {
          setSuggestedQueries(data.sample_queries);
          setQuery((prev) => prev || data.sample_queries![0]);
        }
      } else {
        setBackendState("offline");
      }
    } catch {
      clearTimeout(slowTimer);
      setBackendState("offline");
    }
  }

  useEffect(() => {
    const existing = loadActiveSession();
    if (existing) {
      setSession(existing);
    }
    setSessionHydrated(true);
  }, []);

  useEffect(() => {
    if (!session) return;
    checkBackendHealth();

    // Load recent backend history into quick bar + restore selected trace from /history if present
    (async () => {
      try {
        const res = await fetch(`${API_BASE}/api/history?limit=6`);
        if (!res.ok) return;
        const data = await res.json();
        if (Array.isArray(data.items) && data.items.length > 0) {
          const mapped: TraceHistoryItem[] = data.items.map(
            (item: {
              trace_id?: string;
              query?: string;
              created_at?: string;
            }) => ({
              id: item.trace_id || `${Date.now()}-${Math.random().toString(36).slice(2, 6)}`,
              query: item.query || "",
              timestamp: item.created_at
                ? new Date(item.created_at).toLocaleTimeString([], {
                    hour: "2-digit",
                    minute: "2-digit",
                    second: "2-digit",
                  })
                : "Saved",
              latencyMs: 0,
              response: {
                trace_id: item.trace_id,
                query: item.query || "",
                early_exit: false,
                agents_executed: [],
                llm_providers_used: [],
                fallback_mode: "cached_history",
                cache_hit: true,
                tokens_saved: true,
              },
            })
          );
          setHistory((prev) => (prev.length > 0 ? prev : mapped));
        }

        if (typeof window !== "undefined") {
          const params = new URLSearchParams(window.location.search);
          const traceParam = params.get("traceId");
          if (traceParam) {
            const detailRes = await fetch(`${API_BASE}/api/history/${encodeURIComponent(traceParam)}`);
            if (detailRes.ok) {
              const detailData = await detailRes.json();
              if (detailData?.result) {
                const loaded: AnalyzeResponse = {
                  ...detailData.result,
                  cache_hit: true,
                  tokens_saved: true,
                };
                setResult(loaded);
                if (loaded.query) setQuery(loaded.query);
              }
            }
          }
        }
      } catch {
        // ignore history preload errors
      }
    })();
  }, [session]);

  function recordFailedAttempt(emailKey: string): string {
    const map = loadLockoutMap();
    const now = Date.now();
    const prev = map[emailKey] || { failedCount: 0, lockedUntil: 0 };
    const baseCount = prev.lockedUntil > 0 && prev.lockedUntil <= now ? 0 : prev.failedCount;
    const nextCount = baseCount + 1;

    if (nextCount >= MAX_FAILED_ATTEMPTS) {
      const lockedUntil = now + LOCKOUT_DURATION_MS;
      map[emailKey] = { failedCount: 0, lockedUntil };
      saveLockoutMap(map);
      return "Too many failed login attempts. Locked for 60 seconds.";
    }

    map[emailKey] = { failedCount: nextCount, lockedUntil: 0 };
    saveLockoutMap(map);
    const remaining = MAX_FAILED_ATTEMPTS - nextCount;
    return `Invalid email or password. ${remaining} attempt(s) remaining before temporary lock.`;
  }

  function clearFailedAttempts(emailKey: string): void {
    const map = loadLockoutMap();
    if (emailKey in map) {
      delete map[emailKey];
      saveLockoutMap(map);
    }
  }

  async function handleRegisterSubmit(e: React.FormEvent) {
    e.preventDefault();
    setAuthError(null);
    setAuthNotice(null);

    const cleanName = authName.trim();
    const cleanEmail = normalizeEmail(authEmail);

    if (!cleanName || cleanName.length < 2 || cleanName.length > 80) {
      setAuthError("Enter a valid full name (2 to 80 characters).");
      return;
    }
    if (hasSuspiciousInput(cleanName) || hasSuspiciousInput(authEmail)) {
      setAuthError("Blocked: Invalid or unsafe characters detected in input.");
      return;
    }
    if (!isValidStandardEmail(cleanEmail)) {
      setAuthError("Enter a valid email address (e.g. name@gmail.com or name@company.com).");
      return;
    }
    if (authPassword.length < 6 || authPassword.length > 128) {
      setAuthError("Password must be at least 6 characters.");
      return;
    }
    if (authPassword !== authConfirmPassword) {
      setAuthError("Password and confirm password do not match.");
      return;
    }

    setAuthSubmitting(true);
    try {
      const users = loadRegisteredUsers();
      const alreadyExists = users.some((u) => normalizeEmail(u.email) === cleanEmail);
      if (alreadyExists) {
        setAuthError("This email is already registered. Please login with your registered password.");
        return;
      }

      const salt = generateSalt();
      const passwordHash = await hashPasswordWithSalt(authPassword, salt);

      const newUser: StoredUser = {
        id: `usr_${Date.now()}_${Math.random().toString(36).slice(2, 7)}`,
        name: cleanName,
        email: cleanEmail,
        departmentStage: authDepartmentStage,
        role: authRole,
        salt,
        passwordHash,
        createdAt: new Date().toISOString(),
      };

      saveRegisteredUsers([...users, newUser]);

      const active: ActiveSession = {
        userId: newUser.id,
        name: newUser.name,
        email: newUser.email,
        departmentStage: newUser.departmentStage,
        role: newUser.role,
        loggedInAt: new Date().toISOString(),
      };

      localStorage.setItem(SESSION_STORAGE_KEY, JSON.stringify(active));
      setAuthPassword("");
      setAuthConfirmPassword("");
      setSession(active);
    } finally {
      setAuthSubmitting(false);
    }
  }

  async function handleLoginSubmit(e: React.FormEvent) {
    e.preventDefault();
    setAuthError(null);
    setAuthNotice(null);

    const cleanEmail = normalizeEmail(authEmail);

    if (hasSuspiciousInput(authEmail) || hasSuspiciousInput(authPassword)) {
      const guardKey = cleanEmail || "unknown_suspicious";
      recordFailedAttempt(guardKey);
      setAuthError("Blocked: Potential injection or unsafe input pattern detected.");
      return;
    }

    if (!isValidStandardEmail(cleanEmail)) {
      setAuthError("Enter a valid registered email address.");
      return;
    }

    const lockoutMap = loadLockoutMap();
    const existingLock = lockoutMap[cleanEmail];
    const now = Date.now();
    if (existingLock && existingLock.lockedUntil > now) {
      const secLeft = Math.ceil((existingLock.lockedUntil - now) / 1000);
      setAuthError(`Account temporarily locked due to failed attempts. Try again in ${secLeft}s.`);
      return;
    }

    if (!authPassword) {
      setAuthError("Password is required.");
      return;
    }

    setAuthSubmitting(true);
    try {
      const users = loadRegisteredUsers();
      const matchedUser = users.find((u) => normalizeEmail(u.email) === cleanEmail);
      if (!matchedUser) {
        setAuthError(recordFailedAttempt(cleanEmail));
        return;
      }

      const candidateHash = await hashPasswordWithSalt(authPassword, matchedUser.salt);
      if (candidateHash !== matchedUser.passwordHash) {
        setAuthError(recordFailedAttempt(cleanEmail));
        return;
      }

      clearFailedAttempts(cleanEmail);

      const active: ActiveSession = {
        userId: matchedUser.id,
        name: matchedUser.name,
        email: matchedUser.email,
        departmentStage: matchedUser.departmentStage,
        role: matchedUser.role,
        loggedInAt: new Date().toISOString(),
      };

      localStorage.setItem(SESSION_STORAGE_KEY, JSON.stringify(active));
      setAuthPassword("");
      setSession(active);
    } finally {
      setAuthSubmitting(false);
    }
  }

  function handleLogout() {
    setSession(null);
    setShowIngestPanel(false);
    setResult(null);
    setAuthPassword("");
    setAuthConfirmPassword("");
    setAuthError(null);
    setAuthNotice("Logged out cleanly. Please authenticate to access TraceGraph AI.");
    setAuthScreen("landing");
    try {
      localStorage.removeItem(SESSION_STORAGE_KEY);
    } catch {
      // ignore storage error
    }
  }

  async function handleAnalyze(
    e?: React.FormEvent,
    customQuery?: string,
    forceRefresh = false
  ) {
    if (e) e.preventDefault();
    if (!session) return;
    const targetQuery = (customQuery ?? query).trim();
    if (!targetQuery) return;

    setLoading(true);
    setError(null);
    setColdStartNotice(false);
    setSelectedNode(null);

    const startTime = performance.now();
    const coldTimer = setTimeout(() => {
      setColdStartNotice(true);
    }, 3500);

    try {
      const res = await fetch(`${API_BASE}/analyze`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          query: targetQuery,
          distance_threshold: threshold,
          force_refresh: forceRefresh,
        }),
      });
      clearTimeout(coldTimer);
      setColdStartNotice(false);

      if (!res.ok) {
        throw new Error(`HTTP ${res.status} from ${apiHostLabel}`);
      }

      const elapsed = Math.round(performance.now() - startTime);
      const data: AnalyzeResponse = await res.json();

      setResult(data);
      setLatencyMs(elapsed);
      setBackendState("online");

      setHistory((prev) => {
        const entry: TraceHistoryItem = {
          id: data.trace_id || `${Date.now()}-${Math.random().toString(36).slice(2, 6)}`,
          query: targetQuery,
          timestamp: new Date().toLocaleTimeString([], {
            hour: "2-digit",
            minute: "2-digit",
            second: "2-digit",
          }),
          latencyMs: elapsed,
          response: data,
        };
        const filtered = prev.filter((item) => item.id !== entry.id);
        return [entry, ...filtered.slice(0, 5)];
      });
    } catch (err: unknown) {
      clearTimeout(coldTimer);
      setColdStartNotice(false);
      const msg = err instanceof Error ? err.message : "Network request failed.";
      setError(msg);
    } finally {
      setLoading(false);
    }
  }

  async function handleIngestSubmit(e: React.FormEvent) {
    e.preventDefault();
    if (!canAddData) {
      setIngestStatus("Error: Data addition is restricted to Owner and Management only.");
      return;
    }
    if (!ingestText.trim() && !pdfFile) return;

    setIngesting(true);
    setIngestStatus(null);
    setError(null);

    try {
      let res: Response;
      if (pdfFile) {
        const formData = new FormData();
        formData.append("file", pdfFile);
        formData.append("default_owner", ingestOwner.trim() || "Platform Engineering");
        res = await fetch(`${API_BASE}/ingest-pdf`, {
          method: "POST",
          body: formData,
        });
      } else {
        res = await fetch(`${API_BASE}/ingest`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            content: ingestText.trim(),
            default_owner: ingestOwner.trim() || "Platform Engineering",
          }),
        });
      }

      if (!res.ok) {
        throw new Error(`Ingest failed with HTTP ${res.status}`);
      }

      const data = await res.json();
      setIngestStatus(JSON.stringify(data, null, 2));
      setIngestText("");
      setPdfFile(null);
      await checkBackendHealth();
    } catch (err: unknown) {
      const msg = err instanceof Error ? err.message : "Ingestion request failed.";
      setIngestStatus(`Error: ${msg}`);
    } finally {
      setIngesting(false);
    }
  }

  function handleCopy(text: string, key: string) {
    navigator.clipboard.writeText(text);
    setCopiedKey(key);
    setTimeout(() => setCopiedKey(null), 1800);
  }

  function handleDownloadJson() {
    if (!result) return;
    const blob = new Blob([JSON.stringify(result, null, 2)], { type: "application/json" });
    const url = URL.createObjectURL(blob);
    const link = document.createElement("a");
    link.href = url;
    link.download = `tracegraph-${Date.now()}.json`;
    link.click();
    URL.revokeObjectURL(url);
  }

  const isCachedHit = Boolean(result?.cache_hit || result?.cached || result?.tokens_saved);

  const chainNodes = useMemo(() => {
    if (!result) return [];
    if (result.report?.affected_chain && result.report.affected_chain.length > 0) {
      return result.report.affected_chain;
    }
    if (result.investigation?.causal_chain && result.investigation.causal_chain.length > 0) {
      return result.investigation.causal_chain;
    }
    return result.lookup?.upstream_paths?.[0] || [];
  }, [result]);

  const upstreamPaths = result?.lookup?.upstream_paths || [];
  const downstreamPaths = result?.lookup?.downstream_paths || [];

  const distanceRatioPercent = useMemo(() => {
    const dist = result?.lookup?.distance;
    if (dist === null || dist === undefined || threshold <= 0) return 0;
    return Math.max(4, Math.min(100, Math.round((dist / threshold) * 100)));
  }, [result, threshold]);

  const nodeTelemetry = useMemo(() => {
    if (!selectedNode || !result) return null;
    const upMatches = upstreamPaths.filter((p) => p.includes(selectedNode));
    const downMatches = downstreamPaths.filter((p) => p.includes(selectedNode));
    const indexInChain = chainNodes.indexOf(selectedNode);
    const details = result.lookup?.node_details;
    const specificMeta =
      details && typeof details === "object" && selectedNode in details
        ? (details as Record<string, unknown>)[selectedNode]
        : details;

    return {
      node: selectedNode,
      chainIndex: indexInChain >= 0 ? indexInChain + 1 : null,
      chainLength: chainNodes.length,
      isAnchor: result.lookup?.anchor_node === selectedNode,
      upstreamCount: upMatches.length,
      downstreamCount: downMatches.length,
      meta: specificMeta,
    };
  }, [selectedNode, result, upstreamPaths, downstreamPaths, chainNodes]);

  if (!sessionHydrated) {
    return (
      <main className="relative min-h-screen bg-[#040711] text-slate-300 flex items-center justify-center font-mono text-xs">
        <FullScreenBg />
        <span className="relative z-10">Initializing security gate...</span>
      </main>
    );
  }

  // Entry Gate: Landing / Login / Registration before any console access
  if (!session) {
    return (
      <main className="relative min-h-screen bg-[#040711] text-slate-100 overflow-x-hidden flex items-center justify-center px-4 py-10 selection:bg-fuchsia-500/30 selection:text-fuchsia-100">
        <FullScreenBg />

        <div className="relative z-10 w-full max-w-4xl rounded-2xl bg-slate-900/80 backdrop-blur-2xl border border-cyan-400/25 p-6 md:p-8 shadow-[0_0_70px_-20px_rgba(34,211,238,0.3)] space-y-6">
          <div className="flex flex-wrap items-center justify-between gap-3 border-b border-slate-800/90 pb-4">
            <div className="flex items-center gap-2.5">
              <span className="h-2.5 w-2.5 rounded-full bg-cyan-400 animate-pulse" />
              <span className="font-mono text-xs uppercase tracking-widest text-cyan-300">
                TraceGraph AI • Protected Entry Gate
              </span>
            </div>

            <div className="flex items-center gap-2 text-xs font-mono">
              <button
                type="button"
                onClick={() => {
                  setAuthError(null);
                  setAuthScreen("landing");
                }}
                className={`px-3 py-1.5 rounded-lg border cursor-pointer ${
                  authScreen === "landing"
                    ? "bg-slate-800 border-cyan-400/50 text-white"
                    : "bg-slate-950 border-slate-800 text-slate-400 hover:text-white"
                }`}
              >
                Home
              </button>
              <button
                type="button"
                onClick={() => {
                  setAuthError(null);
                  setAuthScreen("login");
                }}
                className={`px-3 py-1.5 rounded-lg border cursor-pointer ${
                  authScreen === "login"
                    ? "bg-cyan-500/20 border-cyan-400 text-cyan-200"
                    : "bg-slate-950 border-slate-800 text-slate-400 hover:text-white"
                }`}
              >
                Login
              </button>
              <button
                type="button"
                onClick={() => {
                  setAuthError(null);
                  setAuthScreen("register");
                }}
                className={`px-3 py-1.5 rounded-lg border cursor-pointer ${
                  authScreen === "register"
                    ? "bg-fuchsia-500/20 border-fuchsia-400 text-fuchsia-200"
                    : "bg-slate-950 border-slate-800 text-slate-400 hover:text-white"
                }`}
              >
                Registration
              </button>
            </div>
          </div>

          {authNotice && (
            <div className="rounded-xl bg-cyan-500/10 border border-cyan-400/30 px-4 py-2.5 text-xs font-mono text-cyan-200">
              {authNotice}
            </div>
          )}

          {authScreen === "landing" && (
            <div className="space-y-4">
              <span className="inline-block px-3 py-1 rounded-full text-[11px] font-mono uppercase tracking-wider bg-fuchsia-500/15 text-fuchsia-300 border border-fuchsia-400/30">
                GraphRAG + Multi-Agent RCA
              </span>
              <h1 className="text-2xl sm:text-4xl font-extrabold tracking-tight bg-gradient-to-r from-white via-cyan-200 to-fuchsia-300 bg-clip-text text-transparent">
                Incident Root-Cause & Causal Trace Platform
              </h1>
              <p className="text-sm text-slate-300 leading-relaxed max-w-3xl">
                Authenticated workspace entry with department-stage and post-based access control. Owner aur Management ke paas full processing aur data ingestion hak hai, jabki Local Admin aur Staff sirf view/trace access paate hain.
              </p>

              <div className="rounded-xl bg-slate-950/90 border border-slate-800 p-3.5 text-xs font-mono text-slate-400 space-y-1 max-w-2xl">
                <div>• Unique email registration + salted SHA-256 password verification</div>
                <div>• Injection pattern filter + failed-login rate-limit lockout</div>
              </div>

              <div className="flex flex-wrap items-center gap-3 pt-1">
                <button
                  type="button"
                  onClick={() => {
                    setAuthError(null);
                    setAuthScreen("login");
                  }}
                  className="px-5 py-3 rounded-xl bg-gradient-to-r from-cyan-500 to-indigo-500 hover:from-cyan-400 hover:to-indigo-400 text-xs sm:text-sm font-bold text-white cursor-pointer"
                >
                  Login
                </button>
                <button
                  type="button"
                  onClick={() => {
                    setAuthError(null);
                    setAuthScreen("register");
                  }}
                  className="px-5 py-3 rounded-xl bg-slate-950 hover:bg-slate-800 text-fuchsia-200 border border-fuchsia-400/40 text-xs sm:text-sm font-semibold cursor-pointer"
                >
                  Registration
                </button>
              </div>
            </div>
          )}

          {authScreen === "login" && (
            <div className="max-w-md mx-auto space-y-4">
              <div className="space-y-1">
                <h2 className="text-lg font-bold font-mono text-white">Account Login</h2>
                <p className="text-xs text-slate-400">
                  Registered email aur password verify karke hi console access milega.
                </p>
              </div>

              {authError && (
                <div className="rounded-xl bg-rose-500/15 border border-rose-500/40 px-3.5 py-2.5 text-xs font-mono text-rose-200">
                  {authError}
                </div>
              )}

              <form onSubmit={handleLoginSubmit} className="space-y-3.5 text-xs">
                <div className="space-y-1">
                  <label className="font-mono text-[11px] text-slate-400">Registered Email</label>
                  <input
                    type="email"
                    required
                    value={authEmail}
                    onChange={(e) => setAuthEmail(e.target.value)}
                    placeholder="operator@company.com"
                    className="w-full rounded-xl bg-slate-950 border border-slate-700 px-3.5 py-2.5 text-white focus:outline-none focus:border-cyan-400"
                  />
                </div>

                <div className="space-y-1">
                  <label className="font-mono text-[11px] text-slate-400">Password</label>
                  <input
                    type="password"
                    required
                    value={authPassword}
                    onChange={(e) => setAuthPassword(e.target.value)}
                    placeholder="Enter password"
                    className="w-full rounded-xl bg-slate-950 border border-slate-700 px-3.5 py-2.5 text-white focus:outline-none focus:border-cyan-400"
                  />
                </div>

                <button
                  type="submit"
                  disabled={authSubmitting}
                  className="w-full py-3 rounded-xl bg-gradient-to-r from-cyan-500 to-indigo-500 hover:from-cyan-400 hover:to-indigo-400 disabled:opacity-50 font-mono font-bold text-white cursor-pointer"
                >
                  {authSubmitting ? "Verifying Credentials..." : "Sign In"}
                </button>
              </form>

              <div className="pt-2 text-center text-xs text-slate-400 font-mono">
                New user?{" "}
                <button
                  type="button"
                  onClick={() => {
                    setAuthError(null);
                    setAuthScreen("register");
                  }}
                  className="text-fuchsia-300 hover:underline cursor-pointer"
                >
                  Register here
                </button>
              </div>
            </div>
          )}

          {authScreen === "register" && (
            <div className="max-w-lg mx-auto space-y-4">
              <div className="space-y-1">
                <h2 className="text-lg font-bold font-mono text-white">
                  Register Account • Department & Post
                </h2>
                <p className="text-xs text-slate-400">
                  Har email sirf ek baar register ho sakta hai. Post ke hisaab se permissions set hongi.
                </p>
              </div>

              {authError && (
                <div className="rounded-xl bg-rose-500/15 border border-rose-500/40 px-3.5 py-2.5 text-xs font-mono text-rose-200">
                  {authError}
                </div>
              )}

              <form onSubmit={handleRegisterSubmit} className="space-y-3 text-xs">
                <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                  <div className="space-y-1">
                    <label className="font-mono text-[11px] text-slate-400">Full Name</label>
                    <input
                      type="text"
                      required
                      value={authName}
                      onChange={(e) => setAuthName(e.target.value)}
                      placeholder="Your full name"
                      className="w-full rounded-xl bg-slate-950 border border-slate-700 px-3.5 py-2.5 text-white focus:outline-none focus:border-cyan-400"
                    />
                  </div>

                  <div className="space-y-1">
                    <label className="font-mono text-[11px] text-slate-400">Email Address</label>
                    <input
                      type="email"
                      required
                      value={authEmail}
                      onChange={(e) => setAuthEmail(e.target.value)}
                      placeholder="name@gmail.com"
                      className="w-full rounded-xl bg-slate-950 border border-slate-700 px-3.5 py-2.5 text-white focus:outline-none focus:border-cyan-400"
                    />
                  </div>
                </div>

                <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                  <div className="space-y-1">
                    <label className="font-mono text-[11px] text-slate-400">Department Stage</label>
                    <select
                      value={authDepartmentStage}
                      onChange={(e) => setAuthDepartmentStage(e.target.value)}
                      className="w-full rounded-xl bg-slate-950 border border-slate-700 px-3.5 py-2.5 text-white focus:outline-none focus:border-cyan-400"
                    >
                      {DEPARTMENT_STAGES.map((stage) => (
                        <option key={stage} value={stage}>
                          {stage}
                        </option>
                      ))}
                    </select>
                  </div>

                  <div className="space-y-1">
                    <label className="font-mono text-[11px] text-slate-400">Post / Role Level</label>
                    <select
                      value={authRole}
                      onChange={(e) => setAuthRole(e.target.value as UserRole)}
                      className="w-full rounded-xl bg-slate-950 border border-slate-700 px-3.5 py-2.5 text-white focus:outline-none focus:border-cyan-400"
                    >
                      <option value="owner">Owner (Full Processing + Data Add)</option>
                      <option value="management">Management (Full Processing + Data Add)</option>
                      <option value="local_admin">Local Admin (View/Trace Only • No Data Add)</option>
                      <option value="staff">Staff (View/Trace Only • No Data Add)</option>
                    </select>
                  </div>
                </div>

                <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                  <div className="space-y-1">
                    <label className="font-mono text-[11px] text-slate-400">Password (min 6 chars)</label>
                    <input
                      type="password"
                      required
                      minLength={6}
                      value={authPassword}
                      onChange={(e) => setAuthPassword(e.target.value)}
                      placeholder="Create strong password"
                      className="w-full rounded-xl bg-slate-950 border border-slate-700 px-3.5 py-2.5 text-white focus:outline-none focus:border-cyan-400"
                    />
                  </div>

                  <div className="space-y-1">
                    <label className="font-mono text-[11px] text-slate-400">Confirm Password</label>
                    <input
                      type="password"
                      required
                      minLength={6}
                      value={authConfirmPassword}
                      onChange={(e) => setAuthConfirmPassword(e.target.value)}
                      placeholder="Re-enter password"
                      className="w-full rounded-xl bg-slate-950 border border-slate-700 px-3.5 py-2.5 text-white focus:outline-none focus:border-cyan-400"
                    />
                  </div>
                </div>

                <button
                  type="submit"
                  disabled={authSubmitting}
                  className="w-full py-3 rounded-xl bg-gradient-to-r from-cyan-500 to-fuchsia-600 hover:from-cyan-400 hover:to-fuchsia-500 disabled:opacity-50 font-mono font-bold text-white cursor-pointer"
                >
                  {authSubmitting ? "Creating Secure Account..." : "Register & Enter Console"}
                </button>
              </form>

              <div className="pt-2 text-center text-xs text-slate-400 font-mono">
                Already registered?{" "}
                <button
                  type="button"
                  onClick={() => {
                    setAuthError(null);
                    setAuthScreen("login");
                  }}
                  className="text-cyan-300 hover:underline cursor-pointer"
                >
                  Login here
                </button>
              </div>
            </div>
          )}
        </div>
      </main>
    );
  }

  return (
    <main className="relative min-h-screen bg-[#040711] text-slate-100 overflow-x-hidden selection:bg-fuchsia-500/30 selection:text-fuchsia-100">
      <FullScreenBg />

      <div className="relative z-10 max-w-7xl mx-auto px-4 sm:px-6 lg:px-8 py-7 space-y-6">
        <div className="rounded-xl bg-slate-900/75 backdrop-blur-xl border border-slate-800/90 px-4 py-2.5 flex flex-wrap items-center justify-between gap-3 text-xs font-mono">
          <div className="flex flex-wrap items-center gap-2">
            <span className="px-2.5 py-1 rounded-lg bg-emerald-500/10 text-emerald-300 border border-emerald-400/30">
              {session.name} • {ROLE_LABELS[session.role]}
            </span>
            <span className="px-2.5 py-1 rounded-lg bg-slate-950 text-slate-300 border border-slate-800">
              {session.departmentStage}
            </span>
          </div>
          <div className="flex items-center gap-2">
            <Link
              href="/history"
              className="px-3 py-1 rounded-lg bg-cyan-500/15 hover:bg-cyan-500/25 text-cyan-200 border border-cyan-400/35 transition"
            >
              History Page
            </Link>
            <button
              type="button"
              onClick={handleLogout}
              className="px-3 py-1 rounded-lg bg-slate-950 hover:bg-slate-800 text-rose-300 border border-rose-500/30 cursor-pointer"
            >
              Logout
            </button>
          </div>
        </div>

        <header className="relative rounded-2xl bg-slate-900/70 backdrop-blur-2xl border border-cyan-400/20 p-5 md:p-6 shadow-[0_0_60px_-20px_rgba(34,211,238,0.3)]">
          <div className="flex flex-col lg:flex-row lg:items-center lg:justify-between gap-5">
            <div className="space-y-2">
              <div className="flex flex-wrap items-center gap-2">
                <span className="inline-flex items-center gap-2 px-3 py-1 rounded-full text-[11px] font-mono uppercase tracking-widest bg-cyan-400/10 text-cyan-300 border border-cyan-400/30">
                  <span className="h-2 w-2 rounded-full bg-cyan-400 animate-pulse" />
                  TraceGraph AI
                </span>
                <span className="px-2.5 py-1 rounded-full text-[11px] font-mono bg-fuchsia-500/10 text-fuchsia-300 border border-fuchsia-400/25">
                  GraphRAG + Multi-Agent RCA
                </span>
                <span className="px-2.5 py-1 rounded-full text-[11px] font-mono bg-slate-800/90 text-slate-300 border border-slate-700/80">
                  {apiHostLabel}
                </span>
              </div>

              <h1 className="text-2xl sm:text-3xl lg:text-4xl font-extrabold tracking-tight bg-gradient-to-r from-white via-cyan-200 to-fuchsia-300 bg-clip-text text-transparent">
                Incident Root-Cause & Causal Trace Console
              </h1>
              <p className="text-sm text-slate-400 max-w-2xl">
                Live semantic anchor verification, multi-provider LLM orchestration with failover, graph traversal, and blast-radius synthesis.
              </p>
            </div>

            <div className="flex flex-col justify-between gap-3 bg-slate-950/85 border border-slate-800 rounded-xl px-4 py-3.5 min-w-[270px]">
              <div className="flex items-center justify-between gap-2">
                <div className="flex items-center gap-2">
                  <span
                    className={`h-2.5 w-2.5 rounded-full ${
                      backendState === "online"
                        ? "bg-emerald-400 shadow-[0_0_12px_#34d399]"
                        : backendState === "waking" || backendState === "checking"
                        ? "bg-amber-400 animate-ping"
                        : "bg-rose-500"
                    }`}
                  />
                  <span className="text-xs font-mono font-semibold uppercase text-slate-200">
                    {backendState === "online" && `Connected • ${apiHostLabel}`}
                    {backendState === "checking" && `Connecting • ${apiHostLabel}`}
                    {backendState === "waking" && `Cold Start • ${apiHostLabel}`}
                    {backendState === "offline" && `Offline • ${apiHostLabel}`}
                  </span>
                </div>
                <button
                  type="button"
                  onClick={checkBackendHealth}
                  className="text-[11px] font-mono px-2.5 py-1 rounded-md bg-slate-800 hover:bg-slate-700 text-cyan-300 border border-slate-700 transition cursor-pointer"
                >
                  Sync
                </button>
              </div>

              {health ? (
                <div className="grid grid-cols-3 gap-2 pt-2 border-t border-slate-800/80 text-center">
                  <div className="rounded-lg bg-slate-900/90 px-2 py-1.5 border border-slate-800/60">
                    <div className="text-[10px] font-mono text-slate-400">GRAPH NODES</div>
                    <div className="text-sm font-bold font-mono text-cyan-300">{health.graph_nodes}</div>
                  </div>
                  <div className="rounded-lg bg-slate-900/90 px-2 py-1.5 border border-slate-800/60">
                    <div className="text-[10px] font-mono text-slate-400">GRAPH EDGES</div>
                    <div className="text-sm font-bold font-mono text-fuchsia-300">{health.graph_edges}</div>
                  </div>
                  <div className="rounded-lg bg-slate-900/90 px-2 py-1.5 border border-slate-800/60">
                    <div className="text-[10px] font-mono text-slate-400">VECTORS</div>
                    <div className="text-sm font-bold font-mono text-emerald-300">{health.indexed_vectors}</div>
                  </div>
                </div>
              ) : (
                <div className="text-[11px] font-mono text-slate-500 pt-1 border-t border-slate-800/80">
                  {backendState === "offline"
                    ? "Backend health metrics unavailable."
                    : "Fetching live topology metrics..."}
                </div>
              )}
            </div>
          </div>
        </header>

        {(backendState === "waking" || coldStartNotice) && (
          <div className="flex flex-wrap items-center justify-between gap-3 rounded-xl bg-amber-500/10 border border-amber-400/35 px-4 py-3 text-xs text-amber-200">
            <div className="flex items-center gap-2.5">
              <span className="h-2 w-2 rounded-full bg-amber-400 animate-ping" />
              <span>
                Backend instance is initializing or waking up on <code className="font-mono">{apiHostLabel}</code>. Waiting for response...
              </span>
            </div>
            <span className="font-mono text-[11px] text-amber-300">LIVE STREAM</span>
          </div>
        )}

        <section className="rounded-2xl bg-slate-900/75 backdrop-blur-xl border border-slate-800/90 p-5 md:p-6 space-y-4 shadow-xl">
          <form
            onSubmit={(e) => handleAnalyze(e, undefined, false)}
            onKeyDown={(e) => {
              if ((e.metaKey || e.ctrlKey) && e.key === "Enter") {
                handleAnalyze(e, undefined, false);
              }
            }}
            className="space-y-4"
          >
            <div className="flex flex-col lg:flex-row gap-3">
              <div className="relative flex-1">
                <span className="pointer-events-none absolute left-4 top-1/2 -translate-y-1/2 font-mono text-xs text-fuchsia-400">
                  //
                </span>
                <input
                  type="text"
                  value={query}
                  onChange={(e) => setQuery(e.target.value)}
                  placeholder="Type any incident alert, error symptom, or service issue..."
                  className="w-full rounded-xl bg-slate-950/90 border border-slate-700/90 pl-10 pr-20 py-3.5 text-sm text-white placeholder-slate-500 focus:outline-none focus:border-cyan-400 focus:ring-2 focus:ring-cyan-400/20 transition"
                />
                {query && (
                  <button
                    type="button"
                    onClick={() => setQuery("")}
                    className="absolute right-3 top-1/2 -translate-y-1/2 text-xs font-mono text-slate-400 hover:text-white px-2 py-1 rounded bg-slate-800/80 cursor-pointer"
                  >
                    Reset
                  </button>
                )}
              </div>

              <div className="flex items-center justify-between lg:justify-start gap-3 bg-slate-950/90 border border-slate-700/90 rounded-xl px-4 py-2.5">
                <div className="w-full lg:w-40 space-y-1">
                  <div className="flex items-center justify-between text-[11px] font-mono">
                    <span className="text-slate-400">THRESHOLD</span>
                    <span className="text-cyan-300 font-bold">{threshold.toFixed(2)}</span>
                  </div>
                  <input
                    type="range"
                    min="0.2"
                    max="2.5"
                    step="0.05"
                    value={threshold}
                    onChange={(e) => setThreshold(parseFloat(e.target.value))}
                    className="w-full accent-cyan-400 cursor-pointer"
                  />
                </div>
              </div>

              <button
                type="submit"
                disabled={loading || !query.trim()}
                className="rounded-xl bg-gradient-to-r from-cyan-500 via-indigo-500 to-fuchsia-600 hover:from-cyan-400 hover:to-fuchsia-500 disabled:opacity-40 px-6 py-3.5 text-sm font-bold text-white shadow-[0_0_28px_-6px_rgba(168,85,247,0.55)] transition cursor-pointer whitespace-nowrap"
              >
                {loading ? "Running Pipeline..." : "Run Trace"}
              </button>
            </div>
          </form>

          {(suggestedQueries.length > 0 || history.length > 0) && (
            <div className="flex flex-col md:flex-row md:items-center justify-between gap-3 pt-3 border-t border-slate-800/80">
              {suggestedQueries.length > 0 && (
                <div className="flex flex-wrap items-center gap-2 text-xs">
                  <span className="font-mono text-[11px] uppercase tracking-wider text-slate-400">
                    Presets:
                  </span>
                  {suggestedQueries.map((item, idx) => (
                    <button
                      key={`${item}-${idx}`}
                      type="button"
                      onClick={() => {
                        setQuery(item);
                        handleAnalyze(undefined, item, false);
                      }}
                      className="px-3 py-1.5 rounded-lg bg-slate-950/80 hover:bg-slate-800 text-slate-200 border border-slate-800 hover:border-cyan-400/40 transition cursor-pointer text-left"
                    >
                      {item}
                    </button>
                  ))}
                </div>
              )}

              {history.length > 0 && (
                <div className="flex items-center gap-2 text-xs overflow-x-auto">
                  <span className="font-mono text-[11px] text-slate-400 whitespace-nowrap">
                    Recent:
                  </span>
                  {history.slice(0, 4).map((h) => (
                    <button
                      key={h.id}
                      type="button"
                      onClick={async () => {
                        setQuery(h.query);
                        if (h.response?.agents_executed?.length) {
                          setResult({ ...h.response, cache_hit: true, tokens_saved: true });
                          setLatencyMs(h.latencyMs);
                        } else if (h.response?.trace_id) {
                          try {
                            const res = await fetch(
                              `${API_BASE}/api/history/${encodeURIComponent(h.response.trace_id)}`
                            );
                            if (res.ok) {
                              const d = await res.json();
                              if (d?.result) {
                                setResult({ ...d.result, cache_hit: true, tokens_saved: true });
                              }
                            }
                          } catch {
                            handleAnalyze(undefined, h.query, false);
                          }
                        } else {
                          handleAnalyze(undefined, h.query, false);
                        }
                      }}
                      className="px-2.5 py-1 rounded-md bg-slate-800/80 hover:bg-slate-700 text-slate-300 font-mono text-[11px] truncate max-w-[170px] border border-slate-700/80 cursor-pointer"
                      title={`${h.query} (${h.latencyMs}ms)`}
                    >
                      {h.timestamp} • {h.query}
                    </button>
                  ))}
                  <Link
                    href="/history"
                    className="px-2.5 py-1 rounded-md bg-cyan-500/15 hover:bg-cyan-500/25 text-cyan-200 font-mono text-[11px] border border-cyan-400/30 whitespace-nowrap"
                  >
                    All History →
                  </Link>
                </div>
              )}
            </div>
          )}

          <div className="pt-3 border-t border-slate-800/80 flex flex-wrap items-center justify-between gap-2">
            {canAddData ? (
              <button
                type="button"
                onClick={() => setShowIngestPanel((prev) => !prev)}
                className="text-xs font-mono px-3 py-1.5 rounded-lg bg-slate-950 hover:bg-slate-800 text-cyan-300 border border-cyan-500/30 transition cursor-pointer"
              >
                {showIngestPanel ? "− Hide Data / PDF Ingestion" : "+ Ingest Company Data / PDF"}
              </button>
            ) : (
              <span className="text-[11px] font-mono text-amber-300/90 bg-amber-500/10 border border-amber-400/25 px-3 py-1.5 rounded-lg">
                Data Addition Locked ({ROLE_LABELS[session.role]} • Owner/Management only)
              </span>
            )}
            <span className="text-[11px] font-mono text-slate-400">
              Same-query cache active to save LLM tokens • Supports postmortem text/JSON & PDF
            </span>
          </div>

          {canAddData && showIngestPanel && (
            <form
              onSubmit={handleIngestSubmit}
              className="rounded-xl bg-slate-950/95 border border-slate-800 p-4 space-y-3 text-xs"
            >
              <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
                <div className="space-y-1">
                  <label className="font-mono text-[11px] text-slate-400">Default Owner Team</label>
                  <input
                    type="text"
                    value={ingestOwner}
                    onChange={(e) => setIngestOwner(e.target.value)}
                    placeholder="Platform Engineering"
                    className="w-full rounded-lg bg-slate-900 border border-slate-700 px-3 py-2 text-xs text-white focus:outline-none focus:border-cyan-400"
                  />
                </div>
                <div className="space-y-1">
                  <label className="font-mono text-[11px] text-slate-400">Upload Incident / Runbook PDF</label>
                  <input
                    type="file"
                    accept="application/pdf,.pdf"
                    onChange={(e) => setPdfFile(e.target.files?.[0] || null)}
                    className="w-full rounded-lg bg-slate-900 border border-slate-700 px-3 py-1.5 text-xs text-slate-300 file:mr-3 file:py-1 file:px-2.5 file:rounded file:border-0 file:text-xs file:font-mono file:bg-cyan-500/20 file:text-cyan-200"
                  />
                </div>
              </div>

              <div className="space-y-1">
                <label className="font-mono text-[11px] text-slate-400">
                  Or Paste Postmortem / Causal Chain (e.g. Commit_901x -&gt; auth/jwt.py -&gt; AuthService)
                </label>
                <textarea
                  rows={3}
                  value={ingestText}
                  onChange={(e) => setIngestText(e.target.value)}
                  placeholder="Paste postmortem notes, incident summary, or JSON nodes/edges..."
                  className="w-full rounded-lg bg-slate-900 border border-slate-700 px-3 py-2 text-xs font-mono text-white placeholder-slate-500 focus:outline-none focus:border-cyan-400"
                />
              </div>

              <div className="flex items-center justify-between gap-3">
                <span className="text-[11px] font-mono text-slate-400">
                  {pdfFile ? `Selected PDF: ${pdfFile.name}` : "Text/JSON mode ready"}
                </span>
                <button
                  type="submit"
                  disabled={ingesting || (!ingestText.trim() && !pdfFile)}
                  className="px-4 py-2 rounded-lg bg-cyan-500/20 hover:bg-cyan-500/30 disabled:opacity-40 text-cyan-200 border border-cyan-400/40 font-mono font-semibold cursor-pointer"
                >
                  {ingesting ? "Ingesting..." : "Ingest Into Graph"}
                </button>
              </div>

              {ingestStatus && (
                <pre className="text-[11px] font-mono text-emerald-200 bg-slate-900 border border-slate-800 rounded-lg p-3 overflow-x-auto max-h-40">
                  {ingestStatus}
                </pre>
              )}
            </form>
          )}
        </section>

        {error && (
          <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 rounded-xl bg-rose-500/10 border border-rose-500/40 p-4 text-sm text-rose-200">
            <div>
              <span className="font-semibold">Request Error:</span> {error}
            </div>
            <button
              type="button"
              onClick={() => handleAnalyze(undefined, undefined, false)}
              className="px-3.5 py-1.5 rounded-lg bg-rose-500/20 hover:bg-rose-500/30 border border-rose-400/40 text-xs font-mono cursor-pointer self-start sm:self-auto"
            >
              Retry
            </button>
          </div>
        )}

        {result ? (
          <div className="space-y-6">
            {/* Cache Status & Re-run Strip */}
            <div className="rounded-xl bg-slate-900/80 border border-slate-800 px-4 py-2.5 flex flex-wrap items-center justify-between gap-3 text-xs font-mono">
              <div className="flex flex-wrap items-center gap-2">
                {isCachedHit ? (
                  <span className="px-2.5 py-1 rounded-lg bg-emerald-500/15 text-emerald-200 border border-emerald-400/35">
                    CACHE HIT • 0 LLM TOKENS USED
                  </span>
                ) : (
                  <span className="px-2.5 py-1 rounded-lg bg-cyan-500/15 text-cyan-200 border border-cyan-400/35">
                    FRESH RUN • SAVED TO HISTORY CACHE
                  </span>
                )}
                {result.cached_at && (
                  <span className="text-slate-400 text-[11px]">
                    Cached at: {new Date(result.cached_at).toLocaleString()}
                  </span>
                )}
              </div>

              <button
                type="button"
                disabled={loading || !result.query}
                onClick={() => handleAnalyze(undefined, result.query || query, true)}
                className="px-3 py-1 rounded-lg bg-fuchsia-500/15 hover:bg-fuchsia-500/25 disabled:opacity-40 text-fuchsia-200 border border-fuchsia-400/35 cursor-pointer"
              >
                Re-run Fresh (Bypass Cache)
              </button>
            </div>

            <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-5 gap-3">
              <div className="rounded-xl bg-slate-900/80 border border-slate-800 p-4">
                <div className="text-[11px] font-mono uppercase text-slate-400">Pipeline Mode</div>
                <div className="text-sm font-bold font-mono text-cyan-300 mt-1">
                  {result.fallback_mode}
                </div>
                <div className="flex items-center justify-between gap-2 text-[11px] text-slate-400 mt-1">
                  <span>Agents: {result.agents_executed?.length ?? 0}</span>
                  {result.trace_id && (
                    <button
                      type="button"
                      onClick={() => handleCopy(result.trace_id!, "trace_id")}
                      className="font-mono text-[10px] text-cyan-300 hover:text-cyan-200 truncate max-w-[130px] cursor-pointer"
                      title={`Trace ID: ${result.trace_id} (Click to copy)`}
                    >
                      {copiedKey === "trace_id" ? "Copied!" : result.trace_id}
                    </button>
                  )}
                </div>
              </div>

              <div className="rounded-xl bg-slate-900/80 border border-slate-800 p-4">
                <div className="text-[11px] font-mono uppercase text-slate-400">Providers Used</div>
                <div className="text-sm font-bold text-fuchsia-300 mt-1">
                  {result.llm_providers_used && result.llm_providers_used.length > 0
                    ? result.llm_providers_used.join(" → ")
                    : "Deterministic"}
                </div>
                <div className="text-[11px] text-slate-400 mt-1">
                  {isCachedHit ? "Cache hit (tokens saved)" : "Live execution"}
                </div>
              </div>

              <div className="rounded-xl bg-slate-900/80 border border-slate-800 p-4">
                <div className="text-[11px] font-mono uppercase text-slate-400">Anchor & Distance</div>
                <div className="text-sm font-bold font-mono text-emerald-300 mt-1">
                  {result.lookup?.anchor_node ?? "None"}{" "}
                  <span className="text-xs text-slate-400">
                    ({result.lookup?.distance ?? "N/A"})
                  </span>
                </div>
                <div className="w-full h-1.5 bg-slate-800 rounded-full mt-2 overflow-hidden">
                  <div
                    className={`h-full rounded-full transition-all ${
                      result.lookup?.is_weak ? "bg-amber-400" : "bg-emerald-400"
                    }`}
                    style={{ width: `${distanceRatioPercent}%` }}
                  />
                </div>
              </div>

              <div className="rounded-xl bg-slate-900/80 border border-slate-800 p-4">
                <div className="text-[11px] font-mono uppercase text-slate-400">Roundtrip Time</div>
                <div className="text-sm font-bold font-mono text-white mt-1">
                  {latencyMs !== null ? `${latencyMs} ms` : "—"}
                </div>
                <div className="text-[11px] text-slate-400 mt-1">
                  {result.early_exit ? "Early-exit path" : "Full graph path"}
                </div>
              </div>

              <div className="rounded-xl bg-slate-900/80 border border-slate-800 p-4 flex flex-col justify-between">
                <div className="text-[11px] font-mono uppercase text-slate-400">Inspector Mode</div>
                <div className="flex items-center gap-1 mt-2">
                  {(
                    [
                      { id: "console", label: "Agents" },
                      { id: "topology", label: "Paths" },
                      { id: "json", label: "JSON" },
                    ] as const
                  ).map((tab) => (
                    <button
                      key={tab.id}
                      type="button"
                      onClick={() => setActiveTab(tab.id)}
                      className={`flex-1 py-1 rounded-lg text-[11px] font-mono border transition cursor-pointer ${
                        activeTab === tab.id
                          ? "bg-cyan-500/20 border-cyan-400/50 text-cyan-200"
                          : "bg-slate-950 border-slate-800 text-slate-400 hover:text-white"
                      }`}
                    >
                      {tab.label}
                    </button>
                  ))}
                </div>
              </div>
            </div>

            {activeTab === "json" && (
              <section className="rounded-2xl bg-slate-900/85 border border-slate-800 p-5 space-y-3">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <h2 className="text-xs font-mono uppercase tracking-wider text-cyan-300">
                    Response Payload
                  </h2>
                  <div className="flex items-center gap-2">
                    <button
                      type="button"
                      onClick={() => handleCopy(JSON.stringify(result, null, 2), "json")}
                      className="px-3 py-1 rounded-lg bg-slate-800 hover:bg-slate-700 text-xs font-mono text-slate-200 border border-slate-700 cursor-pointer"
                    >
                      {copiedKey === "json" ? "Copied" : "Copy"}
                    </button>
                    <button
                      type="button"
                      onClick={handleDownloadJson}
                      className="px-3 py-1 rounded-lg bg-cyan-500/15 hover:bg-cyan-500/25 text-xs font-mono text-cyan-200 border border-cyan-400/30 cursor-pointer"
                    >
                      Export .JSON
                    </button>
                  </div>
                </div>
                <pre className="text-xs font-mono text-slate-300 bg-slate-950 border border-slate-800 rounded-xl p-4 overflow-x-auto max-h-[480px]">
                  {JSON.stringify(result, null, 2)}
                </pre>
              </section>
            )}

            {activeTab === "topology" && (
              <section className="grid grid-cols-1 md:grid-cols-2 gap-4">
                <div className="rounded-2xl bg-slate-900/85 border border-slate-800 p-5 space-y-3">
                  <div className="flex items-center justify-between">
                    <h2 className="text-xs font-mono uppercase tracking-wider text-cyan-300">
                      Upstream Paths ({upstreamPaths.length})
                    </h2>
                  </div>
                  {upstreamPaths.length > 0 ? (
                    <div className="space-y-2">
                      {upstreamPaths.map((path, idx) => (
                        <div
                          key={idx}
                          className="rounded-xl bg-slate-950 border border-slate-800 p-3 text-xs font-mono text-slate-200 flex flex-wrap items-center gap-1.5"
                        >
                          {path.map((n, i) => (
                            <React.Fragment key={`${n}-${i}`}>
                              <button
                                type="button"
                                onClick={() => {
                                  setSelectedNode(n);
                                  setActiveTab("console");
                                }}
                                className="px-2 py-0.5 rounded bg-slate-900 hover:bg-cyan-500/20 border border-slate-700 text-cyan-200 cursor-pointer"
                              >
                                {n}
                              </button>
                              {i < path.length - 1 && <span className="text-slate-500">→</span>}
                            </React.Fragment>
                          ))}
                        </div>
                      ))}
                    </div>
                  ) : (
                    <p className="text-xs font-mono text-slate-400">
                      {result.lookup?.reason || "No upstream paths returned."}
                    </p>
                  )}
                </div>

                <div className="rounded-2xl bg-slate-900/85 border border-slate-800 p-5 space-y-3">
                  <div className="flex items-center justify-between">
                    <h2 className="text-xs font-mono uppercase tracking-wider text-fuchsia-300">
                      Downstream Paths ({downstreamPaths.length})
                    </h2>
                  </div>
                  {downstreamPaths.length > 0 ? (
                    <div className="space-y-2">
                      {downstreamPaths.map((path, idx) => (
                        <div
                          key={idx}
                          className="rounded-xl bg-slate-950 border border-slate-800 p-3 text-xs font-mono text-slate-200 flex flex-wrap items-center gap-1.5"
                        >
                          {path.map((n, i) => (
                            <React.Fragment key={`${n}-${i}`}>
                              <button
                                type="button"
                                onClick={() => {
                                  setSelectedNode(n);
                                  setActiveTab("console");
                                }}
                                className="px-2 py-0.5 rounded bg-slate-900 hover:bg-fuchsia-500/20 border border-slate-700 text-fuchsia-200 cursor-pointer"
                              >
                                {n}
                              </button>
                              {i < path.length - 1 && <span className="text-slate-500">→</span>}
                            </React.Fragment>
                          ))}
                        </div>
                      ))}
                    </div>
                  ) : (
                    <p className="text-xs font-mono text-slate-400">
                      {result.lookup?.reason || "No downstream paths returned."}
                    </p>
                  )}
                </div>
              </section>
            )}

            {activeTab === "console" && (
              <>
                {chainNodes.length > 0 && (
                  <section className="rounded-2xl bg-slate-900/80 backdrop-blur-xl border border-slate-800 p-5 md:p-6 space-y-4">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <h2 className="text-xs font-mono uppercase tracking-wider text-cyan-300">
                        Causal Chain ({chainNodes.length} nodes)
                      </h2>
                      {result.lookup?.reason && (
                        <span className="text-xs font-mono text-slate-400">
                          {result.lookup.reason}
                        </span>
                      )}
                    </div>

                    <div className="flex flex-wrap items-center gap-2.5">
                      {chainNodes.map((node, idx) => {
                        const isSelected = selectedNode === node;
                        const isAnchor = result.lookup?.anchor_node === node;

                        return (
                          <React.Fragment key={`${node}-${idx}`}>
                            <button
                              type="button"
                              onClick={() => setSelectedNode(isSelected ? null : node)}
                              className={`px-4 py-2.5 rounded-xl border text-left transition cursor-pointer ${
                                isSelected
                                  ? "bg-fuchsia-500/20 border-fuchsia-400 text-white ring-2 ring-fuchsia-400/40"
                                  : isAnchor
                                  ? "bg-cyan-500/15 border-cyan-400/45 text-cyan-100"
                                  : "bg-slate-950/90 border-slate-700/90 text-slate-200 hover:border-cyan-400/40"
                              }`}
                            >
                              <div className="text-[10px] font-mono text-slate-400">
                                NODE {idx + 1}/{chainNodes.length}
                                {isAnchor ? " • ANCHOR" : ""}
                              </div>
                              <div className="text-xs sm:text-sm font-mono font-bold mt-0.5">
                                {node}
                              </div>
                            </button>

                            {idx < chainNodes.length - 1 && (
                              <span className="text-cyan-400 font-mono font-bold">→</span>
                            )}
                          </React.Fragment>
                        );
                      })}
                    </div>

                    {nodeTelemetry && (
                      <div className="rounded-xl bg-slate-950/95 border border-cyan-400/25 p-3.5 text-xs font-mono space-y-2">
                        <div className="flex flex-wrap items-center justify-between gap-2">
                          <span className="text-cyan-300 font-bold">{nodeTelemetry.node}</span>
                          <div className="flex items-center gap-3 text-slate-400">
                            {nodeTelemetry.chainIndex && (
                              <span>
                                Index: {nodeTelemetry.chainIndex}/{nodeTelemetry.chainLength}
                              </span>
                            )}
                            <span>Upstream Paths: {nodeTelemetry.upstreamCount}</span>
                            <span>Downstream Paths: {nodeTelemetry.downstreamCount}</span>
                            <button
                              type="button"
                              onClick={() => setSelectedNode(null)}
                              className="text-slate-300 hover:text-white cursor-pointer"
                            >
                              [x]
                            </button>
                          </div>
                        </div>
                        {Boolean(nodeTelemetry.meta) && (
                          <pre className="text-[11px] text-slate-300 bg-slate-900/90 p-2.5 rounded-lg overflow-x-auto">
                            {JSON.stringify(nodeTelemetry.meta, null, 2)}
                          </pre>
                        )}
                      </div>
                    )}
                  </section>
                )}

                <div className="grid grid-cols-1 lg:grid-cols-3 gap-5">
                  <div className="rounded-2xl bg-slate-900/80 backdrop-blur-xl border border-slate-800 p-5 flex flex-col justify-between space-y-4">
                    <div className="space-y-2.5">
                      <div className="flex items-center justify-between gap-2">
                        <h3 className="font-bold text-white font-mono text-sm">
                          {result.agents_executed?.[0] || "Agent 1: Triage"}
                        </h3>
                        <span className="text-[11px] font-mono px-2.5 py-0.5 rounded-full bg-cyan-500/15 text-cyan-200 border border-cyan-400/30">
                          {result.triage?.triage_status ?? "—"}
                        </span>
                      </div>
                      <p className="text-sm text-slate-300 leading-relaxed">
                        {result.triage?.summary ?? ""}
                      </p>
                    </div>
                    {result.triage?.confidence_note && (
                      <div className="rounded-xl bg-slate-950/90 border border-slate-800 p-3 text-xs font-mono text-slate-400">
                        {result.triage.confidence_note}
                      </div>
                    )}
                  </div>

                  <div className="rounded-2xl bg-slate-900/80 backdrop-blur-xl border border-slate-800 p-5 flex flex-col justify-between space-y-4">
                    <div className="space-y-2.5">
                      <div className="flex items-center justify-between gap-2">
                        <h3 className="font-bold text-white font-mono text-sm">
                          {result.agents_executed?.[1] || "Agent 2: Investigator"}
                        </h3>
                        <span className="text-[11px] font-mono px-2.5 py-0.5 rounded-full bg-fuchsia-500/15 text-fuchsia-200 border border-fuchsia-400/30">
                          {result.investigation?.culprit_node ?? "—"}
                        </span>
                      </div>
                      {(result.investigation?.verification_status ||
                        (result.investigation?.evidence_nodes &&
                          result.investigation.evidence_nodes.length > 0)) && (
                        <div className="flex flex-wrap items-center gap-1.5 text-[10px] font-mono">
                          {result.investigation?.verification_status && (
                            <span className="px-2 py-0.5 rounded bg-emerald-500/15 text-emerald-200 border border-emerald-400/30">
                              {result.investigation.verification_status}
                            </span>
                          )}
                          {result.investigation?.evidence_nodes?.slice(0, 3).map((ev) => (
                            <span
                              key={ev}
                              className="px-2 py-0.5 rounded bg-slate-950 text-cyan-200 border border-slate-800"
                            >
                              {ev}
                            </span>
                          ))}
                        </div>
                      )}
                      <p className="text-sm text-slate-300 leading-relaxed">
                        {result.investigation?.propagation_summary ?? ""}
                      </p>
                      {result.investigation?.tools_invoked &&
                        result.investigation.tools_invoked.length > 0 && (
                          <div className="rounded-xl bg-slate-950/95 border border-cyan-500/25 p-3 space-y-2 text-xs font-mono">
                            <div className="flex items-center justify-between text-[11px] text-cyan-300">
                              <span>AUTONOMOUS TOOLS USED</span>
                              <span>{result.investigation.tools_invoked.length} calls</span>
                            </div>
                            <div className="space-y-1.5 max-h-36 overflow-y-auto">
                              {result.investigation.tools_invoked.map((t, i) => (
                                <div
                                  key={`${t.tool}-${i}`}
                                  className="rounded-lg bg-slate-900/90 border border-slate-800 px-2.5 py-1.5 text-[11px] text-slate-300"
                                >
                                  <span className="text-fuchsia-300 font-bold">{t.tool}</span>
                                  <span className="text-slate-400">
                                    {" "}
                                    ({JSON.stringify(t.arguments || {})})
                                  </span>
                                </div>
                              ))}
                            </div>
                          </div>
                        )}
                    </div>
                    {result.investigation?.causal_chain &&
                      result.investigation.causal_chain.length > 0 && (
                        <div className="rounded-xl bg-slate-950/90 border border-slate-800 p-3 text-xs font-mono text-slate-400 truncate">
                          {result.investigation.causal_chain.join(" → ")}
                        </div>
                      )}
                  </div>

                  <div className="rounded-2xl bg-slate-900/80 backdrop-blur-xl border border-slate-800 p-5 flex flex-col justify-between space-y-4">
                    <div className="space-y-2.5">
                      <div className="flex items-center justify-between gap-2">
                        <h3 className="font-bold text-white font-mono text-sm">
                          {result.agents_executed?.[2] || "Agent 3: Reporter"}
                        </h3>
                        <span className="text-[11px] font-mono px-2.5 py-0.5 rounded-full bg-emerald-500/15 text-emerald-200 border border-emerald-400/30">
                          {result.report?.severity ?? "—"}
                        </span>
                      </div>
                      {(result.report?.verification_status ||
                        (result.report?.evidence_nodes &&
                          result.report.evidence_nodes.length > 0)) && (
                        <div className="flex flex-wrap items-center gap-1.5 text-[10px] font-mono">
                          {result.report?.verification_status && (
                            <span className="px-2 py-0.5 rounded bg-emerald-500/15 text-emerald-200 border border-emerald-400/30">
                              {result.report.verification_status}
                            </span>
                          )}
                          {result.report?.evidence_nodes?.slice(0, 3).map((ev) => (
                            <span
                              key={ev}
                              className="px-2 py-0.5 rounded bg-slate-950 text-fuchsia-200 border border-slate-800"
                            >
                              {ev}
                            </span>
                          ))}
                        </div>
                      )}

                      {result.report ? (
                        <div className="space-y-3 text-sm text-slate-300">
                          <p className="leading-relaxed">{result.report.root_cause}</p>
                          {result.report.impacted_teams &&
                            result.report.impacted_teams.length > 0 && (
                              <div className="flex flex-wrap gap-1.5">
                                {result.report.impacted_teams.map((team) => (
                                  <span
                                    key={team}
                                    className="px-2 py-0.5 rounded-md bg-slate-950 text-cyan-200 border border-slate-700 text-xs font-mono"
                                  >
                                    {team}
                                  </span>
                                ))}
                              </div>
                            )}
                          {result.report.tools_invoked &&
                            result.report.tools_invoked.length > 0 && (
                              <div className="rounded-xl bg-slate-950/95 border border-fuchsia-500/25 p-3 space-y-2 text-xs font-mono">
                                <div className="flex items-center justify-between text-[11px] text-fuchsia-300">
                                  <span>REPORTER TOOLS USED</span>
                                  <span>{result.report.tools_invoked.length} calls</span>
                                </div>
                                <div className="space-y-1.5 max-h-32 overflow-y-auto">
                                  {result.report.tools_invoked.map((t, i) => (
                                    <div
                                      key={`${t.tool}-${i}`}
                                      className="rounded-lg bg-slate-900/90 border border-slate-800 px-2.5 py-1.5 text-[11px] text-slate-300"
                                    >
                                      <span className="text-cyan-300 font-bold">{t.tool}</span>
                                      <span className="text-slate-400">
                                        {" "}
                                        ({JSON.stringify(t.arguments || {})})
                                      </span>
                                    </div>
                                  ))}
                                </div>
                              </div>
                            )}
                        </div>
                      ) : null}
                    </div>

                    {result.report?.recommended_fix && (
                      <div className="rounded-xl bg-slate-950/90 border border-emerald-500/30 p-3 text-xs text-emerald-200 space-y-2">
                        <div className="flex items-center justify-between">
                          <span className="font-mono uppercase text-emerald-300">Fix</span>
                          <button
                            type="button"
                            onClick={() => handleCopy(result.report!.recommended_fix, "fix")}
                            className="text-[11px] font-mono px-2 py-0.5 rounded bg-emerald-500/20 hover:bg-emerald-500/30 text-emerald-200 cursor-pointer"
                          >
                            {copiedKey === "fix" ? "Copied" : "Copy"}
                          </button>
                        </div>
                        <p className="leading-relaxed">{result.report.recommended_fix}</p>
                      </div>
                    )}
                  </div>
                </div>
              </>
            )}
          </div>
        ) : (
          <div className="rounded-2xl bg-slate-900/50 border border-dashed border-slate-800 p-10 text-center space-y-1.5">
            <div className="text-xs font-mono uppercase tracking-widest text-cyan-400">
              Ready
            </div>
            <p className="text-sm text-slate-400">
              Enter a query above and run trace to inspect graph traversal and agent outputs.
            </p>
          </div>
        )}
      </div>
    </main>
  );
}