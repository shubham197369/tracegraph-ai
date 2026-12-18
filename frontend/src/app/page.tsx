"use client";

import Link from "next/link";
import React, { useEffect, useMemo, useState } from "react";

const API_BASE = process.env.NEXT_PUBLIC_API_URL || "http://127.0.0.1:8000";
const BG_IMAGE_PATH = "ai-agents.jpg";

const SESSION_STORAGE_KEY = "tracegraph_active_session_v2";
const LOCKOUT_STORAGE_KEY = "tracegraph_login_guard_v1";

const MAX_FAILED_ATTEMPTS = 5;
const LOCKOUT_DURATION_MS = 60_000;

type UserRole = "owner" | "management" | "local_admin" | "staff" | "demo_management";

interface ActiveSession {
  userId: string;
  name: string;
  email: string;
  departmentStage: string;
  role: UserRole;
  approvalStatus?: string;
  isDemo?: boolean;
  expiresAt?: number; // unix epoch seconds
  loggedInAt: string;
  accessToken?: string;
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
  demo_management: "CTO Demo (Management Preview)",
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

function loadActiveSession(): ActiveSession | null {
  if (typeof window === "undefined") return null;
  try {
    const raw = localStorage.getItem(SESSION_STORAGE_KEY);
    if (!raw) return null;
    const parsed = JSON.parse(raw) as ActiveSession;
    if (!parsed?.email || !parsed?.role) return null;
    if (parsed.isDemo && parsed.expiresAt) {
      const nowSec = Math.floor(Date.now() / 1000);
      if (parsed.expiresAt <= nowSec) {
        return null;
      }
    }
    return parsed;
  } catch {
    return null;
  }
}

function saveActiveSession(next: ActiveSession | null): void {
  if (typeof window === "undefined") return;
  try {
    if (!next) {
      localStorage.removeItem(SESSION_STORAGE_KEY);
    } else {
      localStorage.setItem(SESSION_STORAGE_KEY, JSON.stringify(next));
    }
  } catch {
    // ignore storage errors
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

function formatSecondsMMSS(totalSec: number): string {
  const safe = Math.max(0, Math.floor(totalSec));
  const mins = Math.floor(safe / 60);
  const secs = safe % 60;
  return `${String(mins).padStart(2, "0")}:${String(secs).padStart(2, "0")}`;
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

  // Strict Gate / Auth / RBAC / Waiting-for-Approval / 90-120s CTO Demo states
  const [session, setSession] = useState<ActiveSession | null>(null);
  const [sessionHydrated, setSessionHydrated] = useState(false);
  const [authScreen, setAuthScreen] = useState<"landing" | "login" | "register">("landing");
  const [authName, setAuthName] = useState("");
  const [authEmail, setAuthEmail] = useState("");
  const [authPassword, setAuthPassword] = useState("");
  const [authConfirmPassword, setAuthConfirmPassword] = useState("");
  const [authDepartmentStage, setAuthDepartmentStage] = useState(DEPARTMENT_STAGES[0]);
  const [authRole, setAuthRole] = useState<UserRole>("staff");
  const [waitingApprovalEmail, setWaitingApprovalEmail] = useState<string | null>(null);
  const [authError, setAuthError] = useState<string | null>(null);
  const [authNotice, setAuthNotice] = useState<string | null>(null);
  const [authSubmitting, setAuthSubmitting] = useState(false);

  // CTO Demo (90-120s) states
  const [demoDurationSec, setDemoDurationSec] = useState<number>(90);
  const [demoPassInput, setDemoPassInput] = useState<string>("");
  const [demoRemainingSec, setDemoRemainingSec] = useState<number>(0);
  const [demoExpiredBanner, setDemoExpiredBanner] = useState<string | null>(null);

  const isDemoActive = Boolean(
    session?.isDemo && session.role === "demo_management" && demoRemainingSec > 0
  );

  const canAddData =
    session?.role === "owner" ||
    session?.role === "management" ||
    isDemoActive;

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

  function buildAuthHeaders(extra?: Record<string, string>): Record<string, string> {
    const headers: Record<string, string> = { ...(extra || {}) };
    if (session?.accessToken) {
      headers["Authorization"] = `Bearer ${session.accessToken}`;
    }
    return headers;
  }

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
    if (typeof window !== "undefined") {
      const params = new URLSearchParams(window.location.search);
      const passParam = params.get("demo_pass");
      if (passParam) {
        setDemoPassInput(passParam);
      }
    }
    const existing = loadActiveSession();
    if (existing) {
      setSession(existing);
    }
    setSessionHydrated(true);
  }, []);

  // Countdown tick for active 90-120s CTO Demo
  useEffect(() => {
    if (!session?.isDemo || !session.expiresAt) {
      setDemoRemainingSec(0);
      return;
    }

    const updateRemaining = () => {
      const nowSec = Math.floor(Date.now() / 1000);
      const rem = Math.max(0, (session.expiresAt || 0) - nowSec);
      setDemoRemainingSec(rem);
      if (rem <= 0) {
        const endMsg =
          "Demo window ended. Now you can continue with Staff access or wait for Owner approval.";
        setDemoExpiredBanner(endMsg);
        setShowIngestPanel(false);
        saveActiveSession(null);
        setSession(null);
        setAuthScreen("login");
        setAuthNotice(endMsg);
      }
    };

    updateRemaining();
    const interval = setInterval(updateRemaining, 1000);
    return () => clearInterval(interval);
  }, [session]);

  useEffect(() => {
    if (!session) return;
    checkBackendHealth();

    // Load recent backend history into quick bar + restore selected trace from /history if present
    (async () => {
      try {
        const res = await fetch(`${API_BASE}/api/history?limit=6`, {
          headers: buildAuthHeaders(),
        });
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
            const detailRes = await fetch(
              `${API_BASE}/api/history/${encodeURIComponent(traceParam)}`,
              { headers: buildAuthHeaders() }
            );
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
    setWaitingApprovalEmail(null);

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
      const res = await fetch(`${API_BASE}/auth/register`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          name: cleanName,
          email: cleanEmail,
          password: authPassword,
          requested_role: authRole,
        }),
      });

      const data = await res.json().catch(() => ({}));
      if (!res.ok) {
        const detailMsg =
          typeof data?.detail === "string"
            ? data.detail
            : data?.detail?.message || `Registration failed (HTTP ${res.status})`;
        setAuthError(detailMsg);
        return;
      }

      setAuthPassword("");
      setAuthConfirmPassword("");

      if (data?.status === "approved" && data?.access_token) {
        const active: ActiveSession = {
          userId: data.user_id || `usr_${Date.now()}`,
          name: cleanName,
          email: cleanEmail,
          departmentStage: authDepartmentStage,
          role: (data.role as UserRole) || "owner",
          approvalStatus: "approved",
          isDemo: false,
          loggedInAt: new Date().toISOString(),
          accessToken: data.access_token,
        };
        saveActiveSession(active);
        setSession(active);
        return;
      }

      // Closed-gate: never enter desktop directly on registration; route to Login with approval notice
      setWaitingApprovalEmail(cleanEmail);
      setAuthScreen("login");
      setAuthNotice(
        `Registered ${cleanEmail}. Waiting for admin approval — login with this email anytime to check approval status.`
      );
    } catch {
      setAuthError(`Cannot reach auth server at ${apiHostLabel}. Check backend connection.`);
    } finally {
      setAuthSubmitting(false);
    }
  }

  async function handleLoginSubmit(e: React.FormEvent) {
    e.preventDefault();
    setAuthError(null);
    setAuthNotice(null);
    setWaitingApprovalEmail(null);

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
      const res = await fetch(`${API_BASE}/auth/login`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          email: cleanEmail,
          password: authPassword,
        }),
      });

      const data = await res.json().catch(() => ({}));
      const detail = data?.detail;

      if (
        res.status === 403 &&
        typeof detail === "object" &&
        detail?.status === "waiting_for_admin_approval"
      ) {
        setWaitingApprovalEmail(cleanEmail);
        setAuthNotice("Waiting for admin approval");
        return;
      }

      if (!res.ok) {
        const msg =
          typeof detail === "string"
            ? detail
            : detail?.message || recordFailedAttempt(cleanEmail);
        setAuthError(msg);
        return;
      }

      clearFailedAttempts(cleanEmail);
      const u = data.user || {};
      const active: ActiveSession = {
        userId: u.user_id || `usr_${Date.now()}`,
        name: u.name || cleanEmail.split("@")[0],
        email: u.email || cleanEmail,
        departmentStage: authDepartmentStage,
        role: (u.role as UserRole) || "staff",
        approvalStatus: u.approval_status || "approved",
        isDemo: false,
        loggedInAt: new Date().toISOString(),
        accessToken: data.access_token,
      };

      saveActiveSession(active);
      setAuthPassword("");
      setSession(active);
    } catch {
      setAuthError(`Cannot reach login endpoint at ${apiHostLabel}.`);
    } finally {
      setAuthSubmitting(false);
    }
  }

  async function handleStartCtoDemo() {
    setAuthError(null);
    setAuthNotice(null);
    setDemoExpiredBanner(null);
    setAuthSubmitting(true);

    try {
      const clampedDuration = Math.max(90, Math.min(120, demoDurationSec));
      const res = await fetch(`${API_BASE}/auth/cto-demo`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          email: normalizeEmail(authEmail),
          demo_pass: demoPassInput.trim(),
          duration_seconds: clampedDuration,
        }),
      });

      const data = await res.json().catch(() => ({}));
      if (!res.ok) {
        const msg =
          typeof data?.detail === "string"
            ? data.detail
            : data?.detail?.message || `CTO Demo unavailable (HTTP ${res.status})`;
        setAuthError(msg);
        return;
      }

      const u = data.user || {};
      const expiresAtSec =
        typeof data.expires_at === "number"
          ? data.expires_at
          : Math.floor(Date.now() / 1000) + clampedDuration;

      const active: ActiveSession = {
        userId: u.user_id || `demo_${Date.now()}`,
        name: u.name || "CTO Demo Reviewer",
        email: u.email || "reviewer@cto-demo.local",
        departmentStage: "Executive & Leadership",
        role: "demo_management",
        approvalStatus: "demo",
        isDemo: true,
        expiresAt: expiresAtSec,
        loggedInAt: new Date().toISOString(),
        accessToken: data.access_token,
      };

      saveActiveSession(active);
      setDemoRemainingSec(Math.max(1, expiresAtSec - Math.floor(Date.now() / 1000)));
      setSession(active);
    } catch {
      setAuthError(`Cannot start CTO Demo against ${apiHostLabel}.`);
    } finally {
      setAuthSubmitting(false);
    }
  }

  function handleLogout() {
    setSession(null);
    setShowIngestPanel(false);
    setResult(null);
    setDemoRemainingSec(0);
    setAuthPassword("");
    setAuthConfirmPassword("");
    setAuthError(null);
    setWaitingApprovalEmail(null);
    setAuthNotice("Logged out cleanly. Please authenticate to access TraceGraph AI.");
    setAuthScreen("login");
    saveActiveSession(null);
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
        headers: buildAuthHeaders({ "Content-Type": "application/json" }),
        body: JSON.stringify({
          query: targetQuery,
          distance_threshold: threshold,
          force_refresh: forceRefresh,
        }),
      });
      clearTimeout(coldTimer);
      setColdStartNotice(false);

      if (res.status === 401) {
        const endMsg =
          "Demo window ended. Now you can continue with Staff access or wait for Owner approval.";
        setDemoExpiredBanner(endMsg);
        saveActiveSession(null);
        setSession(null);
        setAuthScreen("login");
        setAuthNotice(endMsg);
        return;
      }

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
      setIngestStatus("Error: Data addition is restricted to Owner, Management, or active CTO Demo.");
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
          headers: buildAuthHeaders(),
          body: formData,
        });
      } else {
        res = await fetch(`${API_BASE}/ingest`, {
          method: "POST",
          headers: buildAuthHeaders({ "Content-Type": "application/json" }),
          body: JSON.stringify({
            content: ingestText.trim(),
            default_owner: ingestOwner.trim() || "Platform Engineering",
          }),
        });
      }

      if (res.status === 401 || res.status === 403) {
        const errBody = await res.json().catch(() => ({}));
        const msg =
          errBody?.detail?.message ||
          "Demo window ended. Now you can continue with Staff access or wait for Owner approval.";
        setIngestStatus(`Error: ${msg}`);
        if (res.status === 401) {
          setDemoExpiredBanner(msg);
          saveActiveSession(null);
          setSession(null);
          setAuthScreen("login");
        }
        return;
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
                TraceGraph AI • Protected Login Gate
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

          {demoExpiredBanner && (
            <div className="rounded-xl bg-amber-500/15 border border-amber-400/40 px-4 py-3 text-xs font-mono text-amber-200">
              {demoExpiredBanner}
            </div>
          )}

          {authNotice && (
            <div className="rounded-xl bg-cyan-500/10 border border-cyan-400/30 px-4 py-2.5 text-xs font-mono text-cyan-200">
              {authNotice}
            </div>
          )}

          {authScreen === "landing" && (
            <div className="space-y-5">
              <span className="inline-block px-3 py-1 rounded-full text-[11px] font-mono uppercase tracking-wider bg-fuchsia-500/15 text-fuchsia-300 border border-fuchsia-400/30">
                GraphRAG + Multi-Agent RCA
              </span>
              <h1 className="text-2xl sm:text-4xl font-extrabold tracking-tight bg-gradient-to-r from-white via-cyan-200 to-fuchsia-300 bg-clip-text text-transparent">
                Incident Root-Cause & Causal Trace Platform
              </h1>
              <p className="text-sm text-slate-300 leading-relaxed max-w-3xl">
                Closed-gate login workspace: new registrations start in pending approval state, while CTO reviewers can launch a timed 90–120 second preview.
              </p>

              <div className="rounded-xl bg-slate-950/90 border border-slate-800 p-3.5 text-xs font-mono text-slate-400 space-y-1 max-w-2xl">
                <div>• Registration never opens console directly — login shows &ldquo;Waiting for admin approval&rdquo; until approved</div>
                <div>• CTO Demo window: 90–120 seconds (1 per user/24h, Wi-Fi friendly IP cap, auto-expires to Staff/approval notice)</div>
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

              {/* 90-120s CTO Demo Quick Box */}
              <div className="rounded-xl bg-slate-950/90 border border-fuchsia-500/30 p-4 space-y-3 max-w-2xl">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <span className="font-mono text-xs font-bold text-fuchsia-300">
                    CTO / Reviewer Timed Demo (90–120s)
                  </span>
                  <div className="flex items-center gap-2 text-[11px] font-mono">
                    <button
                      type="button"
                      onClick={() => setDemoDurationSec(90)}
                      className={`px-2.5 py-1 rounded border cursor-pointer ${
                        demoDurationSec === 90
                          ? "bg-fuchsia-500/25 border-fuchsia-400 text-white"
                          : "bg-slate-900 border-slate-700 text-slate-400"
                      }`}
                    >
                      90s
                    </button>
                    <button
                      type="button"
                      onClick={() => setDemoDurationSec(120)}
                      className={`px-2.5 py-1 rounded border cursor-pointer ${
                        demoDurationSec === 120
                          ? "bg-fuchsia-500/25 border-fuchsia-400 text-white"
                          : "bg-slate-900 border-slate-700 text-slate-400"
                      }`}
                    >
                      120s
                    </button>
                  </div>
                </div>
                <div className="flex flex-col sm:flex-row gap-2">
                  <input
                    type="text"
                    value={demoPassInput}
                    onChange={(e) => setDemoPassInput(e.target.value)}
                    placeholder="Optional CTO demo pass (e.g. CTO-DEMO-2026)"
                    className="flex-1 rounded-lg bg-slate-900 border border-slate-700 px-3 py-2 text-xs font-mono text-white focus:outline-none focus:border-fuchsia-400"
                  />
                  <button
                    type="button"
                    disabled={authSubmitting}
                    onClick={handleStartCtoDemo}
                    className="px-4 py-2 rounded-lg bg-gradient-to-r from-fuchsia-600 to-cyan-500 hover:from-fuchsia-500 hover:to-cyan-400 disabled:opacity-50 text-xs font-mono font-bold text-white cursor-pointer whitespace-nowrap"
                  >
                    Start {demoDurationSec}s Demo
                  </button>
                </div>
              </div>
            </div>
          )}

          {authScreen === "login" && (
            <div className="max-w-md mx-auto space-y-4">
              <div className="space-y-1">
                <h2 className="text-lg font-bold font-mono text-white">Account Login</h2>
                <p className="text-xs text-slate-400">
                  Enter registered email and password. Unapproved accounts will see &ldquo;Waiting for admin approval&rdquo;.
                </p>
              </div>

              {waitingApprovalEmail && (
                <div className="rounded-xl bg-amber-500/15 border border-amber-400/50 px-4 py-3 text-xs font-mono text-amber-200 space-y-1">
                  <div className="font-bold uppercase tracking-wider text-amber-300">
                    Waiting for admin approval
                  </div>
                  <div className="text-amber-100/90">
                    Account <span className="underline">{waitingApprovalEmail}</span> is pending Owner approval.
                  </div>
                </div>
              )}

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

              <div className="pt-3 border-t border-slate-800 space-y-2.5 text-xs font-mono">
                <div className="flex flex-col sm:flex-row gap-2">
                  <input
                    type="text"
                    value={demoPassInput}
                    onChange={(e) => setDemoPassInput(e.target.value)}
                    placeholder="Enter CTO demo code"
                    className="flex-1 rounded-lg bg-slate-950 border border-slate-700 px-3 py-2 text-xs font-mono text-white focus:outline-none focus:border-fuchsia-400"
                  />
                  <button
                    type="button"
                    disabled={authSubmitting}
                    onClick={() => {
                      if (!demoPassInput.trim()) {
                        setAuthError("Please enter the CTO demo code to start the demo from Login.");
                        return;
                      }
                      handleStartCtoDemo();
                    }}
                    className="px-3 py-2 rounded-lg bg-fuchsia-500/15 hover:bg-fuchsia-500/25 text-fuchsia-200 border border-fuchsia-400/35 cursor-pointer whitespace-nowrap"
                  >
                    {demoDurationSec}s CTO Demo
                  </button>
                </div>

                <div className="flex items-center justify-end">
                  <span className="text-slate-400">
                    New user?{" "}
                    <button
                      type="button"
                      onClick={() => {
                        setAuthError(null);
                        setAuthScreen("register");
                      }}
                      className="text-fuchsia-300 hover:underline cursor-pointer"
                    >
                      Register
                    </button>
                  </span>
                </div>
              </div>
            </div>
          )}

          {authScreen === "register" && (
            <div className="max-w-lg mx-auto space-y-4">
              <div className="space-y-1">
                <h2 className="text-lg font-bold font-mono text-white">
                  Register Account • Pending Owner Approval
                </h2>
                <p className="text-xs text-slate-400">
                  Registration creates a pending account. After registering, sign in on the Login page to see &ldquo;Waiting for admin approval&rdquo; until approved.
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
                    <label className="font-mono text-[11px] text-slate-400">Requested Role</label>
                    <select
                      value={authRole}
                      onChange={(e) => setAuthRole(e.target.value as UserRole)}
                      className="w-full rounded-xl bg-slate-950 border border-slate-700 px-3.5 py-2.5 text-white focus:outline-none focus:border-cyan-400"
                    >
                      <option value="staff">Staff (Default • Requires Approval)</option>
                      <option value="management">Management (Requires Owner Approval)</option>
                      <option value="owner">Owner (Requires Owner Approval)</option>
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
                  {authSubmitting ? "Submitting Registration..." : "Submit For Admin Approval"}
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
                  Go to Login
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
            {isDemoActive && (
              <span className="px-2.5 py-1 rounded-lg bg-fuchsia-500/20 text-fuchsia-200 border border-fuchsia-400/40 font-bold">
                DEMO TIMER: {formatSecondsMMSS(demoRemainingSec)}
              </span>
            )}
          </div>
          <div className="flex items-center gap-2">
            <Link
              href="/history"
              className="px-3 py-1 rounded-lg bg-cyan-500/15 hover:bg-cyan-500/25 text-cyan-200 border border-cyan-400/35 transition"
            >
              History Page
            </Link>
            <Link
              href="/settings"
              className="px-3 py-1 rounded-lg bg-slate-950 hover:bg-slate-800 text-slate-200 border border-slate-700 transition"
            >
              Settings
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
                              `${API_BASE}/api/history/${encodeURIComponent(h.response.trace_id)}`,
                              { headers: buildAuthHeaders() }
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
                Data Addition Locked ({ROLE_LABELS[session.role]} • Owner/Management or active Demo only)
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
                  <h2 className="text-xs font-mono uppercase tracking-wider text-cyan-300">
                    Upstream Paths ({upstreamPaths.length})
                  </h2>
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
                  <h2 className="text-xs font-mono uppercase tracking-wider text-fuchsia-300">
                    Downstream Paths ({downstreamPaths.length})
                  </h2>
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
                            <div className="space-y-1.5 max-h-40 overflow-y-auto">
                              {result.investigation.tools_invoked.map((t, i) => (
                                <div
                                  key={`${t.tool}-${i}`}
                                  className="rounded-lg bg-slate-900/90 border border-slate-800 p-2 space-y-1"
                                >
                                  <div className="text-cyan-200 font-semibold">{t.tool}</div>
                                  {t.arguments && (
                                    <div className="text-[10px] text-slate-400 break-all">
                                      args: {JSON.stringify(t.arguments)}
                                    </div>
                                  )}
                                  {t.result !== undefined && (
                                    <div className="text-[10px] text-emerald-300/90 break-all">
                                      out:{" "}
                                      {typeof t.result === "string"
                                        ? t.result
                                        : JSON.stringify(t.result)}
                                    </div>
                                  )}
                                </div>
                              ))}
                            </div>
                          </div>
                        )}
                    </div>
                    {result.investigation?.causal_chain &&
                      result.investigation.causal_chain.length > 0 && (
                        <div className="rounded-xl bg-slate-950/90 border border-slate-800 p-3 text-xs font-mono text-fuchsia-200/90 break-words">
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
                        <span className="text-[11px] font-mono px-2.5 py-0.5 rounded-full bg-rose-500/15 text-rose-200 border border-rose-400/30">
                          {result.report?.severity ?? "—"}
                        </span>
                      </div>
                      <p className="text-sm text-slate-300 leading-relaxed">
                        {result.report?.root_cause ?? ""}
                      </p>

                      {result.report?.impacted_teams &&
                        result.report.impacted_teams.length > 0 && (
                          <div className="flex flex-wrap gap-1.5 pt-1">
                            {result.report.impacted_teams.map((team) => (
                              <span
                                key={team}
                                className="text-[11px] font-mono px-2.5 py-0.5 rounded-md bg-slate-950 text-cyan-200 border border-slate-800"
                              >
                                {team}
                              </span>
                            ))}
                          </div>
                        )}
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