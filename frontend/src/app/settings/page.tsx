"use client";

import Link from "next/link";
import React, { useEffect, useState } from "react";

const API_BASE = process.env.NEXT_PUBLIC_API_URL || "http://127.0.0.1:8000";
const SESSION_STORAGE_KEY = "tracegraph_active_session_v2";

interface ActiveSession {
  userId: string;
  name: string;
  email: string;
  departmentStage: string;
  role: string;
  isDemo?: boolean;
  accessToken?: string;
}

export default function SettingsPage() {
  const [session, setSession] = useState<ActiveSession | null>(null);
  const [clientIp, setClientIp] = useState<string>("Detecting...");
  const [backendReachable, setBackendReachable] = useState<boolean>(false);

  const [currentPassword, setCurrentPassword] = useState("");
  const [newPassword, setNewPassword] = useState("");
  const [confirmNewPassword, setConfirmNewPassword] = useState("");
  const [submitting, setSubmitting] = useState(false);
  const [statusMsg, setStatusMsg] = useState<string | null>(null);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);

  useEffect(() => {
    try {
      const raw = localStorage.getItem(SESSION_STORAGE_KEY);
      if (raw) {
        setSession(JSON.parse(raw) as ActiveSession);
      }
    } catch {
      // ignore
    }

    // Detect live IP (via public IP endpoint with graceful fallback)
    (async () => {
      try {
        const res = await fetch("https://api.ipify.org?format=json");
        if (res.ok) {
          const data = await res.json();
          if (data?.ip) {
            setClientIp(String(data.ip));
            return;
          }
        }
      } catch {
        // fallback below
      }
      setClientIp(
        typeof window !== "undefined" ? window.location.hostname || "127.0.0.1" : "127.0.0.1"
      );
    })();

    (async () => {
      try {
        const hRes = await fetch(`${API_BASE}/health`);
        setBackendReachable(hRes.ok);
      } catch {
        setBackendReachable(false);
      }
    })();
  }, []);

  async function handlePasswordChange(e: React.FormEvent) {
    e.preventDefault();
    setStatusMsg(null);
    setErrorMsg(null);

    if (newPassword.length < 6) {
      setErrorMsg("New password must be at least 6 characters.");
      return;
    }
    if (newPassword !== confirmNewPassword) {
      setErrorMsg("New password and confirm password do not match.");
      return;
    }
    if (!session?.accessToken) {
      setErrorMsg("Active authenticated session token required to update password.");
      return;
    }

    setSubmitting(true);
    try {
      const res = await fetch(`${API_BASE}/auth/change-password`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${session.accessToken}`,
        },
        body: JSON.stringify({
          current_password: currentPassword,
          new_password: newPassword,
        }),
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) {
        const detail =
          typeof data?.detail === "string"
            ? data.detail
            : data?.detail?.message || `Failed (HTTP ${res.status})`;
        setErrorMsg(detail);
        return;
      }

      setStatusMsg(data?.message || "Password changed successfully.");
      setCurrentPassword("");
      setNewPassword("");
      setConfirmNewPassword("");
    } catch {
      setErrorMsg("Could not reach backend to update password.");
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <main className="min-h-screen bg-[#040711] text-slate-100 px-4 sm:px-6 lg:px-8 py-8">
      <div className="max-w-3xl mx-auto space-y-6">
        <div className="flex items-center justify-between gap-3 border-b border-slate-800 pb-4">
          <div>
            <h1 className="text-xl sm:text-2xl font-bold font-mono text-cyan-300">
              System & Account Settings
            </h1>
            <p className="text-xs font-mono text-slate-400 mt-1">
              Live network address, backend status, and password management
            </p>
          </div>
          <Link
            href="/"
            className="px-3.5 py-1.5 rounded-lg bg-slate-900 hover:bg-slate-800 border border-slate-700 text-xs font-mono text-cyan-200"
          >
            ← Back to Console
          </Link>
        </div>

        {/* Live PC IP & Runtime Info */}
        <section className="rounded-2xl bg-slate-900/80 border border-slate-800 p-5 space-y-3 text-xs font-mono">
          <h2 className="text-sm font-bold text-white">Live Network & Runtime Info</h2>
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3 pt-1">
            <div className="rounded-xl bg-slate-950 border border-slate-800 p-3.5">
              <div className="text-[11px] text-slate-400">PC LIVE IP</div>
              <div className="text-sm font-bold text-emerald-300 mt-1">{clientIp}</div>
            </div>
            <div className="rounded-xl bg-slate-950 border border-slate-800 p-3.5">
              <div className="text-[11px] text-slate-400">BACKEND API</div>
              <div className="text-sm font-bold text-cyan-300 mt-1 truncate">{API_BASE}</div>
              <div className="text-[11px] text-slate-400 mt-0.5">
                Status: {backendReachable ? "Online" : "Offline / Unchecked"}
              </div>
            </div>
          </div>
          {session && (
            <div className="text-[11px] text-slate-400 pt-1">
              Signed in as: <span className="text-slate-200">{session.email}</span> ({session.role})
            </div>
          )}
        </section>

        {/* Change Password */}
        <section className="rounded-2xl bg-slate-900/80 border border-slate-800 p-5 space-y-4 text-xs font-mono">
          <h2 className="text-sm font-bold text-white">Change Password</h2>

          {statusMsg && (
            <div className="rounded-xl bg-emerald-500/15 border border-emerald-400/40 px-3.5 py-2.5 text-emerald-200">
              {statusMsg}
            </div>
          )}
          {errorMsg && (
            <div className="rounded-xl bg-rose-500/15 border border-rose-500/40 px-3.5 py-2.5 text-rose-200">
              {errorMsg}
            </div>
          )}

          <form onSubmit={handlePasswordChange} className="space-y-3">
            <div className="space-y-1">
              <label className="text-[11px] text-slate-400">Current Password</label>
              <input
                type="password"
                required
                value={currentPassword}
                onChange={(e) => setCurrentPassword(e.target.value)}
                className="w-full rounded-xl bg-slate-950 border border-slate-700 px-3.5 py-2.5 text-white focus:outline-none focus:border-cyan-400"
              />
            </div>

            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
              <div className="space-y-1">
                <label className="text-[11px] text-slate-400">New Password (min 6 chars)</label>
                <input
                  type="password"
                  required
                  minLength={6}
                  value={newPassword}
                  onChange={(e) => setNewPassword(e.target.value)}
                  className="w-full rounded-xl bg-slate-950 border border-slate-700 px-3.5 py-2.5 text-white focus:outline-none focus:border-cyan-400"
                />
              </div>

              <div className="space-y-1">
                <label className="text-[11px] text-slate-400">Confirm New Password</label>
                <input
                  type="password"
                  required
                  minLength={6}
                  value={confirmNewPassword}
                  onChange={(e) => setConfirmNewPassword(e.target.value)}
                  className="w-full rounded-xl bg-slate-950 border border-slate-700 px-3.5 py-2.5 text-white focus:outline-none focus:border-cyan-400"
                />
              </div>
            </div>

            <button
              type="submit"
              disabled={submitting || Boolean(session?.isDemo)}
              className="px-5 py-2.5 rounded-xl bg-gradient-to-r from-cyan-500 to-indigo-500 hover:from-cyan-400 hover:to-indigo-400 disabled:opacity-40 font-bold text-white cursor-pointer"
            >
              {session?.isDemo
                ? "Disabled in CTO Demo"
                : submitting
                ? "Updating Password..."
                : "Update Password"}
            </button>
          </form>
        </section>
      </div>
    </main>
  );
}