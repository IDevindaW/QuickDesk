"use client";

import { useEffect, useState } from "react";
import Link from "next/link";
import { useRouter } from "next/navigation";

const EVENT_TYPE_OPTIONS = [
  { value: "all", label: "All events" },
  { value: "AUTH_LOGIN_SUCCESS", label: "Login success" },
  { value: "AUTH_LOGIN_FAILURE", label: "Login failure" },
  { value: "AUTH_LOGOUT", label: "Logout" },
  { value: "AUTH_REGISTER", label: "Account registration" },
  { value: "ACCOUNT_LOCKED", label: "Account locked" },
  { value: "ACCOUNT_UNLOCKED", label: "Account unlocked" },
  { value: "RATE_LIMITED", label: "Rate limited" },
  { value: "TICKET_CREATED", label: "Ticket created" },
  { value: "TICKET_STATUS_CHANGED", label: "Ticket status changed" },
  { value: "TICKET_DELETED", label: "Ticket deleted" },
  { value: "ACCESS_DENIED", label: "Access denied" },
  { value: "ADMIN_ACTION", label: "Admin action" },
];

function formatUtcTimestamp(iso) {
  if (!iso) return "—";
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return "—";
  return d.toISOString().replace("T", " ").replace(/\.\d{3}Z$/, " UTC");
}

function formatDetails(details) {
  if (!details || typeof details !== "object") return "—";
  const entries = Object.entries(details);
  if (entries.length === 0) return "—";
  return entries
    .map(([k, v]) => `${k}: ${typeof v === "object" ? JSON.stringify(v) : String(v)}`)
    .join(", ");
}

export default function AuditLogsPage() {
  const router = useRouter();

  const [user, setUser] = useState(null);
  const [authChecked, setAuthChecked] = useState(false);

  const [logs, setLogs] = useState([]);
  const [pagination, setPagination] = useState({
    page: 1,
    limit: 20,
    total: 0,
    totalPages: 1,
  });

  const [eventType, setEventType] = useState("all");
  const [outcome, setOutcome] = useState("all");
  const [userIdInput, setUserIdInput] = useState("");
  const [appliedUserId, setAppliedUserId] = useState("");
  const [weeklyReview, setWeeklyReview] = useState(false);
  const [page, setPage] = useState(1);

  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");

  useEffect(() => {
    async function checkAuth() {
      try {
        const res = await fetch("/api/auth/me");
        if (!res.ok) {
          router.push("/login");
          return;
        }
        const data = await res.json();
        if (data?.role === "admin") {
          setLoading(true);
        }
        setUser(data);
      } catch {
        setError("Unable to verify session.");
      } finally {
        setAuthChecked(true);
      }
    }
    checkAuth();
  }, [router]);

  useEffect(() => {
    if (user?.role !== "admin") return;
    let cancelled = false;

    async function loadLogs() {
      const params = new URLSearchParams();
      params.set("page", String(page));
      params.set("limit", "20");
      if (eventType !== "all") params.set("eventType", eventType);
      if (outcome !== "all") params.set("outcome", outcome);
      if (appliedUserId) params.set("userId", appliedUserId);
      if (weeklyReview) params.set("weeklyReview", "true");

      try {
        const res = await fetch(`/api/admin/audit-logs?${params.toString()}`);
        const data = await res.json();
        if (cancelled) return;
        if (!res.ok) {
          setError(data.error || "Failed to load audit logs.");
          setLogs([]);
        } else {
          setError("");
          setLogs(Array.isArray(data.logs) ? data.logs : []);
          if (data.pagination) setPagination(data.pagination);
        }
      } catch {
        if (!cancelled) {
          setError("Network error while loading audit logs.");
          setLogs([]);
        }
      } finally {
        if (!cancelled) setLoading(false);
      }
    }

    loadLogs();
    return () => {
      cancelled = true;
    };
  }, [user, page, eventType, outcome, appliedUserId, weeklyReview]);

  function handleUserFilterSubmit(e) {
    e.preventDefault();
    setPage(1);
    setAppliedUserId(userIdInput.trim());
  }

  function handleResetFilters() {
    setEventType("all");
    setOutcome("all");
    setUserIdInput("");
    setAppliedUserId("");
    setWeeklyReview(false);
    setPage(1);
  }

  if (!authChecked) {
    return <p>Loading...</p>;
  }

  if (!user || user.role !== "admin") {
    return (
      <div className="card auth-panel">
        <h1>Access Denied</h1>
        <p className="error">
          Administrator privileges are required to view audit logs.
        </p>
        <p>
          <Link href="/dashboard">Back to dashboard</Link>
        </p>
      </div>
    );
  }

  return (
    <>
      <div className="card header-card">
        <div>
          <h1>🛡️ Security Audit Logs</h1>
          <small>
            Signed in as {user.name} <span className="badge">{user.role}</span>
          </small>
        </div>

        <div style={{ display: "flex", gap: "10px", flexWrap: "wrap" }}>
          <Link href="/admin/unlock" className="btn-link-secondary">
            Unlock Account
          </Link>
          <Link href="/dashboard" className="btn-link-secondary">
            Back to Dashboard
          </Link>
        </div>
      </div>

      <div className="card">
        <p style={{ marginBottom: "8px" }}>
          <strong>Weekly Security Review (LOG-08):</strong> Administrators must
          review failed login attempts, account lockouts, ticket deletions,
          unauthorised access attempts, and admin security actions at least once
          a week. Audit records are append-only and retained for at least 90
          days.
        </p>

        <div className="audit-filters">
          <div>
            <label className="field-label" htmlFor="filter-event-type">
              Event type
            </label>
            <select
              id="filter-event-type"
              value={eventType}
              onChange={(e) => {
                setEventType(e.target.value);
                setPage(1);
              }}
            >
              {EVENT_TYPE_OPTIONS.map((opt) => (
                <option key={opt.value} value={opt.value}>
                  {opt.label}
                </option>
              ))}
            </select>
          </div>

          <div>
            <label className="field-label" htmlFor="filter-outcome">
              Outcome
            </label>
            <select
              id="filter-outcome"
              value={outcome}
              onChange={(e) => {
                setOutcome(e.target.value);
                setPage(1);
              }}
            >
              <option value="all">All outcomes</option>
              <option value="success">Success</option>
              <option value="failure">Failure</option>
            </select>
          </div>

          <form onSubmit={handleUserFilterSubmit} className="audit-user-filter">
            <label className="field-label" htmlFor="filter-user-id">
              User ID (or &quot;anonymous&quot;)
            </label>
            <div style={{ display: "flex", gap: "8px", alignItems: "center" }}>
              <input
                id="filter-user-id"
                type="text"
                placeholder="24-char ObjectId or anonymous"
                value={userIdInput}
                onChange={(e) => setUserIdInput(e.target.value)}
                style={{ margin: 0 }}
              />
              <button type="submit">Apply</button>
            </div>
          </form>
        </div>

        <div
          style={{
            display: "flex",
            gap: "10px",
            alignItems: "center",
            flexWrap: "wrap",
            marginTop: "10px",
          }}
        >
          <button
            type="button"
            className={weeklyReview ? "" : "secondary-outline"}
            onClick={() => {
              setWeeklyReview((prev) => !prev);
              setEventType("all");
              setPage(1);
            }}
          >
            {weeklyReview
              ? "Showing Weekly Review Events ✓"
              : "Filter: Weekly Security Review"}
          </button>

          <button
            type="button"
            className="secondary-outline"
            onClick={handleResetFilters}
          >
            Reset Filters
          </button>
        </div>
      </div>

      <div className="card">
        {error && (
          <p className="error" role="alert">
            {error}
          </p>
        )}

        {loading ? (
          <p>Loading audit records...</p>
        ) : logs.length === 0 ? (
          <p style={{ color: "var(--muted)" }}>
            No audit records match the current filters.
          </p>
        ) : (
          <div className="audit-table-wrap">
            <table className="audit-table">
              <thead>
                <tr>
                  <th>Timestamp (UTC)</th>
                  <th>Event Type</th>
                  <th>User ID</th>
                  <th>Role</th>
                  <th>Source IP</th>
                  <th>Resource ID</th>
                  <th>Outcome</th>
                  <th>Details</th>
                </tr>
              </thead>
              <tbody>
                {logs.map((log) => (
                  <tr key={log._id}>
                    <td className="mono">{formatUtcTimestamp(log.timestamp)}</td>
                    <td>
                      <span className="badge">{log.eventType}</span>
                    </td>
                    <td className="mono">{log.userId || "—"}</td>
                    <td>{log.userRole || "—"}</td>
                    <td className="mono">{log.sourceIp || "—"}</td>
                    <td className="mono">{log.resourceId || "—"}</td>
                    <td>
                      <span
                        className={`outcome-badge ${
                          log.outcome === "success" ? "ok" : "fail"
                        }`}
                      >
                        {log.outcome}
                      </span>
                    </td>
                    <td>{formatDetails(log.details)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}

        {!loading && pagination.total > 0 && (
          <div className="audit-pagination">
            <small>
              Showing page {pagination.page} of {pagination.totalPages} (
              {pagination.total} total records)
            </small>
            <div style={{ display: "flex", gap: "8px" }}>
              <button
                type="button"
                className="secondary-outline"
                disabled={pagination.page <= 1}
                onClick={() => setPage((p) => Math.max(1, p - 1))}
              >
                Previous
              </button>
              <button
                type="button"
                className="secondary-outline"
                disabled={pagination.page >= pagination.totalPages}
                onClick={() =>
                  setPage((p) => Math.min(pagination.totalPages, p + 1))
                }
              >
                Next
              </button>
            </div>
          </div>
        )}
      </div>
    </>
  );
}
