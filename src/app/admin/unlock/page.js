"use client";
import { useState } from "react";
import Link from "next/link";

function getCsrfToken() {
  if (typeof document === "undefined") return "";
  const match = document.cookie.split("; ").find((row) => row.startsWith("csrf_token="));
  return match ? decodeURIComponent(match.split("=").slice(1).join("=")) : "";
}

export default function UnlockAccount() {
  const [email, setEmail] = useState("");
  const [message, setMessage] = useState("");
  const [error, setError] = useState("");

  async function handleSubmit(e) {
    e.preventDefault();
    setMessage("");
    setError("");
    const res = await fetch("/api/admin/unlock", {
      method: "POST",
      headers: { "Content-Type": "application/json", "X-CSRF-Token": getCsrfToken() },
      body: JSON.stringify({ email }),
    });
    const data = await res.json();
    if (!res.ok) return setError(data.error);
    setMessage(data.message);
  }

  return (
    <div className="card auth-panel">
      <h1>Unlock account</h1>
      <p className="auth-intro">Check the user&apos;s identity before unlocking.</p>
      <form onSubmit={handleSubmit}>
        <label className="field-label" htmlFor="unlock-email">User email</label>
        <input id="unlock-email" type="email" required value={email} onChange={(e) => setEmail(e.target.value)} />
        {error && <p className="error" role="alert">{error}</p>}
        {message && <p className="success" role="status">{message}</p>}
        <button type="submit">Unlock</button>
      </form>
      <p><Link href="/dashboard">Back to dashboard</Link></p>
    </div>
  );
}