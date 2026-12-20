
"use client";

import { useState } from "react";
import { useRouter } from "next/navigation";
import Link from "next/link";

export default function Register() {
  const router = useRouter();

  const [form, setForm] = useState({
    name: "",
    email: "",
    password: "",
  });

  const [error, setError] = useState("");
  const [message, setMessage] = useState("");
  const [loading, setLoading] = useState(false);

  async function handleSubmit(e) {
    e.preventDefault();
    setError("");
    setMessage("");
    setLoading(true);

    try {
      const res = await fetch("/api/auth/register", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(form),
      });

      const data = await res.json();

      if (!res.ok) {
        setError(data.error || "Registration failed.");
        return;
      }

      setMessage(data.message);
      setForm({ name: "", email: "", password: "" });

    } catch {
      setError("Unable to process registration. Please try again.");
    } finally {
      setLoading(false);
    }
  }

  return (
    <div className="card auth-panel">
      <h1>Register</h1>
      <p className="auth-intro">Create an account to submit and track IT support requests.</p>

      <form onSubmit={handleSubmit}>
        <label className="field-label" htmlFor="register-name">Name</label>
        <input
          id="register-name"
          autoComplete="name"
          required
          maxLength={100}
          value={form.name}
          onChange={(e) =>
            setForm({ ...form, name: e.target.value })
          }
        />

        <label className="field-label" htmlFor="register-email">Email address</label>
        <input
          id="register-email"
          type="email"
          autoComplete="email"
          required
          maxLength={254}
          value={form.email}
          onChange={(e) =>
            setForm({ ...form, email: e.target.value })
          }
        />

        <label className="field-label" htmlFor="register-password">Password</label>
        <input
          id="register-password"
          type="password"
          autoComplete="new-password"
          required
          minLength={10}
          maxLength={64}
          value={form.password}
          onChange={(e) =>
            setForm({ ...form, password: e.target.value })
          }
        />

        <small className="form-hint">
          Password must contain 10–64 characters,
          including uppercase letters, lowercase
          letters and numbers. Avoid common passwords
          and passwords containing your name or email.
        </small>

        {error && <p className="error" role="alert">{error}</p>}

        {message && (
          <p className="success" role="status">{message}</p>
        )}

        <button type="submit" disabled={loading}>
          {loading ? "Processing..." : "Create account"}
        </button>
      </form>

      {message && (
        <button onClick={() => router.push("/login")}>
          Continue to Login
        </button>
      )}

      <p>
        Already registered? <Link href="/login">Login</Link>
      </p>
    </div>
  );
}
