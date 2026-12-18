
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
    <div className="card">
      <h1>Register</h1>

      <form onSubmit={handleSubmit}>
        <input
          placeholder="Name"
          autoComplete="name"
          required
          value={form.name}
          onChange={(e) =>
            setForm({ ...form, name: e.target.value })
          }
        />

        <input
          placeholder="Email"
          type="email"
          autoComplete="email"
          required
          value={form.email}
          onChange={(e) =>
            setForm({ ...form, email: e.target.value })
          }
        />

        <input
          placeholder="Password"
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

        <small>
          Password must contain 10–64 characters,
          including uppercase letters, lowercase
          letters and numbers. Avoid common passwords
          and passwords containing your name or email.
        </small>

        {error && <p className="error">{error}</p>}

        {message && (
          <p role="status">{message}</p>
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
