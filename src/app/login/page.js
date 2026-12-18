"use client";

import { useState } from "react";
import { useRouter } from "next/navigation";
import Link from "next/link";

export default function Login() {
  const router = useRouter();

  const [form, setForm] = useState({
    email: "",
    password: "",
  });

  const [error, setError] = useState("");
  const [loading, setLoading] = useState(false);

  const [mfaRequired, setMfaRequired] = useState(false);
  const [enrollmentRequired, setEnrollmentRequired] = useState(false);
  const [enrollmentCode, setEnrollmentCode] = useState("");
  const [mfaCode, setMfaCode] = useState("");
  const [recoveryCode, setRecoveryCode] = useState("");
  const [useRecoveryCode, setUseRecoveryCode] = useState(false);

  async function handleSubmit(e) {
    e.preventDefault();
    setError("");
    setLoading(true);

    try {
      const payload = { ...form };

      if (enrollmentRequired) {
        payload.adminEnrollmentCode = enrollmentCode.trim();
      }

      if (mfaRequired) {
        if (useRecoveryCode) {
          payload.recoveryCode = recoveryCode.trim();
        } else {
          payload.mfaCode = mfaCode.trim();
        }
      }

      const res = await fetch("/api/auth/login", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
        },
        body: JSON.stringify(payload),
      });

      const data = await res.json();

      if (!res.ok) {
        setError(data.error || "Unable to log in.");
        return;
      }

      if (data.mfaSetupRequired === true) {
        setEnrollmentRequired(true);
        setMfaRequired(false);
        return;
      }

      if (data.enrollmentAuthorized === true) {
        setForm({ email: "", password: "" });
        setEnrollmentCode("");
        router.replace("/mfa/setup");
        return;
      }

      if (data.mfaRequired === true) {
        setEnrollmentRequired(false);
        setMfaRequired(true);
        return;
      }

      if (data.authenticated !== true) {
        setError("Authentication was not completed.");
        return;
      }

      setForm({ email: "", password: "" });
      setMfaCode("");
      setRecoveryCode("");

      router.push("/dashboard");

    } catch {
      setError("Unable to connect. Please try again.");
    } finally {
      setLoading(false);
    }
  }

  function resetLogin() {
    setMfaRequired(false);
    setEnrollmentRequired(false);
    setEnrollmentCode("");
    setUseRecoveryCode(false);
    setMfaCode("");
    setRecoveryCode("");
    setForm({ email: "", password: "" });
    setError("");
  }

  return (
    <div className="card">
      <h1>
        {enrollmentRequired ? "Administrator MFA Enrollment" :
          mfaRequired ? "Two-Factor Authentication" : "QuickDesk Login"}
      </h1>

      <form onSubmit={handleSubmit}>
        {!mfaRequired && !enrollmentRequired && (
          <>
            <input
              placeholder="Email"
              type="email"
              autoComplete="email"
              required
              maxLength={254}
              value={form.email}
              onChange={(e) =>
                setForm({
                  ...form,
                  email: e.target.value,
                })
              }
            />

            <input
              placeholder="Password"
              type="password"
              autoComplete="current-password"
              required
              value={form.password}
              onChange={(e) =>
                setForm({
                  ...form,
                  password: e.target.value,
                })
              }
            />
          </>
        )}

        {enrollmentRequired && (
          <>
            <p>Enter the one-time enrollment code supplied privately by your authorized project owner.</p>
            <input
              type="password"
              placeholder="Administrator enrollment code"
              aria-label="Administrator enrollment code"
              autoComplete="off"
              pattern="[a-fA-F0-9]{32}"
              maxLength={32}
              required
              value={enrollmentCode}
              onChange={(e) => setEnrollmentCode(e.target.value)}
            />
          </>
        )}

        {mfaRequired && (
          <>
            {!useRecoveryCode ? (
              <>
                <p>
                  Enter the six-digit code from your
                  authenticator app.
                </p>

                <input
                  placeholder="Authentication code"
                  type="text"
                  inputMode="numeric"
                  autoComplete="one-time-code"
                  pattern="[0-9]{6}"
                  maxLength={6}
                  required
                  value={mfaCode}
                  onChange={(e) =>
                    setMfaCode(e.target.value)
                  }
                />
              </>
            ) : (
              <>
                <p>Enter one of your recovery codes.</p>

                <input
                  placeholder="Recovery code"
                  type="text"
                  autoComplete="off"
                  maxLength={32}
                  pattern="[a-fA-F0-9]{32}"
                  required
                  value={recoveryCode}
                  onChange={(e) =>
                    setRecoveryCode(e.target.value)
                  }
                />
              </>
            )}

            <button
              type="button"
              disabled={loading}
              onClick={() => {
                setUseRecoveryCode(!useRecoveryCode);
                setMfaCode("");
                setRecoveryCode("");
                setError("");
              }}
            >
              {useRecoveryCode
                ? "Use authenticator code"
                : "Use recovery code"}
            </button>
          </>
        )}

        {error && <p className="error">{error}</p>}

        <button type="submit" disabled={loading}>
          {loading
            ? "Verifying..."
            : enrollmentRequired
              ? "Continue to MFA Setup"
              : mfaRequired
              ? "Verify and Login"
              : "Login"}
        </button>

        {(mfaRequired || enrollmentRequired) && (
          <button
            type="button"
            disabled={loading}
            onClick={resetLogin}
          >
            Back to Login
          </button>
        )}
      </form>

      {!mfaRequired && !enrollmentRequired && (
        <p>
          No account? <Link href="/register">Register</Link>
        </p>
      )}
    </div>
  );
}
