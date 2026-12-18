"use client";

import { useState } from "react";
import { useRouter } from "next/navigation";

export default function MFASetup() {
  const router = useRouter();

  const [password, setPassword] = useState("");
  const [qrCode, setQrCode] = useState("");
  const [code, setCode] = useState("");
  const [recoveryCodes, setRecoveryCodes] = useState([]);
  const [error, setError] = useState("");
  const [loading, setLoading] = useState(false);
  const [step, setStep] = useState(1);

  async function handleSetup(e) {
    e.preventDefault();
    setError("");
    setLoading(true);

    try {
      const res = await fetch("/api/auth/mfa/setup", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
        },
        body: JSON.stringify({ password }),
      });

      const data = await res.json();

      if (!res.ok) {
        setError(data.error || "Unable to start MFA setup.");
        return;
      }

      setQrCode(data.qrCode);
      setPassword("");
      setStep(2);

    } catch {
      setError("Something went wrong. Please try again.");
    } finally {
      setLoading(false);
    }
  }

  async function handleConfirm(e) {
    e.preventDefault();
    setError("");
    setLoading(true);

    try {
      const res = await fetch("/api/auth/mfa/confirm", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
        },
        body: JSON.stringify({ code }),
      });

      const data = await res.json();

      if (!res.ok) {
        setError(data.error || "Verification failed.");
        return;
      }

      setRecoveryCodes(data.recoveryCodes);
      setQrCode("");
      setCode("");
      setStep(3);

    } catch {
      setError("Something went wrong. Please try again.");
    } finally {
      setLoading(false);
    }
  }

  function downloadRecoveryCodes() {
    if (!recoveryCodes.length) return;
    const contents = [
      "QuickDesk MFA recovery codes",
      "Each code is valid for one login. Keep this file private.",
      "",
      ...recoveryCodes,
      "",
    ].join("\n");

    const url = URL.createObjectURL(new Blob([contents], { type: "text/plain;charset=utf-8" }));
    const anchor = document.createElement("a");
    anchor.href = url;
    anchor.download = "QuickDesk-Recovery-Codes.txt";
    document.body.appendChild(anchor);
    anchor.click();
    anchor.remove();
    window.setTimeout(() => URL.revokeObjectURL(url), 1000);
  }

  return (
    <div className="card">
      <h1>Set Up Multi-Factor Authentication</h1>

      {error && (
        <p className="error" role="alert">{error}</p>
      )}

      {step === 1 && (
        <form onSubmit={handleSetup}>
          <h3>Step 1: Confirm your password</h3>

          <p>
            Enter your current password to enable MFA.
          </p>

          <input
            type="password"
            placeholder="Current password"
            aria-label="Current password"
            autoComplete="current-password"
            value={password}
            onChange={(e) => setPassword(e.target.value)}
            required
          />

          <button type="submit" disabled={loading}>
            {loading ? "Please wait..." : "Generate QR Code"}
          </button>
        </form>
      )}

      {step === 2 && (
        <form onSubmit={handleConfirm}>
          <h3>Step 2: Scan the QR code</h3>

          <p>
            Open your authenticator app and scan this QR code.
          </p>

          <img
            src={qrCode}
            alt="MFA setup QR code"
            width={200}
            height={200}
          />

          <p>Enter the six-digit verification code.</p>

          <input
            type="text"
            placeholder="000000"
            aria-label="Six-digit verification code"
            inputMode="numeric"
            autoComplete="one-time-code"
            pattern="[0-9]{6}"
            maxLength={6}
            value={code}
            onChange={(e) => setCode(e.target.value)}
            required
          />

          <button type="submit" disabled={loading}>
            {loading ? "Verifying..." : "Verify and Enable MFA"}
          </button>

          <button
            type="button"
            disabled={loading}
            onClick={() => {
              setQrCode("");
              setCode("");
              setError("");
              setStep(1);
            }}
          >
            Restart Setup
          </button>
        </form>
      )}

      {step === 3 && (
        <div>
          <h3>MFA Enabled Successfully</h3>

          <p>
            Save these recovery codes in a secure location.
            Each code can only be used once.
          </p>

          <div
            style={{
              background: "#f3f4f6",
              color: "#111827",
              padding: "15px",
              borderRadius: "8px",
              fontFamily: "monospace",
            }}
          >
            {recoveryCodes.map((item, index) => (
              <p key={index}>{item}</p>
            ))}
          </div>

          <p>
            These recovery codes will not be displayed again.
            Download them and store the file privately. Do not commit it to Git.
          </p>

          <button type="button" onClick={downloadRecoveryCodes}>
            Download Recovery Codes
          </button>

          <p>After saving your codes, log in again with a fresh authenticator code.</p>

          <button type="button"
            onClick={() => {
              setRecoveryCodes([]);
              router.replace("/login");
            }}
          >
            I Have Saved My Recovery Codes — Go to Login
          </button>
        </div>
      )}
    </div>
  );
}
