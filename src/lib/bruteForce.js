import { connectDB } from "@/lib/db";
import LoginAttempt from "@/models/LoginAttempt";
import { recordSecurityEvent } from "@/lib/bfEvents";

// Configurable limits (the policy requires configurable limits)
const MAX_FAILURES = Number(process.env.BF_MAX_FAILURES) || 5;
const LOCK_MINUTES = Number(process.env.BF_LOCK_MINUTES) || 15;
const RATE_LIMIT = Number(process.env.BF_RATE_LIMIT) || 10; // requests per minute per IP
const WINDOW_MS = 60 * 1000;

// Make sure the database is connected and the TTL index exists
let indexesReady;
async function ready() {
  await connectDB();
  if (!indexesReady) indexesReady = LoginAttempt.createIndexes().catch(() => {});
  await indexesReady;
}

// Atomic "create or add one", so parallel requests cannot skip a count
async function bump(key, set, onInsert) {
  const update = { $inc: { count: 1 }, $setOnInsert: onInsert };
  if (set && Object.keys(set).length > 0) update.$set = set;
  const options = { upsert: true, returnDocument: "after" };
  try {
    return await LoginAttempt.findOneAndUpdate({ key }, update, options);
  } catch (e) {
    if (e.code === 11000) return LoginAttempt.findOneAndUpdate({ key }, update, options);
    throw e; // two requests created the record at the same moment: retry once
  }
}

export function getClientIp(request) {
  // On Vercel these headers are set by the platform, not by the client
  const real = request.headers.get("x-real-ip");
  if (real) return real.trim();
  const fwd = request.headers.get("x-forwarded-for");
  if (fwd) return fwd.split(",")[0].trim();
  return "local";
}

export function normaliseEmail(email) {
  return typeof email === "string" ? email.trim().toLowerCase() : null;
}

export function blockedResponse(retryAfter) {
  return Response.json(
    { error: "Too many attempts. Please try again later.", retryAfter },
    { status: 429, headers: { "Retry-After": String(retryAfter), "Cache-Control": "no-store" } }
  );
}

// 2.1 part 1: rate limit by IP, shared by login and register (BF-02)
export async function checkRateLimit(request) {
  await ready();
  const ip = getClientIp(request);
  const now = Date.now();
  const windowStart = Math.floor(now / WINDOW_MS) * WINDOW_MS; // current minute
  const doc = await bump(
    `ip:${ip}:auth:${windowStart}`,
    {},
    { kind: "ip", expiresAt: new Date(windowStart + 2 * WINDOW_MS) }
  );
  if (doc.count > RATE_LIMIT) {
    if (doc.count === RATE_LIMIT + 1) {
      // log once per window, not for every blocked request
      recordSecurityEvent({ type: "rate_limited", ip, outcome: "blocked", detail: `limit ${RATE_LIMIT}/min` });
    }
    return { blocked: true, retryAfter: Math.max(1, Math.ceil((windowStart + WINDOW_MS - now) / 1000)) };
  }
  return { blocked: false };
}

// 2.1 part 2: is this email locked? (BF-01, BF-06)
export async function checkLock(email) {
  await ready();
  const key = `email:${email}`;
  const doc = await LoginAttempt.findOne({ key });
  if (!doc) return { locked: false };
  if (doc.lockedUntil && doc.lockedUntil.getTime() > Date.now()) {
    return { locked: true, retryAfter: Math.ceil((doc.lockedUntil.getTime() - Date.now()) / 1000) };
  }
  if (doc.lockedUntil) await LoginAttempt.deleteOne({ key }); // lock ended: start fresh
  return { locked: false };
}

// 2.3: add one failure, and lock when the limit is reached (BF-01)
export async function recordFailure(email, ip) {
  await ready();
  const key = `email:${email}`;
  const doc = await bump(
    key,
    { expiresAt: new Date(Date.now() + LOCK_MINUTES * 60 * 1000) }, // failures older than this are forgotten
    { kind: "email" }
  );
  if (doc.count >= MAX_FAILURES && !doc.lockedUntil) {
    const lockedUntil = new Date(Date.now() + LOCK_MINUTES * 60 * 1000);
    await LoginAttempt.updateOne(
      { key, lockedUntil: null },
      { $set: { lockedUntil, expiresAt: new Date(lockedUntil.getTime() + 60 * 1000) } }
    );
    recordSecurityEvent({ type: "account_locked", email, ip, outcome: "locked", detail: `${LOCK_MINUTES} minutes` });
    return { locked: true };
  }
  return { locked: false };
}

// A full successful sign-in clears the counter (BF-05)
export async function resetFailures(email) {
  await ready();
  await LoginAttempt.deleteOne({ key: `email:${email}` });
}

// 2.4: administrator unlock (BF-07)
export async function unlockAccount(email) {
  await ready();
  const result = await LoginAttempt.deleteOne({ key: `email:${email}` });
  return result.deletedCount > 0;
}