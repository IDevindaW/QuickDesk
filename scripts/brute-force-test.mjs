const BASE = process.env.BASE_URL || "http://localhost:3000";
const ORIGIN = process.env.APP_ORIGIN || BASE;
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

async function login(email, password) {
  const res = await fetch(`${BASE}/api/auth/login`, {
    method: "POST",
    headers: { "Content-Type": "application/json", Origin: ORIGIN },
    body: JSON.stringify({ email, password }),
  });
  let body = {};
  try { body = await res.json(); } catch {}
  return { status: res.status, retryAfter: res.headers.get("retry-after"), body };
}
function check(name, ok) {
  console.log(`${ok ? "PASS" : "FAIL"}  ${name}`);
  if (!ok) process.exitCode = 1;
}

// Test 1: lockout, using an email that has no account (BF-01, BF-04)
const email = `bf-${Date.now()}@test.com`;
const r = [];
for (let i = 0; i < 6; i++) r.push(await login(email, "WrongPass1"));
check("attempts 1-5 return 401 with the generic message",
  r.slice(0, 5).every((x) => x.status === 401 && x.body.error === "Invalid email or password."));
check("attempt 6 is refused with 429 and Retry-After",
  r[5].status === 429 && Number(r[5].retryAfter) > 0);

// Test 2: rate limit (BF-02). Wait for a fresh minute first.
const wait = 60000 - (Date.now() % 60000) + 1000;
console.log(`Waiting ${Math.round(wait / 1000)}s for a fresh rate-limit window...`);
await sleep(wait);
const flood = [];
for (let i = 0; i < 12; i++) flood.push(await login(`flood-${i}-${Date.now()}@test.com`, "x"));
check("first 10 requests are not rate limited", flood.slice(0, 10).every((x) => x.status !== 429));
check("requests 11 and 12 get 429 with Retry-After",
  flood.slice(10).every((x) => x.status === 429 && Number(x.retryAfter) > 0));