import test from "node:test";
import assert from "node:assert/strict";
import * as OTPAuth from "otpauth";
import bcrypt from "bcryptjs";
import {
  verifyMFACode, encryptSecret, decryptSecret, generateRecoveryCodes,
  hashRecoveryCodes,
} from "../src/lib/mfa.js";

// Public fixed test secret, never an actual user's secret.
const secret = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";
const email = "mfa-test@example.test";
const totp = new OTPAuth.TOTP({
  issuer: "QuickDesk", label: email, algorithm: "SHA1",
  digits: 6, period: 30, secret: OTPAuth.Secret.fromBase32(secret),
});
const time = 1700000010000;

test("accepts a current TOTP and returns its time step", () => {
  assert.equal(verifyMFACode(secret, email, totp.generate({ timestamp: time }), time),
    Math.floor(time / 30000));
});

test("rejects an expired TOTP from the preceding step", () => {
  const old = totp.generate({ timestamp: time - 30000 });
  assert.notEqual(old, totp.generate({ timestamp: time }));
  assert.equal(verifyMFACode(secret, email, old, time), null);
});

test("rejects a future TOTP and malformed values", () => {
  const future = totp.generate({ timestamp: time + 30000 });
  assert.notEqual(future, totp.generate({ timestamp: time }));
  assert.equal(verifyMFACode(secret, email, future, time), null);
  for (const code of ["12345", "abcdef", "", null, 123456]) {
    assert.equal(verifyMFACode(secret, email, code, time), null);
  }
});

test("encrypts and decrypts an MFA seed", () => {
  const previous = process.env.MFA_ENCRYPTION_KEY;
  process.env.MFA_ENCRYPTION_KEY = "ab".repeat(32); // test only
  try {
    const encrypted = encryptSecret(secret);
    assert.notEqual(encrypted, secret);
    assert.equal(decryptSecret(encrypted), secret);
    assert.notEqual(encryptSecret(secret), encrypted);
  } finally {
    if (previous === undefined) delete process.env.MFA_ENCRYPTION_KEY;
    else process.env.MFA_ENCRYPTION_KEY = previous;
  }
});

test("generates eight distinct recovery codes and hashes them", async () => {
  const codes = generateRecoveryCodes();
  assert.equal(codes.length, 8);
  assert.equal(new Set(codes).size, 8);
  for (const code of codes) assert.match(code, /^[a-f0-9]{32}$/);
  const hashes = await hashRecoveryCodes(codes);
  assert.equal(hashes.length, 8);
  assert.equal(bcrypt.getRounds(hashes[0]), 12);
  assert.equal(await bcrypt.compare(codes[0], hashes[0]), true);
  assert.equal(await bcrypt.compare(codes[1], hashes[0]), false);
});
