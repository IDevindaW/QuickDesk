import * as OTPAuth from "otpauth";
import QRCode from "qrcode";
import bcrypt from "bcryptjs";

import {
  randomBytes,
  createCipheriv,
  createDecipheriv,
} from "node:crypto";

// Get encryption key
function getEncryptionKey() {
  const key = process.env.MFA_ENCRYPTION_KEY;

  if (!key || !/^[a-fA-F0-9]{64}$/.test(key)) {
    throw new Error("Invalid MFA encryption key.");
  }

  return Buffer.from(key, "hex");
}

// Encrypt MFA secret
export function encryptSecret(secret) {
  const iv = randomBytes(12);

  const cipher = createCipheriv(
    "aes-256-gcm",
    getEncryptionKey(),
    iv
  );

  const encrypted = Buffer.concat([
    cipher.update(secret, "utf8"),
    cipher.final(),
  ]);

  const tag = cipher.getAuthTag();

  return [
    iv.toString("hex"),
    tag.toString("hex"),
    encrypted.toString("hex"),
  ].join(":");
}

// Decrypt MFA secret
export function decryptSecret(value) {
  const [iv, tag, encrypted] = value.split(":");

  const decipher = createDecipheriv(
    "aes-256-gcm",
    getEncryptionKey(),
    Buffer.from(iv, "hex")
  );

  decipher.setAuthTag(Buffer.from(tag, "hex"));

  return Buffer.concat([
    decipher.update(Buffer.from(encrypted, "hex")),
    decipher.final(),
  ]).toString("utf8");
}

// Create TOTP configuration
function createTOTP(secret, email) {
  return new OTPAuth.TOTP({
    issuer: "QuickDesk",
    label: email,
    algorithm: "SHA1",
    digits: 6,
    period: 30,
    secret: OTPAuth.Secret.fromBase32(secret),
  });
}

// Generate MFA secret
export function generateMFASecret() {
  return new OTPAuth.Secret({
    size: 20,
  }).base32;
}

// Generate QR code
export async function generateMFAQRCode(secret, email) {
  const totp = createTOTP(secret, email);

  return QRCode.toDataURL(totp.toString());
}

// Verify a six-digit TOTP code
// Returns the matching time step or null.
export function verifyMFACode(secret, email, code, timestamp = Date.now()) {
  if (
    typeof code !== "string" ||
    !/^\d{6}$/.test(code)
  ) {
    return null;
  }

  const totp = createTOTP(secret, email);

  const delta = totp.validate({
    token: code,
    window: 0,
    timestamp,
  });

  if (delta !== 0) {
    return null;
  }

  return Math.floor(timestamp / 30000);
}

// Generate recovery codes
export function generateRecoveryCodes(count = 8) {
  return Array.from(
    { length: count },
    () => randomBytes(16).toString("hex")
  );
}

// Hash recovery codes before storing
export async function hashRecoveryCodes(codes) {
  return Promise.all(
    codes.map((code) => bcrypt.hash(code, 12))
  );
}

