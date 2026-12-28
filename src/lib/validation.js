import { validatePassword } from "./passwordPolicy.js";
import {
  TICKET_PRIORITIES,
  TICKET_CATEGORIES,
  TICKET_STATUSES,
  TICKET_TITLE_MAX_LENGTH,
  TICKET_DESCRIPTION_MAX_LENGTH,
} from "./ticketConstants.js";

const EMAIL_REGEX = /^[^\s@]+@[a-z0-9-]+(?:\.[a-z0-9-]+)+$/i;
const OBJECT_ID_REGEX = /^[a-f0-9]{24}$/i;
const HEX_32_REGEX = /^[a-f0-9]{32}$/i;
const TOTP_CODE_REGEX = /^\d{6}$/;

export const USER_NAME_MAX_LENGTH = 100;
export const EMAIL_MAX_LENGTH = 254;
export const PASSWORD_MAX_BYTES = 72;
export const MFA_CODE_MAX_LENGTH = 16;
export const HEX_CODE_MAX_LENGTH = 64;

export {
  TICKET_PRIORITIES,
  TICKET_CATEGORIES,
  TICKET_STATUSES,
  TICKET_TITLE_MAX_LENGTH,
  TICKET_DESCRIPTION_MAX_LENGTH,
};

const ALLOWED_PRIORITIES = new Set(TICKET_PRIORITIES);
const ALLOWED_CATEGORIES = new Set(TICKET_CATEGORIES);
const ALLOWED_STATUSES = new Set(TICKET_STATUSES);

export function hasDisallowedControlChars(value, { allowNewlines = false } = {}) {
  if (typeof value !== "string") return true;
  if (allowNewlines) {
    return /[\x00-\x08\x0B\x0C\x0E-\x1F\x7F]/.test(value);
  }
  return /[\x00-\x1F\x7F]/.test(value);
}

export function isJsonContentType(contentType) {
  if (typeof contentType !== "string") return false;
  const mediaType = contentType.split(";")[0].trim().toLowerCase();
  return mediaType === "application/json";
}

export function isPlainObject(value) {
  if (!value || typeof value !== "object" || Array.isArray(value)) {
    return false;
  }
  const proto = Object.getPrototypeOf(value);
  return proto === Object.prototype || proto === null;
}

const UNSAFE_PROTO_KEYS = new Set(["__proto__", "constructor", "prototype"]);

const LOGIN_ALLOWED_KEYS = new Set([
  "email",
  "password",
  "mfaCode",
  "recoveryCode",
  "adminEnrollmentCode",
]);
const REGISTER_ALLOWED_KEYS = new Set(["name", "email", "password"]);
const MFA_SETUP_ALLOWED_KEYS = new Set(["password"]);
const MFA_CONFIRM_ALLOWED_KEYS = new Set(["code"]);
const CREATE_TICKET_ALLOWED_KEYS = new Set(["title", "description", "priority", "category"]);
const UPDATE_TICKET_ALLOWED_KEYS = new Set(["status"]);

export function hasUnexpectedKeys(obj, allowedKeys) {
  return Object.keys(obj).some((key) => !allowedKeys.has(key));
}

export function hasUnsafeKeys(value) {
  if (Array.isArray(value)) {
    return value.some((item) => hasUnsafeKeys(item));
  }
  if (!value || typeof value !== "object") {
    return false;
  }
  for (const key of Object.getOwnPropertyNames(value)) {
    if (key.startsWith("$") || key.includes(".") || UNSAFE_PROTO_KEYS.has(key)) {
      return true;
    }
    if (hasUnsafeKeys(value[key])) {
      return true;
    }
  }
  return false;
}

export function validateLoginInput(body) {
  if (!isPlainObject(body) || hasUnsafeKeys(body)) {
    return { ok: false, status: 400, error: "Invalid login details." };
  }
  if (hasUnexpectedKeys(body, LOGIN_ALLOWED_KEYS)) {
    return { ok: false, status: 400, error: "Unexpected field in request." };
  }

  const { email, password, mfaCode, recoveryCode, adminEnrollmentCode } = body;
  if (typeof email !== "string" || typeof password !== "string") {
    return { ok: false, status: 400, error: "Email and password are required." };
  }

  const cleanEmail = email.trim().toLowerCase();
  if (
    !cleanEmail ||
    cleanEmail.length > EMAIL_MAX_LENGTH ||
    hasDisallowedControlChars(cleanEmail) ||
    !EMAIL_REGEX.test(cleanEmail) ||
    !password ||
    Buffer.byteLength(password, "utf8") > PASSWORD_MAX_BYTES
  ) {
    return { ok: false, status: 400, error: "Invalid login details." };
  }

  if (
    mfaCode !== undefined &&
    (typeof mfaCode !== "string" ||
      mfaCode.length > MFA_CODE_MAX_LENGTH ||
      hasDisallowedControlChars(mfaCode))
  ) {
    return { ok: false, status: 400, error: "Invalid login details." };
  }

  if (
    recoveryCode !== undefined &&
    (typeof recoveryCode !== "string" ||
      recoveryCode.length > HEX_CODE_MAX_LENGTH ||
      hasDisallowedControlChars(recoveryCode))
  ) {
    return { ok: false, status: 400, error: "Invalid login details." };
  }

  if (
    adminEnrollmentCode !== undefined &&
    (typeof adminEnrollmentCode !== "string" ||
      adminEnrollmentCode.length > HEX_CODE_MAX_LENGTH ||
      hasDisallowedControlChars(adminEnrollmentCode))
  ) {
    return { ok: false, status: 400, error: "Invalid login details." };
  }

  return {
    ok: true,
    data: {
      email: cleanEmail,
      password,
      mfaCode,
      recoveryCode,
      adminEnrollmentCode,
    },
  };
}

export function validateRegisterInput(body) {
  if (!isPlainObject(body) || hasUnsafeKeys(body)) {
    return { ok: false, status: 400, error: "Invalid registration details." };
  }
  if (hasUnexpectedKeys(body, REGISTER_ALLOWED_KEYS)) {
    return { ok: false, status: 400, error: "Unexpected field in request." };
  }

  const { name, email, password } = body;
  if (
    typeof name !== "string" ||
    typeof email !== "string" ||
    typeof password !== "string"
  ) {
    return { ok: false, status: 400, error: "All fields are required." };
  }

  const cleanName = name.trim();
  const cleanEmail = email.trim().toLowerCase();
  if (
    !cleanName ||
    cleanName.length > USER_NAME_MAX_LENGTH ||
    hasDisallowedControlChars(cleanName) ||
    !cleanEmail ||
    cleanEmail.length > EMAIL_MAX_LENGTH ||
    hasDisallowedControlChars(cleanEmail) ||
    !EMAIL_REGEX.test(cleanEmail)
  ) {
    return { ok: false, status: 400, error: "Invalid registration details." };
  }

  const passwordError = validatePassword(password, cleanName, cleanEmail);
  if (passwordError) {
    return { ok: false, status: 400, error: passwordError };
  }

  return {
    ok: true,
    data: {
      name: cleanName,
      email: cleanEmail,
      password,
    },
  };
}

export function validateMfaSetupInput(body) {
  if (!isPlainObject(body) || hasUnsafeKeys(body)) {
    return { ok: false, status: 400, error: "Invalid credentials." };
  }
  if (hasUnexpectedKeys(body, MFA_SETUP_ALLOWED_KEYS)) {
    return { ok: false, status: 400, error: "Unexpected field in request." };
  }

  const { password } = body;
  if (
    typeof password !== "string" ||
    !password ||
    Buffer.byteLength(password, "utf8") > PASSWORD_MAX_BYTES
  ) {
    return { ok: false, status: 400, error: "Invalid credentials." };
  }

  return { ok: true, data: { password } };
}

export function validateMfaConfirmInput(body) {
  if (!isPlainObject(body) || hasUnsafeKeys(body)) {
    return { ok: false, status: 400, error: "Enter a valid six-digit code." };
  }
  if (hasUnexpectedKeys(body, MFA_CONFIRM_ALLOWED_KEYS)) {
    return { ok: false, status: 400, error: "Unexpected field in request." };
  }

  const { code } = body;
  if (typeof code !== "string" || !TOTP_CODE_REGEX.test(code)) {
    return { ok: false, status: 400, error: "Enter a valid six-digit code." };
  }

  return { ok: true, data: { code } };
}

export function validateCreateTicketInput(body) {
  if (!isPlainObject(body) || hasUnsafeKeys(body)) {
    return { ok: false, status: 400, error: "Invalid JSON payload" };
  }
  if (hasUnexpectedKeys(body, CREATE_TICKET_ALLOWED_KEYS)) {
    return { ok: false, status: 400, error: "Unexpected field in request" };
  }

  const { title, description, priority, category } = body;
  if (
    typeof title !== "string" ||
    typeof description !== "string" ||
    !title.trim() ||
    !description.trim()
  ) {
    return { ok: false, status: 400, error: "Title and description required" };
  }

  const cleanTitle = title.trim();
  const cleanDescription = description.trim();
  if (
    hasDisallowedControlChars(cleanTitle) ||
    hasDisallowedControlChars(cleanDescription, { allowNewlines: true })
  ) {
    return { ok: false, status: 400, error: "Title or description contains invalid characters" };
  }

  if (cleanTitle.length > TICKET_TITLE_MAX_LENGTH) {
    return {
      ok: false,
      status: 400,
      error: `Ticket title must not exceed ${TICKET_TITLE_MAX_LENGTH} characters`,
    };
  }

  if (cleanDescription.length > TICKET_DESCRIPTION_MAX_LENGTH) {
    return {
      ok: false,
      status: 400,
      error: `Ticket description must not exceed ${TICKET_DESCRIPTION_MAX_LENGTH} characters`,
    };
  }

  const safePriority = priority === undefined ? "medium" : priority;
  const safeCategory = category === undefined ? "other" : category;
  if (
    typeof safePriority !== "string" ||
    typeof safeCategory !== "string" ||
    !ALLOWED_PRIORITIES.has(safePriority) ||
    !ALLOWED_CATEGORIES.has(safeCategory)
  ) {
    return { ok: false, status: 400, error: "Invalid priority or category" };
  }

  return {
    ok: true,
    data: {
      title: cleanTitle,
      description: cleanDescription,
      priority: safePriority,
      category: safeCategory,
    },
  };
}

export function validateUpdateTicketInput(body) {
  if (!isPlainObject(body) || hasUnsafeKeys(body)) {
    return { ok: false, status: 400, error: "Invalid JSON payload" };
  }
  if (hasUnexpectedKeys(body, UPDATE_TICKET_ALLOWED_KEYS)) {
    return { ok: false, status: 400, error: "Unexpected field in request" };
  }

  const { status } = body;
  if (typeof status !== "string" || !ALLOWED_STATUSES.has(status)) {
    return { ok: false, status: 400, error: "Invalid status value" };
  }

  return { ok: true, data: { status } };
}

export function validateTicketId(id) {
  if (typeof id !== "string" || !OBJECT_ID_REGEX.test(id)) {
    return { ok: false, status: 400, error: "Invalid ticket ID" };
  }
  return { ok: true, data: id };
}

export function validateTicketQuery(searchParams) {
  if (!searchParams) {
    return { ok: true, data: {} };
  }
  const keys =
    typeof searchParams.keys === "function"
      ? Array.from(searchParams.keys())
      : Object.keys(searchParams);
  for (const key of keys) {
    if (
      key.includes("$") ||
      key.includes("[") ||
      key.includes("]") ||
      key.includes(".") ||
      UNSAFE_PROTO_KEYS.has(key)
    ) {
      return { ok: false, status: 400, error: "Invalid query parameters" };
    }
  }
  if (keys.length > 0) {
    return { ok: false, status: 400, error: "Unexpected query parameters" };
  }
  return { ok: true, data: {} };
}

export function isValidHex32(value) {
  return typeof value === "string" && HEX_32_REGEX.test(value);
}

export function classifySafeError(error) {
  const name = error && typeof error === "object" ? error.name : "";
  if (name === "ValidationError" || name === "CastError") {
    return { status: 400, error: "Invalid request data." };
  }
  return { status: 500, error: "Unable to process request." };
}
