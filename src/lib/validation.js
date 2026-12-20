import { validatePassword } from "./passwordPolicy.js";

const EMAIL_REGEX = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
const HEX_32_REGEX = /^[a-f0-9]{32}$/i;
const TOTP_CODE_REGEX = /^\d{6}$/;

export const TICKET_PRIORITIES = ["low", "medium", "high"];
export const TICKET_CATEGORIES = ["hardware", "software", "network", "account", "other"];
export const TICKET_STATUSES = ["open", "in-progress", "closed"];

const ALLOWED_PRIORITIES = new Set(TICKET_PRIORITIES);
const ALLOWED_CATEGORIES = new Set(TICKET_CATEGORIES);
const ALLOWED_STATUSES = new Set(TICKET_STATUSES);

export function isPlainObject(value) {
  if (!value || typeof value !== "object" || Array.isArray(value)) {
    return false;
  }
  const proto = Object.getPrototypeOf(value);
  return proto === Object.prototype || proto === null;
}

export function validateLoginInput(body) {
  if (!isPlainObject(body)) {
    return { ok: false, status: 400, error: "Invalid login details." };
  }

  const { email, password, mfaCode, recoveryCode, adminEnrollmentCode } = body;
  if (typeof email !== "string" || typeof password !== "string") {
    return { ok: false, status: 400, error: "Email and password are required." };
  }

  const cleanEmail = email.trim().toLowerCase();
  if (
    !cleanEmail ||
    cleanEmail.length > 254 ||
    !EMAIL_REGEX.test(cleanEmail) ||
    !password ||
    Buffer.byteLength(password, "utf8") > 72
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
  if (!isPlainObject(body)) {
    return { ok: false, status: 400, error: "Invalid registration details." };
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
  if (!cleanName || !EMAIL_REGEX.test(cleanEmail)) {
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
  if (!isPlainObject(body)) {
    return { ok: false, status: 400, error: "Invalid credentials." };
  }

  const { password } = body;
  if (
    typeof password !== "string" ||
    !password ||
    Buffer.byteLength(password, "utf8") > 72
  ) {
    return { ok: false, status: 400, error: "Invalid credentials." };
  }

  return { ok: true, data: { password } };
}

export function validateMfaConfirmInput(body) {
  if (!isPlainObject(body)) {
    return { ok: false, status: 400, error: "Enter a valid six-digit code." };
  }

  const { code } = body;
  if (typeof code !== "string" || !TOTP_CODE_REGEX.test(code)) {
    return { ok: false, status: 400, error: "Enter a valid six-digit code." };
  }

  return { ok: true, data: { code } };
}

export function validateCreateTicketInput(body) {
  if (!isPlainObject(body)) {
    return { ok: false, status: 400, error: "Invalid JSON payload" };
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

  const safePriority = priority === undefined ? "medium" : priority;
  const safeCategory = category === undefined ? "other" : category;
  if (!ALLOWED_PRIORITIES.has(safePriority) || !ALLOWED_CATEGORIES.has(safeCategory)) {
    return { ok: false, status: 400, error: "Invalid priority or category" };
  }

  return {
    ok: true,
    data: {
      title: title.trim(),
      description: description.trim(),
      priority: safePriority,
      category: safeCategory,
    },
  };
}

export function validateUpdateTicketInput(body) {
  if (!isPlainObject(body)) {
    return { ok: false, status: 400, error: "Invalid JSON payload" };
  }

  const { status } = body;
  if (typeof status !== "string" || !ALLOWED_STATUSES.has(status)) {
    return { ok: false, status: 400, error: "Invalid status value" };
  }

  return { ok: true, data: { status } };
}

export function validateTicketId(id, isMongooseId) {
  if (!id || (typeof isMongooseId === "function" && !isMongooseId(id))) {
    return { ok: false, status: 400, error: "Invalid ticket ID" };
  }
  return { ok: true, data: id };
}

export function validateTicketQuery(searchParams) {
  void searchParams;
  return { ok: true, data: {} };
}

export function isValidHex32(value) {
  return typeof value === "string" && HEX_32_REGEX.test(value);
}
