import test from "node:test";
import assert from "node:assert/strict";
import mongoose from "mongoose";
import {
  validateLoginInput,
  validateRegisterInput,
  validateMfaSetupInput,
  validateMfaConfirmInput,
  validateCreateTicketInput,
  validateUpdateTicketInput,
  validateTicketId,
  validateTicketQuery,
  classifySafeError,
  isJsonContentType,
  hasUnsafeKeys,
  USER_NAME_MAX_LENGTH,
  EMAIL_MAX_LENGTH,
  TICKET_PRIORITIES,
  TICKET_CATEGORIES,
  TICKET_STATUSES,
  TICKET_TITLE_MAX_LENGTH,
  TICKET_DESCRIPTION_MAX_LENGTH,
} from "../src/lib/validation.js";

test("IV-01: validateLoginInput accepts valid credentials and rejects non-objects", () => {
  const ok = validateLoginInput({ email: "  User@Example.COM ", password: "Password123!" });
  assert.equal(ok.ok, true);
  assert.equal(ok.data.email, "user@example.com");

  assert.equal(validateLoginInput(null).ok, false);
  assert.equal(validateLoginInput([]).ok, false);
  assert.equal(validateLoginInput({ email: 123, password: "x" }).ok, false);
});

test("IV-01: validateRegisterInput enforces shared email, name, and R1 password policy", () => {
  const ok = validateRegisterInput({
    name: "  Jane Doe  ",
    email: "Jane@Example.COM",
    password: "HarborTrail279",
  });
  assert.equal(ok.ok, true);
  assert.equal(ok.data.name, "Jane Doe");
  assert.equal(ok.data.email, "jane@example.com");

  assert.equal(validateRegisterInput({ name: "   ", email: "a@b.com", password: "HarborTrail279" }).ok, false);
  assert.equal(validateRegisterInput({ name: "Jane", email: "bad", password: "HarborTrail279" }).ok, false);
  assert.equal(validateRegisterInput({ name: "Jane", email: "a@b..com", password: "HarborTrail279" }).ok, false);
  assert.equal(
    validateLoginInput({ email: "a@" + "b.".repeat(100), password: "HarborTrail279" }).ok,
    false
  );
  assert.equal(
    validateLoginInput({ email: "a@" + "b.".repeat(100) + "!", password: "HarborTrail279" }).ok,
    false
  );
});

test("IV-01: validateMfaSetupInput and validateMfaConfirmInput validate MFA payloads", () => {
  assert.equal(validateMfaSetupInput({ password: "HarborTrail279" }).ok, true);
  assert.equal(validateMfaSetupInput({ password: "" }).ok, false);

  assert.equal(validateMfaConfirmInput({ code: "123456" }).ok, true);
  assert.equal(validateMfaConfirmInput({ code: "12345" }).ok, false);
});

test("IV-01: validateCreateTicketInput and validateUpdateTicketInput validate ticket payloads", () => {
  const created = validateCreateTicketInput({
    title: "  Printer offline  ",
    description: "  Cannot print from floor 2  ",
  });
  assert.equal(created.ok, true);
  assert.equal(created.data.priority, "medium");
  assert.equal(created.data.category, "other");

  assert.equal(validateCreateTicketInput({ title: "   ", description: "desc" }).ok, false);
  assert.equal(validateUpdateTicketInput({ status: "in-progress" }).ok, true);
  assert.equal(validateUpdateTicketInput({ status: "invalid" }).ok, false);
});

test("IV-02: validateRegisterInput enforces max lengths and rejects control characters", () => {
  const maxName = "A".repeat(USER_NAME_MAX_LENGTH);
  assert.equal(
    validateRegisterInput({ name: maxName, email: "user@example.com", password: "HarborTrail279" }).ok,
    true
  );

  const tooLongName = "A".repeat(USER_NAME_MAX_LENGTH + 1);
  assert.equal(
    validateRegisterInput({ name: tooLongName, email: "user@example.com", password: "HarborTrail279" }).ok,
    false
  );

  const tooLongEmail = "a".repeat(EMAIL_MAX_LENGTH - 10) + "@example.com";
  assert.equal(tooLongEmail.length > EMAIL_MAX_LENGTH, true);
  assert.equal(
    validateRegisterInput({ name: "Valid User", email: tooLongEmail, password: "HarborTrail279" }).ok,
    false
  );

  assert.equal(
    validateRegisterInput({ name: "Bad\x00Name", email: "user@example.com", password: "HarborTrail279" }).ok,
    false
  );
  assert.equal(
    validateRegisterInput({ name: "Bad\nName", email: "user@example.com", password: "HarborTrail279" }).ok,
    false
  );
});

test("IV-02: validateLoginInput enforces MFA/enrollment field types, lengths, and control-char checks", () => {
  assert.equal(
    validateLoginInput({ email: "user@example.com", password: "HarborTrail279", mfaCode: { $ne: "" } }).ok,
    false
  );
  assert.equal(
    validateLoginInput({ email: "user@example.com", password: "HarborTrail279", recoveryCode: 123456 }).ok,
    false
  );
  assert.equal(
    validateLoginInput({ email: "user@example.com", password: "HarborTrail279", adminEnrollmentCode: "a".repeat(65) }).ok,
    false
  );
  assert.equal(
    validateLoginInput({ email: "user@example.com", password: "HarborTrail279", mfaCode: "123456" }).ok,
    true
  );
});

test("IV-02: ticket text fields reject disallowed control chars while allowing newlines in description", () => {
  assert.equal(
    validateCreateTicketInput({ title: "Bad\x00Title", description: "Valid desc" }).ok,
    false
  );
  assert.equal(
    validateCreateTicketInput({ title: "Line1\nLine2", description: "Valid desc" }).ok,
    false
  );
  assert.equal(
    validateCreateTicketInput({ title: "Valid Title", description: "Line 1\nLine 2\tDetails" }).ok,
    true
  );
  assert.equal(
    validateCreateTicketInput({ title: "Valid Title", description: "Bad\x00Desc" }).ok,
    false
  );
});

test("IV-02: isJsonContentType accepts application/json and rejects non-JSON Content-Type", () => {
  assert.equal(isJsonContentType("text/plain"), false);
  assert.equal(isJsonContentType(""), false);
  assert.equal(isJsonContentType(null), false);
  assert.equal(isJsonContentType("application/json"), true);
  assert.equal(isJsonContentType("application/json; charset=utf-8"), true);
});

test("IV-03: validateCreateTicketInput enforces 100-char title and 2000-char description limits", () => {
  const exactTitle = "A".repeat(TICKET_TITLE_MAX_LENGTH);
  const exactDesc = "B".repeat(TICKET_DESCRIPTION_MAX_LENGTH);
  const valid = validateCreateTicketInput({
    title: `  ${exactTitle}  `,
    description: `  ${exactDesc}  `,
  });
  assert.equal(valid.ok, true);
  assert.equal(valid.data.title.length, 100);
  assert.equal(valid.data.description.length, 2000);

  const overTitle = validateCreateTicketInput({
    title: "A".repeat(TICKET_TITLE_MAX_LENGTH + 1),
    description: "Valid description",
  });
  assert.equal(overTitle.ok, false);
  assert.equal(overTitle.status, 400);

  const overDesc = validateCreateTicketInput({
    title: "Valid title",
    description: "B".repeat(TICKET_DESCRIPTION_MAX_LENGTH + 1),
  });
  assert.equal(overDesc.ok, false);
  assert.equal(overDesc.status, 400);

  const huge = validateCreateTicketInput({
    title: "A".repeat(5000),
    description: "B".repeat(100000),
  });
  assert.equal(huge.ok, false);
  assert.equal(huge.status, 400);
});

test("IV-04: priority, category, and status accept only exact approved values and reject case variants/non-strings", () => {
  for (const priority of TICKET_PRIORITIES) {
    assert.equal(
      validateCreateTicketInput({ title: "Valid", description: "Valid desc", priority }).ok,
      true
    );
  }
  for (const category of TICKET_CATEGORIES) {
    assert.equal(
      validateCreateTicketInput({ title: "Valid", description: "Valid desc", category }).ok,
      true
    );
  }
  for (const status of TICKET_STATUSES) {
    assert.equal(validateUpdateTicketInput({ status }).ok, true);
  }

  for (const badPriority of ["urgent", "HIGH", "High", " low", null, 1, [], {}]) {
    const res = validateCreateTicketInput({
      title: "Valid",
      description: "Valid desc",
      priority: badPriority,
    });
    assert.equal(res.ok, false);
    assert.equal(res.status, 400);
  }

  for (const badCategory of ["billing", "Software", "OTHER", "other ", null, 2, [], {}]) {
    const res = validateCreateTicketInput({
      title: "Valid",
      description: "Valid desc",
      category: badCategory,
    });
    assert.equal(res.ok, false);
    assert.equal(res.status, 400);
  }

  for (const badStatus of ["pending", "CLOSED", "Open", "In-Progress", "open ", undefined, null, 0, [], {}]) {
    const res = validateUpdateTicketInput({ status: badStatus });
    assert.equal(res.ok, false);
    assert.equal(res.status, 400);
  }
});

test("IV-05: rejects NoSQL operator objects, unsafe keys, and ?status[$ne]=x query params", () => {
  const loginInjection = validateLoginInput({ email: { $ne: "" }, password: { $ne: "" } });
  assert.equal(loginInjection.ok, false);
  assert.equal(loginInjection.status, 400);

  const registerInjection = validateRegisterInput({
    name: { $gt: "" },
    email: { $ne: "" },
    password: "HarborTrail279",
  });
  assert.equal(registerInjection.ok, false);
  assert.equal(registerInjection.status, 400);

  const ticketInjection = validateCreateTicketInput({
    title: { $gt: "" },
    description: "Valid desc",
  });
  assert.equal(ticketInjection.ok, false);
  assert.equal(ticketInjection.status, 400);

  const protoPayload = JSON.parse('{"email":"a@b.com","password":"x","__proto__":{"role":"admin"}}');
  assert.equal(hasUnsafeKeys(protoPayload), true);
  assert.equal(validateLoginInput(protoPayload).ok, false);

  const queryOp = validateTicketQuery(new URLSearchParams("status[$ne]=x"));
  assert.equal(queryOp.ok, false);
  assert.equal(queryOp.status, 400);

  const dollarQuery = validateTicketQuery(new URLSearchParams("$where=1"));
  assert.equal(dollarQuery.ok, false);
  assert.equal(dollarQuery.status, 400);
});

test("IV-05: mongoose.trusted preserves legitimate MFA/rate-limit filters when sanitizeFilter is active", () => {
  const now = new Date();
  const filter = {
    mfaEnabled: mongoose.trusted({ $ne: true }),
    adminEnrollmentExpiresAt: mongoose.trusted({ $gt: now }),
    $or: [
      { mfaAttemptWindowUntil: null },
      { mfaAttemptWindowUntil: mongoose.trusted({ $lte: now }) },
    ],
  };
  mongoose.sanitizeFilter(filter);
  assert.equal(filter.mfaEnabled.$ne, true);
  assert.equal(filter.mfaEnabled.$eq, undefined);
  assert.equal(filter.adminEnrollmentExpiresAt.$gt, now);
  assert.equal(filter.adminEnrollmentExpiresAt.$eq, undefined);
  assert.equal(filter.$or[1].mfaAttemptWindowUntil.$lte, now);
  assert.equal(filter.$or[1].mfaAttemptWindowUntil.$eq, undefined);
});

test("IV-06: validateTicketId enforces strict 24-hex ObjectId format and rejects 12-char strings", () => {
  assert.equal(validateTicketId("6b07dd56182c62c7abc4259e").ok, true);
  assert.equal(validateTicketId("6B07DD56182C62C7ABC4259E").ok, true);

  for (const badId of [
    "abc",
    "abcdefghijkl",
    "6b07dd56182c62c7abc4259",
    "6b07dd56182c62c7abc4259ea",
    "zzzzzzzzzzzzzzzzzzzzzzzz",
    "6b07dd56182c62c7abc4259e ",
    "",
    null,
    undefined,
    123456,
    {},
  ]) {
    const res = validateTicketId(badId);
    assert.equal(res.ok, false);
    assert.equal(res.status, 400);
  }
});

test("IV-07: rejects unknown/extra fields in bodies and unexpected query parameters with 400", () => {
  const regExtra = validateRegisterInput({
    name: "Jane Doe",
    email: "jane@example.com",
    password: "HarborTrail279",
    role: "admin",
  });
  assert.equal(regExtra.ok, false);
  assert.equal(regExtra.status, 400);

  const loginExtra = validateLoginInput({
    email: "jane@example.com",
    password: "HarborTrail279",
    isAdmin: true,
  });
  assert.equal(loginExtra.ok, false);
  assert.equal(loginExtra.status, 400);

  const mfaSetupExtra = validateMfaSetupInput({
    password: "HarborTrail279",
    role: "admin",
  });
  assert.equal(mfaSetupExtra.ok, false);
  assert.equal(mfaSetupExtra.status, 400);

  const mfaConfirmExtra = validateMfaConfirmInput({
    code: "123456",
    bypass: true,
  });
  assert.equal(mfaConfirmExtra.ok, false);
  assert.equal(mfaConfirmExtra.status, 400);

  const ticketExtra = validateCreateTicketInput({
    title: "Printer offline",
    description: "Floor 2 printer unreachable",
    status: "closed",
    createdBy: "000000000000000000000000",
    createdByName: "SomeoneElse",
  });
  assert.equal(ticketExtra.ok, false);
  assert.equal(ticketExtra.status, 400);

  const patchExtra = validateUpdateTicketInput({
    status: "closed",
    title: "Tampered",
  });
  assert.equal(patchExtra.ok, false);
  assert.equal(patchExtra.status, 400);

  assert.equal(validateTicketQuery(new URLSearchParams("")).ok, true);
  const extraQuery = validateTicketQuery(new URLSearchParams("status=closed"));
  assert.equal(extraQuery.ok, false);
  assert.equal(extraQuery.status, 400);
});

test("IV-08: classifySafeError returns generic messages without leaking DB details, stack traces, or paths", () => {
  const valErr = Object.assign(new Error("Ticket validation failed: title: Path `title` is longer than 100"), {
    name: "ValidationError",
  });
  assert.deepEqual(classifySafeError(valErr), { status: 400, error: "Invalid request data." });

  const castErr = Object.assign(new Error("Cast to ObjectId failed at C:\\Pasindi\\projects\\QuickDesk\\src\\app\\api\\tickets\\[id]\\route.js"), {
    name: "CastError",
  });
  assert.deepEqual(classifySafeError(castErr), { status: 400, error: "Invalid request data." });

  const dbErr = new Error("MongoServerSelectionError: mongodb://user:secret@cluster0.mongodb.net at C:\\Pasindi\\projects\\QuickDesk\\src\\lib\\db.js:12");
  const safeDb = classifySafeError(dbErr);
  assert.equal(safeDb.status, 500);
  assert.equal(safeDb.error, "Unable to process request.");
  assert.equal(safeDb.error.includes("mongodb://"), false);
  assert.equal(safeDb.error.includes("Pasindi"), false);

  assert.deepEqual(classifySafeError(null), { status: 500, error: "Unable to process request." });
});
