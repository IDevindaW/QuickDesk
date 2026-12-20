import test from "node:test";
import assert from "node:assert/strict";
import {
  validateLoginInput,
  validateRegisterInput,
  validateMfaSetupInput,
  validateMfaConfirmInput,
  validateCreateTicketInput,
  validateUpdateTicketInput,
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
