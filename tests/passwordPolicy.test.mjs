import test from "node:test";
import assert from "node:assert/strict";
import { validatePassword } from "../src/lib/passwordPolicy.js";

const name = "Test User";
const email = "student@example.test";

test("Accept a valid password", () => {
  assert.equal(
    validatePassword("HarborTrail279", name, email),
    null
  );
});

test("Reject a password shorter than 10 characters", () => {
  assert.notEqual(
    validatePassword("Abc123", name, email),
    null
  );
});

test("Accept a password with exactly 10 characters", () => {
  assert.equal(
    validatePassword("Abcdefghi1", name, email),
    null
  );
});

test("Accept a password with exactly 64 characters", () => {
  const password = "A1" + "b".repeat(62);

  assert.equal(
    validatePassword(password, name, email),
    null
  );
});

test("Reject a password longer than 64 characters", () => {
  const password = "A1" + "b".repeat(63);

  assert.notEqual(
    validatePassword(password, name, email),
    null
  );
});

test("Reject a password without uppercase letters", () => {
  assert.notEqual(
    validatePassword("harbortrail123", name, email),
    null
  );
});

test("Reject a password without lowercase letters", () => {
  assert.notEqual(
    validatePassword("HARBORTRAIL123", name, email),
    null
  );
});

test("Reject a password without numbers", () => {
  assert.notEqual(
    validatePassword("HarborTrail", name, email),
    null
  );
});

test("Reject a commonly used password", () => {
  assert.notEqual(
    validatePassword("Password123", name, email),
    null
  );
});

test("Reject a password containing the user's name", () => {
  assert.notEqual(
    validatePassword("TestUser123", name, email),
    null
  );
});

test("Reject a password containing the email username", () => {
  assert.notEqual(
    validatePassword("Student12345", name, email),
    null
  );
});

test("Reject passwords exceeding bcrypt byte limits", () => {
  const password = "Aa1" + "😀".repeat(20);

  assert.notEqual(
    validatePassword(password, name, email),
    null
  );
});

test("Reject a missing password", () => {
  assert.notEqual(
    validatePassword(null, name, email),
    null
  );
});