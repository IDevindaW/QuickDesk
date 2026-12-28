const commonPasswords = new Set([
  "password",
  "password123",
  "password1234",
  "password12345",
  "admin12345",
  "administrator123",
  "qwerty12345",
  "qwerty123456",
  "welcome123",
  "welcome1234",
  "1234567890",
  "quickdesk123",
  "quickdesk1234",
  "letmein123",
  "iloveyou123",
  "abc1234567",
  "changeme123",
  "test123456",
  "user123456",
  "login12345",
]);
export function validatePassword(password, name = "", email = "") {
  if (typeof password !== "string") {
    return "Password is required.";
  }

  if (password.length < 10 || password.length > 64) {
    return "Password must contain 10 to 64 characters.";
  }

  if (Buffer.byteLength(password, "utf8") > 72) {
    return "Password exceeds the supported byte length.";
  }

  if (!/[A-Z]/.test(password)) {
    return "Password must contain an uppercase letter.";
  }

  if (!/[a-z]/.test(password)) {
    return "Password must contain a lowercase letter.";
  }

  if (!/[0-9]/.test(password)) {
    return "Password must contain a number.";
  }

  const lowerPassword = password.toLowerCase();

  if (commonPasswords.has(lowerPassword)) {
    return "Please choose a less common password.";
  }

  const normalizedName = name.trim().toLowerCase();
  const normalizedEmail = email.trim().toLowerCase();
  const emailUsername = normalizedEmail.split("@")[0];

  const nameParts = normalizedName
  .split(/\s+/)
  .filter(part => part.length >= 3);

  if (
    nameParts.some(part => lowerPassword.includes(part)) ||
    (normalizedEmail && lowerPassword.includes(normalizedEmail)) ||
    (emailUsername && lowerPassword.includes(emailUsername))
  ) {
    return "Password must not contain your name or email.";
  }

  return null;
}
