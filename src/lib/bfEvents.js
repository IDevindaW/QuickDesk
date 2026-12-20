// Temporary hook for security events (BF-08).
// When Member 5's audit log is merged, replace the body with a call to their log function.
// Never put passwords, codes or tokens in an event.
export function recordSecurityEvent(event) {
  console.warn(
    "[security-event]",
    JSON.stringify({ time: new Date().toISOString(), ...event })
  );
}