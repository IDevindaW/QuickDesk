# R3: Input Validation & Sanitisation — Policy Audit & Fix Tracker

**Policy Section:** 4.3 Input Validation and Sanitisation Policy  
**Control:** R3 (Control 3)  
**Accountable Owner:** Athukorala S.A.A.P.A (`225010R`)  
**Branch:** `feature/R3-input-validation` (branched from `development` @ `991057b`)  
**Scope:** All QuickDesk API routes (`src/app/api/auth/*`, `src/app/api/tickets/*`), Mongoose schemas (`User.js`, `Ticket.js`), DB config (`db.js`), and client-side form constraints (`dashboard/page.js`).

---

## Progress Tracker

| Policy | Summary | Status | Target Files |
| :--- | :--- | :---: | :--- |
| **IV-01** | Shared server-side validation module applied across all API routes | `[x] Done` | `src/lib/validation.js`, `src/lib/requestProtection.js`, all routes |
| **IV-02** | Defined type, format, allowed values & max length on every input field | `[x] Done` | `src/lib/validation.js`, `auth/*`, `User.js`, `register/page.js` |
| **IV-03** | Ticket `title` ≤ 100 chars, `description` ≤ 2,000 chars | `[x] Done` | `src/lib/validation.js`, `Ticket.js`, `dashboard/page.js` |
| **IV-04** | Centralize and enforce approved enum lists (`priority`, `category`, `status`) | `[x] Done` | `src/lib/ticketConstants.js`, `src/lib/validation.js`, `Ticket.js`, `dashboard/page.js` |
| **IV-05** | Reject DB query operators (`$*`) and unexpected structured objects | `[x] Done` | `src/lib/db.js`, `src/lib/validation.js`, `auth.js`, `mfaAttempts.js`, `login`, `mfa/*` |
| **IV-06** | Strict 24-hex `ObjectId` format validation before DB queries | `[x] Done` | `src/lib/validation.js`, `tickets/[id]/route.js` |
| **IV-07** | Reject or strip unknown/extra fields in body and query params | `[x] Done` | `src/lib/validation.js`, `tickets/[id]/route.js` |
| **IV-08** | Safe, generic error responses (`try/catch`) with no internal detail leaks | `[x] Done` | `src/lib/validation.js`, `requestProtection.js`, `tickets/*`, `me`, `logout` |
| **Tests** | Unit tests covering valid/invalid inputs, sizes, enums, IDs, operators & extra fields | `[x] Done` | `tests/validation.test.mjs`, `package.json` |

---

## Before / After Summary Table (For Report)

| Rule | Finding (Before) | Fix Implemented (After) | Test Result |
| :--- | :--- | :--- | :--- |
| **IV-01** | Validation was duplicated inline across individual routes; auth routes did not reuse `parseJsonBody` / `requestProtection.js`, and `GET /api/tickets` did not call a query validator. | Created shared plain-JS `src/lib/validation.js` (`validateLoginInput`, `validateRegisterInput`, `validateMfaSetupInput`, `validateMfaConfirmInput`, `validateCreateTicketInput`, `validateUpdateTicketInput`, `validateTicketId`, `validateTicketQuery`), extracted `requireJsonContentType` in `src/lib/requestProtection.js`, and wired all auth/ticket routes through `parseJsonBody` + `validation.js`. | `npm test` passed (22/22: 18 existing R1 tests + 4 new IV-01 tests). |
| **IV-02** | `register/route.js` had no `maxlength` on `name` or `254`-char limit on `email`; `User.js` lacked `trim` and `maxlength`; auth routes did not enforce `Content-Type: application/json`; optional MFA fields on `login` lacked upfront type/length checks; control chars were unfiltered. | Enforced `requireJsonContentType` (`415`) on `login`, `register`, `mfa/setup`, and `mfa/confirm`; added `name` (1–100), `email` (≤ 254, non-backtracking regex), control-char checks, and upfront type/length checks for `mfaCode`/`recoveryCode`/`adminEnrollmentCode` in `src/lib/validation.js`; added `trim` + `maxlength` to `User.js` and `maxLength` to `register/page.js`. | `npm test` passed (33/33); `npm run lint` passed (0 errors); SonarQube `S8786` resolved (`0` new violations). |
| **IV-03** | `POST /api/tickets` and `Ticket.js` had no max-length limits (5,000-char titles and 100,000-char descriptions were stored with `201`); `dashboard/page.js` had no `maxLength` hints. | Enforced `TICKET_TITLE_MAX_LENGTH` (`100`) and `TICKET_DESCRIPTION_MAX_LENGTH` (`2,000`) after trim in `src/lib/validation.js` (`400` on violation); added `trim`/`minlength`/`maxlength` in `Ticket.js` and `maxLength`/`required` in `dashboard/page.js`. | `npm test` passed (27/27); `npm run lint` passed (0 errors). |
| **IV-04** | Allowed `priority`, `category`, and `status` lists were duplicated across `Ticket.js`, routes, and `dashboard/page.js`; `validateCreateTicketInput` lacked explicit string checks before `Set.has` and lacked case-variant/status-update tests. | Extracted client/server-safe `src/lib/ticketConstants.js` (`TICKET_PRIORITIES`, `TICKET_CATEGORIES`, `TICKET_STATUSES`, length constants) imported without circular dependencies by `validation.js`, `Ticket.js`, and `dashboard/page.js`; enforced strict exact-case string checks on create and `PATCH` status updates. | `npm test` passed (28/28); `npm run lint` passed (0 errors); `npm run build` passed. |
| **IV-05** | `db.js` lacked `sanitizeFilter: true`; `validation.js` did not recursively reject `$`/prototype keys; `GET /api/tickets?status[$ne]=x` passed (`200`); 5 auth/MFA files had legitimate `$ne`/`$gt`/`$lt`/`$lte` filters that `sanitizeFilter` would rewrite unless marked trusted. | Marked legitimate `$` filters with `mongoose.trusted(...)` across `login`, `mfa/setup`, `mfa/confirm`, `auth.js`, and `mfaAttempts.js`, enabled `mongoose.set("sanitizeFilter", true)` in `db.js`, added `hasUnsafeKeys` and operator query-param rejection (`400`) in `validation.js`. | `npm test` passed (30/30); `npm run lint` passed (0 errors); `npm run build` passed. |
| **IV-06** | `tickets/[id]/route.js` used `mongoose.isValidObjectId(id)`, which accepts any 12-character non-hex string (e.g., `"abcdefghijkl"`). | Replaced with strict `typeof id === "string" && /^[a-f0-9]{24}$/i.test(id)` in `validateTicketId` (`400` on mismatch) and removed the `mongoose.isValidObjectId` fallback in `tickets/[id]/route.js`. | `npm test` passed (31/31); `npm run lint` passed (0 errors); `npm run build` passed. |
| **IV-07** | Extra unknown body keys (e.g., `"role": "admin"`, `"status": "closed"`) and unexpected query params (e.g., `?status=closed`) were silently ignored instead of explicitly rejected. | Added strict allow-listed key checks (`hasUnexpectedKeys`) across all 6 body validators and rejected unexpected query parameters in `validateTicketQuery` (`400 Bad Request`). Verified all frontend pages send only allowed keys. | `npm test` passed (32/32); `npm run lint` passed (0 errors); `npm run build` passed. |
| **IV-08** | `GET/POST /api/tickets`, `GET/PATCH/DELETE /api/tickets/[id]`, `GET /api/auth/me`, and `POST /api/auth/logout` lacked `try/catch` error boundaries, allowing DB/Mongoose errors to propagate unhandled. | Added `classifySafeError` (`src/lib/validation.js`) and `safeErrorResponse` (`src/lib/requestProtection.js`) mapping `ValidationError`/`CastError` to generic `400` and unexpected failures to generic `500` without leaking DB details, stack traces, or paths; wrapped all remaining routes in `try/catch`. | `npm test` passed (33/33); `npm run lint` passed (0 errors); `npm run build` passed. |

---

## Detailed Audit: Issues Found & Proposed Fixes

### IV-01 — Shared Server-Side Validation
> *Policy:* All data received from users and external systems must be treated as untrusted and validated on the server before being processed, queried or stored. *(Enforcement: Implement a shared server-side validation module and apply it across all relevant API routes.)*

- **Current Issues Found:**
  - Validation logic is scattered inline across `src/app/api/auth/login/route.js`, `register/route.js`, `mfa/setup/route.js`, `mfa/confirm/route.js`, `tickets/route.js`, and `tickets/[id]/route.js`.
  - No shared validation module exists.
  - Auth routes (`login`, `register`, `mfa/setup`, `mfa/confirm`) do not use `parseJsonBody` or `Content-Type` checks from `src/lib/requestProtection.js`.
  - `GET /api/tickets` ignores query parameters instead of validating them through a shared rule.
- **Proposed Fix:**
  - Create a shared server-side validation module (`src/lib/validation.js`) exporting schema validators, sanitization helpers, and query/ID validators.
  - Route every API endpoint's request body, query parameters, and path parameters through `src/lib/validation.js` before any DB query or business logic runs.

---

### IV-02 — Data Type, Format, Allowed Values & Max Length on Every Field
> *Policy:* Every input field must have a defined data type, format, allowed values and maximum length. Inputs that do not meet the defined requirements must be rejected.

- **Current Issues Found:**
  - `POST /api/auth/register` (`src/app/api/auth/register/route.js` L29–L66):
    - No `maxlength` check on `name` (arbitrarily large strings accepted).
    - No `<= 254` length check on `email` (present in `login/route.js` L44, missing in `register/route.js`).
    - No `Content-Type: application/json` enforcement.
  - `UserSchema` (`src/models/User.js` L5–L18):
    - `name` and `email` have no `maxlength`; `email` lacks `trim: true`.
  - `POST /api/auth/login` (`src/app/api/auth/login/route.js` L31–L49):
    - No `Content-Type: application/json` check.
    - Optional fields (`mfaCode`, `recoveryCode`, `adminEnrollmentCode`) are only validated conditionally later in the handler rather than upfront.
  - `POST /api/auth/mfa/setup` & `POST /api/auth/mfa/confirm`:
    - No `Content-Type: application/json` check; `mfa/setup/route.js` L20 does not reject array bodies explicitly before reading `body?.password`.
  - Text fields (`name`, `title`, `description`) do not reject NUL bytes (`\x00`) or unsafe control characters.
- **Proposed Fix:**
  - Enforce `Content-Type: application/json` on all JSON `POST`/`PATCH` routes (`415` on mismatch).
  - Define strict type, format, trim, control-character, and length constraints in `src/lib/validation.js`:
    - `name`: string, trimmed, 1–100 chars, no NUL/control chars.
    - `email`: string, trimmed & lowercased, valid email format, ≤ 254 chars.
    - `password`: string, 10–64 chars + `passwordPolicy` on register; 1–72 UTF-8 bytes on login/MFA setup.
    - `mfaCode`: string matching `/^\d{6}$/`.
    - `recoveryCode` / `adminEnrollmentCode`: string matching `/^[a-f0-9]{32}$/i`.
  - Add `trim: true` and `maxlength` to `name` (`100`) and `email` (`254`) in `src/models/User.js`.

---

### IV-03 — Ticket Length Limits (`title` ≤ 100, `description` ≤ 2,000)
> *Policy:* Ticket titles must not exceed 100 characters, and ticket descriptions must not exceed 2,000 characters.

- **Current Issues Found:**
  - `POST /api/tickets` (`src/app/api/tickets/route.js` L35–L42) only checks `!title.trim() || !description.trim()` with no upper bound.
  - `TicketSchema` (`src/models/Ticket.js` L5–L6, L15) has no `maxlength` or `trim` on `title`, `description`, or `createdByName`.
  - `src/app/dashboard/page.js` (L229–L249) has no `maxLength` attributes on the title/description form inputs.
- **Proposed Fix:**
  - Enforce `title` (trimmed, 1–100 chars) and `description` (trimmed, 1–2,000 chars) in `src/lib/validation.js`, returning `400 Bad Request` when exceeded.
  - Add `trim: true, minlength: 1, maxlength: 100` on `title`, `trim: true, minlength: 1, maxlength: 2000` on `description`, and `maxlength: 100` on `createdByName` in `src/models/Ticket.js`.
  - Add matching `maxLength={100}` / `maxLength={2000}` attributes in `src/app/dashboard/page.js` for immediate UI feedback.

---

### IV-04 — Approved Lists for `priority`, `category` & `status`
> *Policy:* Fields with predefined values, including priority, category and status, must accept only values from their approved lists.

- **Current Issues Found:**
  - `tickets/route.js` (L10–L11, L44–L49) and `tickets/[id]/route.js` (L12, L68–L71) already validate `priority`, `category`, and `status` and pass `runValidators: true` on `PATCH`.
  - However, the enum lists are duplicated across `Ticket.js`, `tickets/route.js`, `tickets/[id]/route.js`, and `dashboard/page.js` rather than coming from one central validation source.
- **Proposed Fix:**
  - Export `TICKET_PRIORITIES`, `TICKET_CATEGORIES`, and `TICKET_STATUSES` from `src/lib/validation.js` and reuse them across routes and `Ticket.js`.
  - Add unit tests confirming valid, invalid, null, wrong-type, and wrong-case values behave as required.

---

### IV-05 — Reject Query Operators & Unexpected Structured Objects
> *Policy:* Database query operators and unexpected structured objects must be rejected when plain text values are expected. User input must not be directly interpreted as database query instructions.

- **Current Issues Found:**
  - `src/lib/db.js` does **not** enable `mongoose.set("sanitizeFilter", true)` as defense-in-depth.
  - No shared helper checks parsed JSON/query inputs for `$`-prefixed operator keys, dotted keys, or prototype-pollution keys (`__proto__`, `constructor`, `prototype`).
  - `login/route.js` does not reject structured objects on optional fields (`mfaCode`, `recoveryCode`, `adminEnrollmentCode`) when the user does not have MFA enabled.
  - `GET /api/tickets` ignores query parameters like `?status[$ne]=x` instead of rejecting operator/unexpected query syntax.
- **Proposed Fix:**
  - Enable `mongoose.set("sanitizeFilter", true)` in `src/lib/db.js`.
  - Reject any non-string object/array where a plain text field is expected, reject keys starting with `$` or matching `__proto__`/`constructor`/`prototype` anywhere in incoming JSON or query keys, and reject invalid/operator query parameters with `400 Bad Request`.

---

### IV-06 — Identifier Format Validation
> *Policy:* Identifiers received through requests must be validated against the required format before they are used in database queries.

- **Current Issues Found:**
  - `src/app/api/tickets/[id]/route.js` (L14–L19) validates `id` with `mongoose.isValidObjectId(id)`.
  - In Mongoose, `mongoose.isValidObjectId("abcdefghijkl")` returns **`true` for any arbitrary 12-character string** (not just 24-hex ObjectIds), allowing non-hex 12-character strings past the check.
- **Proposed Fix:**
  - Implement a strict `isValidObjectId(id)` check in `src/lib/validation.js` requiring `typeof id === "string" && /^[a-f0-9]{24}$/i.test(id)` (plus `mongoose.isValidObjectId(id)`), and return `400 Bad Request` for invalid IDs on `GET`, `PATCH`, and `DELETE` `/api/tickets/[id]`.

---

### IV-07 — Unknown / Extra Fields Rejected or Ignored
> *Policy:* Fields that are not defined in the approved validation schema must be rejected or ignored and must never be saved to the database.

- **Current Issues Found:**
  - Routes currently avoid saving extra fields via destructuring (`register`, `tickets`, `tickets/[id]`), **but** there is no consistent schema-level check across all endpoints (`login`, `register`, `mfa/setup`, `mfa/confirm`, `tickets`, `tickets/[id]`) or query strings (`GET /api/tickets`).
- **Proposed Fix:**
  - Enforce strict allow-listed field schemas in `src/lib/validation.js` across every route body and query string (rejecting unknown keys with `400 Bad Request` or stripping them — confirm preference before implementing).

---

### IV-08 — Safe, Generic Error Responses
> *Policy:* Error responses must provide safe and generic messages without exposing stack traces, database error details, internal file paths or other sensitive implementation information.

- **Current Issues Found:**
  - `login/route.js`, `register/route.js`, `mfa/setup/route.js`, and `mfa/confirm/route.js` already wrap handlers in `try/catch`.
  - The following handlers have **no `try/catch`**, so any DB outage or Mongoose exception propagates as an unhandled `500`:
    - `GET /api/tickets` (`src/app/api/tickets/route.js` L13–L21)
    - `POST /api/tickets` (`src/app/api/tickets/route.js` L23–L62)
    - `GET`, `PATCH`, `DELETE /api/tickets/[id]` (`src/app/api/tickets/[id]/route.js` L21–L104)
    - `GET /api/auth/me` (`src/app/api/auth/me/route.js` L3–L13 — `requireAuth` calls `connectDB()` & `User.findById`)
    - `POST /api/auth/logout` (`src/app/api/auth/logout/route.js` L8–L18)
- **Proposed Fix:**
  - Wrap all remaining route handlers in `try/catch` blocks returning safe generic JSON messages (`{ error: "Unable to process request." }`, status `500`) without leaking DB messages, stack traces, or internal file paths.

---

## Verification Plan (After Fixes)
1. Add comprehensive unit tests in `tests/validation.test.mjs` and register in `package.json` `"test"` script (`node --test`).
2. Run `npm test` and `npm run lint`.
3. Re-test endpoints locally (`http://localhost:3000`) and re-run SonarQube (`sonar-scanner-npm`) to verify fixes and generate "after" evidence for the IS 4660 report.
