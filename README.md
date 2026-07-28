# HealthTrack API (Lab 7)

Adds JWT authentication, bcrypt password hashing, role-based access control,
password reset, and logout/token blacklisting to the HealthTrack patient
records API.

## Setup

```bash
cd ~/healthtrack-api
uv init --no-readme .
uv add fastapi uvicorn "python-jose[cryptography]" "passlib[bcrypt]" python-multipart sqlmodel psycopg2-binary python-dotenv
uv add "bcrypt==4.0.1"   # passlib 1.7.4 is incompatible with bcrypt>=4.1
docker compose up -d
uv run uvicorn main:app --reload
```

Swagger UI: http://127.0.0.1:8000/docs

## Project structure

```
healthtrack-api/
├── main.py                # auth endpoints, protected routes, RBAC endpoints
├── auth.py                # hashing, JWT create/decode, dependencies
├── models/
│   ├── user.py             # User + auth/reset request models
│   ├── patient.py           # Patient linked to User (patient + doctor)
│   └── blacklist.py         # TokenBlacklist, PasswordResetToken
├── database/
│   └── session.py
├── docker-compose.yml
└── .env
```

## Endpoints

| Method | Path                    | Auth required        | Description                    |
|--------|-------------------------|-----------------------|---------------------------------|
| POST   | /register               | none                   | Create a user                   |
| POST   | /login                  | none                   | Get a JWT access token           |
| POST   | /logout                 | any user               | Blacklist the current token      |
| POST   | /forgot-password        | none                   | Request a reset token            |
| POST   | /reset-password         | none                   | Reset password using token       |
| GET    | /users/me               | any active user        | Current user's profile           |
| PUT    | /users/me               | any active user        | Update current user's profile    |
| GET    | /users                  | admin only             | List all users                   |
| POST   | /patients               | doctor/admin           | Create a patient record          |
| GET    | /patients               | doctor/admin           | List patients (own only if doctor)|
| GET    | /patients/{id}          | self, their doctor, admin | Get one patient record        |

## Written Answers

### Exercise 1 — Authentication logic

**1. Why is it important to store the JWT secret key in an environment variable instead of hardcoding it?**
If the secret is hardcoded, it ends up in git history the moment you commit —
anyone with repo access (or a leaked/public clone) can read it and forge valid
tokens for any user, including admins. Env vars keep the secret out of version
control, allow different secrets per environment, and let you rotate the
secret without a code deploy.

**2. What would happen if the JWT secret key is compromised?**
Anyone with the secret can mint a JWT with `{"sub": "admin1", "role": "admin"}`
and sign it correctly — the server can't distinguish a forged token from a
legitimately issued one, since JWT validation is purely "does the signature
match." They'd gain access as any user until the secret is rotated, which also
invalidates every existing valid token (logging everyone out).

**3. Why do we use HttpOnly cookies for storing JWT tokens?**
An `HttpOnly` cookie can't be read by JavaScript, which blocks the most common
token-theft vector: XSS. If a token is stored in `localStorage` or a
JS-readable cookie instead, a successful XSS injection can read and
exfiltrate it. The trade-off is you then need CSRF protection instead, since
cookies are sent automatically on every request to that domain.

### Exercise 2 — Password reset

**1. What security measures should be in place for password reset?**
Cryptographically random, unguessable tokens (`secrets.token_urlsafe(32)`,
not a predictable value like a user ID), single-use (`used` flag checked and
set), time-limited (1 hour), and the response should never reveal whether a
given email exists in the system — our endpoint returns the same generic
message either way to prevent email enumeration.

**2. How would you prevent abuse of the forgot-password endpoint?**
Rate-limit by IP and/or email (e.g. max 3 requests per hour) so an attacker
can't spam it to enumerate valid emails or flood a user's inbox. Returning
the same response regardless of whether the email exists also helps. In
production the token would be emailed rather than returned in the response —
we return it directly here only for testing/demo purposes.

**3. Why should reset tokens have an expiration time?**
A reset token is effectively a temporary password — without expiry, an old
email sitting in an inbox (or an intercepted link) would remain a valid
account takeover vector indefinitely. A short expiry (1 hour) limits the
window in which a leaked or intercepted token is useful.

### Exercise 3 — Role-based access control

**1. Why is it important to have role-based access control in a medical application?**
Patient data is highly sensitive. Different roles have legitimately different
access needs: a patient should see only their own records, a doctor only
their assigned patients, admins broader access for operations. Without RBAC,
any authenticated (or even unauthenticated) user could view any patient's
medical history — a serious privacy and compliance issue.

**2. How would you handle a scenario where a patient needs to be assigned to multiple doctors?**
The current `Patient` model has a single `doctor_id`, supporting only one
doctor. To support multiple, replace it with a many-to-many relationship — a
join table like `PatientDoctorAssignment` with `patient_id`, `doctor_id`, and
maybe `is_primary` — and update the authorization checks in `list_patients`/
`get_patient` to query that join table instead of a single FK comparison.

**3. What happens if a user's role is changed (e.g., from "patient" to "doctor")?**
Existing JWTs already issued with `"role": "patient"` embedded remain valid
until they expire (up to 30 minutes) — a role change doesn't take effect
until the user logs in again for a fresh token. It's also worth deciding
explicitly what happens to their existing `Patient` record (archive it?
reassign it?) rather than just flipping the `role` string and leaving stale
data behind.

### Exercise 4 — Logout and token blacklisting

**1. Why is token blacklisting necessary when JWTs are stateless?**
JWTs are self-validating by design — the server just checks the signature,
no lookup needed. That means a token is valid until it expires, with no
built-in way to revoke it early. If a user logs out or a token is stolen, you
need some server-side state to revoke it before natural expiry — that's what
the blacklist is for.

**2. What are the trade-offs of implementing token blacklisting?**
You give up JWT's main advantage — validating without a database round-trip —
because `get_current_user` now checks the blacklist on every request. At
scale you'd want this in a fast store like Redis rather than Postgres. Some
systems instead accept short-lived tokens (5–15 min) with refresh tokens to
reduce reliance on blacklisting altogether.

**3. How would you handle expired tokens in the blacklist?**
There's no point keeping a blacklist entry for a token that would already
fail signature/expiry validation (`decode_access_token` rejects expired
tokens via the `exp` claim) — so entries can be purged once their own
`expires_at` has passed. A scheduled cleanup job (`DELETE FROM
tokenblacklist WHERE expires_at < now()`) keeps the table from growing
unbounded, since every logout adds a row.

---

