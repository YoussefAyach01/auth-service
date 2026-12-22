# auth-service

A standalone JWT auth microservice: register/login, short-lived access tokens, and refresh-token rotation with reuse detection — built with an explicit OWASP checklist applied rather than assumed.

## Stack

- Node 22 + TypeScript (strict) + Fastify
- PostgreSQL (users + refresh tokens)
- `argon2id` password hashing (`@node-rs/argon2`)
- `jsonwebtoken` for short-lived access tokens
- Zod for request validation
- `@fastify/helmet` (security headers) + `@fastify/rate-limit` (login throttling)

## Run locally

```bash
cp .env.example .env
# edit .env: set JWT_ACCESS_SECRET to a long random string, e.g. `openssl rand -hex 32`
docker compose up --build
```

```bash
# register
curl -X POST localhost:3000/register -H 'content-type: application/json' \
  -d '{"email":"a@example.com","password":"correct horse battery staple"}'

# login (returns accessToken + refreshToken)
curl -X POST localhost:3000/login -H 'content-type: application/json' \
  -d '{"email":"a@example.com","password":"correct horse battery staple"}'

# access a protected route
curl localhost:3000/me -H 'authorization: Bearer <accessToken>'

# rotate: exchange a refresh token for a new access+refresh pair
curl -X POST localhost:3000/refresh -H 'content-type: application/json' \
  -d '{"refreshToken":"<refreshToken>"}'

# revoke a refresh token
curl -X POST localhost:3000/logout -H 'content-type: application/json' \
  -d '{"refreshToken":"<refreshToken>"}'
```

## Security decisions (the point of this project)

- **Password hashing**: argon2id, not bcrypt — the OWASP-recommended default for new projects, resistant to GPU cracking.
- **Refresh-token rotation with reuse detection**: every `/refresh` call revokes the token it was given and issues a new one. If an already-rotated token is presented again, someone else holds a copy, so **all of that user's refresh tokens are deleted** and they must log in again. Access tokens already issued stay valid until they expire (15 min by default). The trade-off: a client that refreshes the same token twice (two tabs at once, or a retry after a lost response) also counts as reuse and is signed out.
- **Refresh tokens stored hashed**: the database only ever holds a SHA-256 hash of the refresh token, never the token itself, so a DB leak doesn't hand out working credentials the way a plaintext-token leak would.
- **User enumeration resistance on login**: wrong-password and no-such-user return the identical `401 invalid email or password`, and the password verify call always runs (against a dummy hash if the user doesn't exist) so the two cases take about the same time.
- **Rate limiting**: `/login` is limited to `LOGIN_RATE_LIMIT_MAX` attempts per `LOGIN_RATE_LIMIT_WINDOW_MS` per IP (default 5/min) to slow down credential stuffing / brute force.
- **Security headers**: `@fastify/helmet` sets CSP, `X-Content-Type-Options`, `Referrer-Policy`, etc. on every response.
- **Access tokens are short-lived** (15 min default) and stateless; only refresh tokens are persisted and revocable, keeping most requests DB-free while still allowing revocation.
- **No stack traces leak**: the global error handler returns a generic `internal server error` for any 5xx, logging the real error server-side only.
- **Input validation**: every request body is parsed through a Zod schema before touching the database; all queries are parameterized (no string-built SQL).

## Tests

```bash
npm install
docker compose up -d postgres
npm run build && npm start &
SMOKE_BASE_URL=http://localhost:3000 npm test
```

The smoke test covers: register, duplicate-email rejection, wrong-password vs unknown-email returning identical errors, protected-route auth, refresh rotation, reuse of a rotated token ending every session, logout (without affecting other sessions), and parallel refreshes of one token. It logs in more often than the default rate limit allows, so start the server with `LOGIN_RATE_LIMIT_MAX=1000` when testing.

## Deploying

Target: the same VPS as `deploy-pipeline`, or Fly.io. Requires a real Postgres instance and a strong, unique `JWT_ACCESS_SECRET` set as a platform secret (never committed) — not done in this automated session since it needs a live target to deploy to.

## What this project intentionally does not do

- No email verification or password reset flow — registration is immediate, which is fine for a demo but not production-ready as-is.
- No per-device token families: detected reuse signs the user out on every device, not just the one whose token leaked.
- No OAuth/social login — email+password only, to keep the auth mechanics themselves the focus.
