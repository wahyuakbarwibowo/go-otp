# go-otp

Minimal email + password auth with OTP verification. Go, Gin, SQLite (pure-Go
driver, no cgo), single-file backend and a plain HTML/JS frontend.

## Run

```sh
make run
```

Opens on http://localhost:8080. The database file `otp.db` is created on first
run.

## Layout

| File            | Holds                                              |
| --------------- | -------------------------------------------------- |
| `main.go`       | Wiring: open the database, serve on `:8080`        |
| `db.go`         | Schema and user lookup                             |
| `otp.go`        | Issuing, redeeming, sessions, randomness           |
| `handlers.go`   | HTTP layer and validation                          |
| `index.html`    | Frontend, embedded into the binary                 |
| `Makefile`      | `run`, `build`, `test`, `check`, `fmt`, `clean`, `reset` |

## Flow

1. **Register** — email + password (min 8 chars). Creates the user and issues a
   6-digit OTP with purpose `register`.
2. **Login** — email + password. Issues an OTP with purpose `login`, or
   `register` if the account was never verified.
3. **Verify** — email + code. Consumes the code, marks the user verified and
   returns a session token.
4. **Me** — `Authorization: Bearer <token>` returns the signed-in email.

OTPs are 6 digits from `crypto/rand`, valid for 5 minutes, single-use, and there
is at most one live code per user and purpose — a new request replaces the old.

Emails are trimmed and lower-cased before validation and storage, so the same
account is reached however it is typed.

## Tests

```sh
make test    # or: make check, which also formats and vets
```

Covers the happy path end to end, replayed and superseded codes, duplicate
signup, bad credentials, and that an unknown email cannot be distinguished from
a known one.

## API

| Method | Path            | Body                             | Returns             |
| ------ | --------------- | -------------------------------- | ------------------- |
| POST   | `/api/register` | `email`, `password`              | `otp`               |
| POST   | `/api/login`    | `email`, `password`              | `otp`, `purpose`    |
| POST   | `/api/resend`   | `email`, `purpose`               | `otp`               |
| POST   | `/api/verify`   | `email`, `code`, `purpose`       | `token`             |
| GET    | `/api/me`       | — (`Authorization: Bearer`)      | `email`             |

```sh
OTP=$(curl -s -H 'Content-Type: application/json' \
  -d '{"email":"a@b.com","password":"password1"}' \
  localhost:8080/api/register | jq -r .otp)

curl -s -H 'Content-Type: application/json' \
  -d "{\"email\":\"a@b.com\",\"code\":\"$OTP\",\"purpose\":\"register\"}" \
  localhost:8080/api/verify
```

## Not included

The OTP is returned in the response body and written to the server log instead
of being emailed — replace `issueOTP` with a mailer for anything real. There is
also no rate limiting, no failed-attempt counter, and no session expiry or
logout. Add those before this faces the internet.
