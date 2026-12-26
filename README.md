# SecurePass Intelligence

SecurePass Intelligence is an educational password security application built with Streamlit and FastAPI. It assesses password strength, explains common patterns, optionally checks the Have I Been Pwned (HIBP) Pwned Passwords corpus, and generates passwords and passphrases.

This project is a portfolio demonstration, not an authentication service or a guarantee that a password is safe. Do not enter a password that you cannot rotate or that protects a high-value account. The hosted demo sends the submitted password over HTTPS to its configured analysis backend for in-memory assessment.

## Features

- Password strength score and crack-time estimate from zxcvbn.
- Local common-password and predictable-pattern checks.
- Character-pool entropy estimate with clear limitations.
- Optional HIBP range lookup using the five-character SHA-1 prefix method.
- Optional AI explanation of an allowlisted assessment summary. The password and full hash are not sent to the AI provider.
- Cryptographically secure random passwords and passphrases using Python `secrets`.
- Optional account registration/login and password-change history.
- Aggregate CSV analytics, educational simulations, and NIST/OWASP guidance.
- Password-free assessment reports.

## Architecture

```text
Streamlit frontend (frontend/dashboard.py)
        | HTTPS in deployment; local HTTP for development
        v
FastAPI backend (app/main.py)
        +-- deterministic analysis: zxcvbn, local patterns, entropy, dictionary
        +-- optional HIBP range service
        +-- optional sanitized AI explanation
        +-- SQLAlchemy account records and Argon2id password hashes
        +-- generation, analytics, simulations, and standards modules
```

The backend stores account names, a current Argon2id hash, and a limited list of previous Argon2id hashes in PostgreSQL. It never stores account plaintext passwords. Local development defaults to a git-ignored SQLite file. The frontend retains only the latest password-free analysis and a short-lived access token in the active Streamlit session. The password input forms clear on submit. Application code does not log submitted passwords.

## Local installation and run

Python 3.11 or newer is recommended.

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
python -m pip install -r requirements-dev.txt
```

Start the API in one terminal:

```powershell
python -m uvicorn app.main:app --reload --host 127.0.0.1 --port 8000
```

Start the dashboard in another terminal:

```powershell
python -m streamlit run frontend/dashboard.py
```

The local frontend uses `http://127.0.0.1:8000` by default. `/health` is the API health endpoint and `/docs` is the FastAPI documentation.

## Configuration and secrets

The frontend reads `SECUREPASS_API_URL` from the process environment or Streamlit secrets. Local development defaults to loopback HTTP. Non-local API URLs must use HTTPS.

The backend reads these environment variables:

| Variable | Purpose | Default |
| --- | --- | --- |
| `SECUREPASS_CORS_ORIGINS` | Comma-separated exact browser origins allowed to call the API | Local Streamlit origins |
| `DATABASE_URL` | SQLAlchemy database connection string | Local SQLite file |
| `SECUREPASS_AUTH_SECRET` | HMAC signing key for short-lived access tokens | Random process-only development key |
| `SECUREPASS_PASSWORD_HISTORY_LIMIT` | Maximum number of previous hashes per account (1–24) | `5` |
| `APP_ENV` | Use `production` to require PostgreSQL and an explicit token key | `development` |
| `OPENAI_API_KEY` | Optional advisor credential; keep only on the backend | Unset |
| `SECUREPASS_AI_BASE_URL` | OpenAI-compatible advisor endpoint | OpenAI API URL |
| `SECUREPASS_AI_MODEL` | Advisor model name | `gpt-4o-mini` |

`.env.example` documents local values but is not automatically loaded by Python. Set environment variables in your shell or deployment dashboard. For local Streamlit secrets, copy `.streamlit/secrets.toml.example` to `.streamlit/secrets.toml`; the real file is ignored by Git. Never put the AI key in Streamlit Cloud secrets because it is only needed by the backend.

In production, configure a strong `SECUREPASS_AUTH_SECRET` and a PostgreSQL `DATABASE_URL`. Render's Blueprint generates the token key and references the database connection without placing credentials in source control.

## Security and privacy

- Passwords are held in memory only while the request is processed. Account current/history values are stored as salted Argon2id hashes; plaintext is never written to the database.
- Registration and password changes require at least 15 characters. Login failures use a generic response. Password changes compare against the current hash and the configured recent-history hashes.
- Account endpoints require a signed bearer token. Tokens expire after 30 minutes, and password changes revoke tokens issued before the change.
- Database errors return a generic service error. Hashes, database URLs, and credentials are not included in API responses.
- API request validation errors use a generic message so submitted values are not reflected.
- Password assessment responses do not include the original password.
- HIBP lookup is opt-in. The backend sends only the first five SHA-1 hex characters and compares response suffixes locally. HIBP uses SHA-1 for this range lookup protocol, not for password storage. A match with a zero-count padding row is treated as not found; malformed responses are treated as unknown.
- The optional AI advisor receives only a constrained metadata allowlist. A configured AI provider receives that summary, which may contain a strength score, length category, pattern identifiers, entropy category, breach status, and recommendations. Passwords and full hashes are excluded.
- Password generation uses Python's cryptographic `secrets` module.
- Analytics accepts a limited aggregate schema and rejects sensitive column names. Use synthetic or authorized aggregate data only.
- CORS is configured with exact origins. CORS is a browser policy, not authentication.

Cloud analysis means the submitted password travels from the user's browser to the Streamlit service and then to the configured backend over HTTPS. It is not persisted by analysis. Account passwords are hashed and persisted for login/history. Host operators, reverse proxies, browser extensions, or compromised devices are outside the application's control. The public API has no distributed rate limiting or email-based account recovery; keep this deployment for education and portfolio demonstrations until those operational controls are added.

## Tests

```powershell
python -m pytest -q
python -m pytest --cov=app --cov-report=term-missing
```

`requirements.txt` contains app dependencies for deployment. `requirements-dev.txt` adds pytest, coverage, and the Starlette TestClient HTTPX2 dependency for local and CI verification.

Tests cover analysis, generator bounds, API validation and response privacy, CORS, user registration/login, per-user password changes, reuse prevention, token revocation, history limits, Argon2id database values, HIBP prefix handling, malformed and padded responses, AI metadata privacy, analytics validation, and safe simulations. Account/database tests use an isolated SQLite database. HIBP responses are mocked; test runs do not make live breach lookups. A live Render PostgreSQL connection still needs verification after deployment.

GitHub Actions runs the test suite on pushes and pull requests.

## Deploy the frontend to Streamlit Community Cloud

1. Push this project to a GitHub repository. In Streamlit Community Cloud, create an app from that repository and choose `frontend/dashboard.py` as the entrypoint.
2. Select Python 3.11 in the deployment's advanced settings.
3. Add this setting in the app's Secrets configuration, replacing the example host with the Render URL created below:

   ```toml
   SECUREPASS_API_URL = "https://your-service.onrender.com"
   ```

4. Deploy or restart the Streamlit app. The frontend is configured to reject non-HTTPS remote backend URLs.

## Deploy the API to Render

The repository includes `render.yaml` for a Render Blueprint web service and PostgreSQL database. The Blueprint uses Render's free web and PostgreSQL plans to avoid starting a paid service. Free Render PostgreSQL expires 30 days after creation; after a further 14-day grace period, Render deletes the database and its data. This is a temporary demo configuration, not durable password-history storage. Export anything you need before expiry. See [Render's free plan limits](https://render.com/docs/free).

1. Push the project to GitHub.
2. In Render, create a new Blueprint and select the repository. Keep the free plans selected. Render provisions PostgreSQL, sets `DATABASE_URL`, generates `SECUREPASS_AUTH_SECRET`, installs `requirements.txt`, starts Uvicorn on `0.0.0.0:$PORT`, and checks `/health`.
3. When prompted, set `SECUREPASS_CORS_ORIGINS` to the exact Streamlit Community Cloud origin, for example `https://your-app-name.streamlit.app` (no trailing slash). Redeploy after changing it.
4. Copy the Render service's HTTPS URL into the Streamlit secret `SECUREPASS_API_URL` above.
5. Confirm `SECUREPASS_PASSWORD_HISTORY_LIMIT` is set to the desired value (default `5`). Optionally set `OPENAI_API_KEY` on the Render service only to enable external AI explanations. Leave it unset to use deterministic local explanations.
6. Verify `https://your-service.onrender.com/health` returns `{"status":"ok"}`, then register a test account and verify password changes and reuse rejection.

## GitHub source checklist

- Commit source, tests, `requirements.txt`, `requirements-dev.txt`, `.streamlit/config.toml`, `.streamlit/secrets.toml.example`, and `render.yaml`.
- Do not commit `.env`, `.streamlit/secrets.toml`, access tokens, or real passwords.
- Review GitHub Actions results before merging changes.

## Limitations

Strength and crack-time values are estimates. Entropy assumes random independent character selection. HIBP coverage is incomplete and lookup needs network access. SQLAlchemy `create_all` creates missing tables but does not migrate existing schemas; use a deliberate migration plan before changing production models. The app is not a full identity platform and has no rate limiting, account recovery, or formal standards certification. Public production use needs availability and abuse-control review.
