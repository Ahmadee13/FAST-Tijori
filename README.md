# FAST Tijori - Secure Document Management System

CS3002 Information Security semester project, FAST-NUCES Chiniot-Faisalabad Campus.

*Aap ke documents ki digital tijori.*

## Team

| Name | Roll number |
|---|---|
| Muhammad Ahmad | 23F-0558 |
| Jahanzaib Ahmad | 23F-0549 |
| Muhammad Usman | 23F-0666 |

## What it does

FAST Tijori lets users upload, store, share and delete confidential documents securely.

- Registration and login (Argon2id password hashing, server-side sessions, CSRF protection, login rate limiting)
- Every document is encrypted with its own AES-256-GCM key; the key is wrapped for each authorised user with RSA-2048 (OAEP)
- Encrypted files are stored in a separate folder; the database holds only metadata and wrapped keys
- Document-level access control with roles owner, editor and viewer, checked on the server for every request
- Sharing and revocation (revocation rotates the document key)
- Tamper detection for stored documents (GCM tag and SHA-256 hashes)
- Hash-chained audit log with an admin view that never shows document contents

## Tech stack

Python 3, FastAPI, SQLite (SQLAlchemy), Jinja2, `cryptography`, `argon2-cffi`, pytest.

## Setup

1. Install Python 3 and clone this repository.
2. Install dependencies:

```
python -m pip install -r requirements.txt
```

3. Create the configuration file and set the secret key:

```
copy .env.example .env
python -c "import base64,secrets; print(base64.urlsafe_b64encode(secrets.token_bytes(32)).decode())"
```

   Copy the printed key, open `.env` in Notepad (`notepad .env`), and replace the text after `SESSION_KEY=` with it. Save the file.

4. Create the database and storage folder:

```
python -m scripts.init_db
```

5. Start the application:

```
python -m uvicorn app.main:app --reload
```

   Open http://127.0.0.1:8000

6. Create an administrator (register a user first):

```
python -m scripts.create_admin <username>
```

## Tests

```
python -m pytest -q
```

The seven security scenarios (unauthorised access, identifier manipulation, storage exposure, document modification, privilege misuse, permission revocation and audit tampering) are in `tests/test_scenarios.py`. Results are written to `evidence/scenario_results.md`.

Verify the audit log chain:

```
python -m scripts.verify_audit
```

## Project structure

| Path | Contents |
|---|---|
| `app/` | Application code (routes, security helpers, models, templates, static files) |
| `scripts/` | `init_db.py`, `create_admin.py`, `verify_audit.py` |
| `tests/` | Automated tests |
| `evidence/` | Generated evidence of the security scenarios |
| `docs/screenshots/` | Demonstration screenshots |
| `.env.example` | Configuration variable names only (never commit the real `.env`) |

## Screenshots

![Landing page](docs/screenshots/01_landing.png)
![Documents page](docs/screenshots/03_documents.png)
![Admin audit](docs/screenshots/05_admin_audit_verified.png)

## Security notes and limitations

- All cryptography runs on the server, so this is not true end-to-end encryption.
- The prototype runs over plain HTTP on localhost; use HTTPS and set `COOKIE_SECURE=1` in production.
- There is no password change or recovery feature. A lost password means the user's documents cannot be decrypted.
- The audit chain does not detect deletion of the newest entries.
- Document names, sizes and plaintext hashes are stored unencrypted.

See the project report for the full design, threat model and testing results.

## Acknowledgements

Libraries: FastAPI, SQLAlchemy, Jinja2, `cryptography`, `argon2-cffi`, pytest.
