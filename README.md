# PhishGuard

A beginner-friendly **cybersecurity phishing awareness simulator** built with HTML, CSS, JavaScript, Flask, and SQLite.

> **Training Simulation Warning:** *Campus Portal* is a fictional organization created strictly for educational awareness. Never enter real emails or passwords.

## Features

- Fictional **Campus Portal** login page with a modern dark-blue cybersecurity theme and responsive white login card.
- Simulated browser address bar (`campus-portal-verify.example/login`) with an interactive **Hint?** toggle explaining look-alike domains and HTTPS padlock misconceptions.
- Educational feedback panel explaining how phishing pages trick users, paired with an interactive red-flag checklist.
- **Admin-Only Simulation Results** page (`/results`, protected by `/admin/login`) backed by Flask + SQLite showing:
  - Generated Participant ID (`PG-XXXXXX`)
  - Dummy email entered
  - Date and time of submission
  - Whether the demo login form was submitted (`Yes` / `No`)
  - Password status (`Not captured`)

## Privacy & Security Design

- **Admin-only access:** Only the signed-in administrator can view `/results` or clear records (`POST /results/clear`). Unauthenticated requests redirect to `/admin/login`.
- **Passwords are never sent, saved, logged, or displayed.**
- The password field is cleared immediately on submit in the browser before the API call runs.
- The SQLite schema has **no password column**; any unexpected `password` key sent to `/api/submissions` is ignored.
- All SQL queries use parameterized placeholders (`?`) and Jinja2 auto-escaping is enabled on `/results`.
- Admin sessions use `HttpOnly`, `SameSite=Lax`, 30-minute expiration, CSRF tokens, `Cache-Control: no-store`, and login rate limiting (5 failed attempts / 5 minutes / IP).
- Admin credentials are never hardcoded; passwords are checked via Werkzeug salted hashes.
- No external websites, CDNs, or email sending are used.

## Project Structure

```text
phishguard/
├── app.py                  # Local Flask backend, admin auth & SQLite setup
├── index.html              # Campus Portal simulation & educational panel
├── style.css               # Responsive cybersecurity theme styles
├── script.js               # Client-side validation & safe submission logic
├── requirements.txt        # Python dependency (Flask)
└── templates/
    ├── admin_login.html    # Protected administrator sign-in page
    └── results.html        # Admin-only Simulation Results table view
```

## How to Run Locally

```bash
pip install -r requirements.txt
python app.py
```

### Setting Your Own Admin Credentials (Recommended)

In PowerShell:

```powershell
$env:PHISHGUARD_ADMIN_USER = "admin"
$env:PHISHGUARD_ADMIN_PASSWORD = "Choose-A-Strong-Password"
python app.py
```

If `PHISHGUARD_ADMIN_PASSWORD` is not set, a strong random password is generated at startup and printed once in the server console.

Then open:

- Simulation: `http://127.0.0.1:8080`
- Admin Login (to view Results): `http://127.0.0.1:8080/admin/login`

## Deploying to Vercel

This repo includes `vercel.json`, `api/index.py`, `.vercelignore`, and `.python-version` so Vercel routes all paths to Flask cleanly.

1. Set these **Environment Variables** in Vercel (**Project Settings → Environment Variables**):
   - `PHISHGUARD_ADMIN_USER` (e.g., `admin`)
   - `PHISHGUARD_ADMIN_PASSWORD` (strong password — never commit it to Git)
   - `PHISHGUARD_SECRET_KEY` (long random string so admin sessions persist across invocations)
2. Keep **Root Directory** as `./` (the repo root containing `vercel.json` and `api/index.py`).
3. **Storage note:** Vercel's deployment directory is read-only, so `app.py` automatically writes SQLite to `/tmp/phishguard.db` when `VERCEL` is set. Data in `/tmp` is **ephemeral** and may reset on cold starts or redeploys. For permanent production records, connect a managed database (such as Postgres or Turso).
