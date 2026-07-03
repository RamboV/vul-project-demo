# Semgrep Sample Vulnerable Project

Intentionally insecure sample project for testing Semgrep coverage across:

- **SAST** — `app/app.py`, `frontend/script.js`
- **SCA / Supply Chain** — `requirements.txt` (pip) and `frontend/package.json` + `frontend/package-lock.json` (npm), pinned to old, CVE-affected versions, **with reachable call sites**:
  - `app/sca_reachable.py` calls actual vulnerable functions from PyYAML, Pillow, Jinja2, paramiko, lxml, and cryptography, and is wired into live Flask routes in `app/app.py` (`/load-config`, `/parse-xml`, `/thumbnail`, `/preview`) so Semgrep can trace a reachable path, not just a manifest listing.
  - `frontend/script.js` calls `lodash.merge`, `jquery.html()`, `minimist`, and `axios.get` directly, exercising the vulnerable code paths in those pinned versions.
- **AI-SAST** — `app/ai_service.py` (LLM-specific issues: prompt injection, unsafe eval of model output, SSRF via LLM-supplied URL)
- **Secrets** — `app/config.py`, `.env`
- **Misconfigurations** — `Dockerfile`, `docker-compose.yml`, `terraform/main.tf` (IaC)

## Suggested scan commands

```bash
# Everything (SAST rules)
semgrep scan --config auto .

# Supply Chain (SCA) — lists all Scanned dependencies and flags
# reachable vs unreachable CVEs. Requires a logged-in Semgrep AppSec
# Platform account with Supply Chain enabled.
semgrep ci --supply-chain
# or, for a local dependency-only pass:
semgrep sca scan .

# Secrets only
semgrep scan --config "p/secrets" .

# Docker / IaC misconfig only
semgrep scan --config "p/dockerfile" --config "p/terraform" .
```

> Note on "Scanned dependencies": Semgrep SCA reads the lockfiles
> (`requirements.txt` for pip, `frontend/package-lock.json` for npm) to build
> its full dependency inventory — that inventory is what shows up as
> "Scanned dependencies" in the Semgrep AppSec Platform / `semgrep ci` output,
> separately from the list of actual findings/CVEs.


> ⚠️ Everything in this repo is deliberately vulnerable. Do not deploy, do not reuse the code or the "secrets" (they're fake but formatted like the real thing to trigger secret-detection rules).
