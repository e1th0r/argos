# Argos — IP Reputation Checker

A lightweight web tool to check the email deliverability reputation of an IP address. Built for sysadmins and email infrastructure teams who need a fast, no-login reputation check before deploying new mail servers.

Live at [argos.team360.cl](https://argos.team360.cl) · Built by [Team360](https://team360.cl)

## What it checks

| Check | Source |
|---|---|
| Spamhaus ZEN | SBL / XBL / PBL via DNS |
| Barracuda BRBL | DNS lookup |
| SpamCop | DNS lookup |
| Reverse DNS (PTR) | DNS lookup |
| FCrDNS | Forward-confirmed reverse DNS |
| AbuseIPDB | REST API (score 0–100) |

Each check returns a green / yellow / red status with tooltips explaining false positive scenarios.

## Stack

- **Backend:** FastAPI (Python 3.13)
- **Frontend:** Single-file HTML/JS (no framework)
- **Bot protection:** Cloudflare Turnstile
- **Rate limiting:** 10 requests/minute per IP (slowapi)

## Requirements

- Python 3.10+
- A free [AbuseIPDB](https://www.abuseipdb.com) API key
- A free [Cloudflare Turnstile](https://developers.cloudflare.com/turnstile/) site key + secret key

## Setup

**1. Clone**

    git clone https://github.com/team360cl/argos.git
    cd argos

**2. Backend**

    cd backend
    pip install fastapi uvicorn httpx dnspython python-dotenv slowapi
    cp .env.example .env
    # Edit .env with your API keys
    uvicorn main:app --host 0.0.0.0 --port 8000

**3. Frontend**

Update the Turnstile data-sitekey in frontend/index.html with your own site key, then serve via Nginx or any static server.

**4. Nginx**

The nginx/ directory is intentionally empty — configuration varies by deployment. Proxy /api/ to http://localhost:8000 and serve frontend/index.html as root.

## Environment variables

Copy backend/.env.example to backend/.env and fill in:

    ABUSEIPDB_API_KEY=your_key_here
    TURNSTILE_SECRET_KEY=your_secret_here

## License

MIT — see [LICENSE](LICENSE)
