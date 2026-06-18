from fastapi import FastAPI, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel
import ipaddress
from dotenv import load_dotenv
from slowapi import Limiter, _rate_limit_exceeded_handler
from slowapi.util import get_remote_address
from slowapi.errors import RateLimitExceeded

load_dotenv("/home/admin/argos/backend/.env")

from checkers.abuseipdb import check_abuseipdb
from checkers.dns_checks import (
    check_spamhaus,
    check_barracuda,
    check_spamcop,
    check_ptr,
    check_fcrdns
)
from checkers.turnstile import verify_turnstile

limiter = Limiter(key_func=get_remote_address)

app = FastAPI(title="Argos IP Reputation Checker")
app.state.limiter = limiter
app.add_exception_handler(RateLimitExceeded, _rate_limit_exceeded_handler)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["https://argos.team360.cl"],
    allow_methods=["GET", "POST"],
    allow_headers=["*"],
)

class IPRequest(BaseModel):
    ip: str
    turnstile_token: str

def calculate_global_status(results: dict) -> str:
    red_conditions = [
        results["spamhaus"]["status"] == "red",
        results["barracuda"]["status"] == "red",
        results["abuseipdb"]["status"] == "red",
        sum([
            results["spamhaus"]["listed"],
            results["barracuda"]["listed"],
            results["spamcop"]["listed"],
        ]) >= 2
    ]

    if any(red_conditions):
        return "red"

    yellow_conditions = [
        results["spamhaus"]["status"] == "yellow",
        results["spamcop"]["status"] == "yellow",
        results["abuseipdb"]["status"] == "yellow",
        results["ptr"]["status"] == "red",
        results["fcrdns"]["status"] == "yellow",
    ]

    if any(yellow_conditions):
        return "yellow"

    return "green"

@app.post("/api/check")
@limiter.limit("10/minute")
async def check_ip(request: Request, body: IPRequest):
    if not await verify_turnstile(body.turnstile_token):
        raise HTTPException(status_code=403, detail="Bot verification failed")

    try:
        ipaddress.ip_address(body.ip)
    except ValueError:
        raise HTTPException(status_code=400, detail="Invalid IP address")

    if ipaddress.ip_address(body.ip).is_private:
        raise HTTPException(status_code=400, detail="Private IP addresses cannot be checked")

    ptr = check_ptr(body.ip)
    fcrdns = check_fcrdns(body.ip, ptr.get("hostname"))
    abuseipdb = await check_abuseipdb(body.ip)

    results = {
        "spamhaus": check_spamhaus(body.ip),
        "barracuda": check_barracuda(body.ip),
        "spamcop": check_spamcop(body.ip),
        "ptr": ptr,
        "fcrdns": fcrdns,
        "abuseipdb": abuseipdb,
    }

    results["global_status"] = calculate_global_status(results)
    results["ip"] = body.ip

    return results

@app.get("/api/health")
def health():
    return {"status": "ok"}
