import httpx
import os

async def check_abuseipdb(ip: str) -> dict:
    api_key = os.getenv("ABUSEIPDB_API_KEY")
    
    try:
        async with httpx.AsyncClient() as client:
            response = await client.get(
                "https://api.abuseipdb.com/api/v2/check",
                params={"ipAddress": ip, "maxAgeInDays": 90, "verbose": True},
                headers={"Key": api_key, "Accept": "application/json"},
                timeout=10
            )
            data = response.json()["data"]
            score = data["abuseConfidenceScore"]

            if score <= 10:
                status = "green"
            elif score <= 50:
                status = "yellow"
            else:
                status = "red"

            return {
                "status": status,
                "score": score,
                "total_reports": data["totalReports"],
                "isp": data["isp"],
                "country": data["countryCode"],
                "last_reported": data.get("lastReportedAt"),
                "usage_type": data.get("usageType"),
                "error": None
            }

    except Exception as e:
        return {
            "status": "unknown",
            "score": None,
            "total_reports": None,
            "isp": None,
            "country": None,
            "last_reported": None,
            "usage_type": None,
            "error": str(e)
        }
