import dns.resolver
import dns.reversename

def reverse_ip(ip: str) -> str:
    parts = ip.split(".")
    return ".".join(reversed(parts))

def dns_lookup(query: str) -> list:
    resolver = dns.resolver.Resolver()
    resolver.nameservers = ["8.8.8.8", "8.8.4.4"]
    try:
        answers = resolver.resolve(query, "A")
        return [str(r) for r in answers]
    except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
        return []
    except Exception:
        return []

def check_spamhaus(ip: str) -> dict:
    rev = reverse_ip(ip)
    results = dns_lookup(f"{rev}.zen.spamhaus.org")
    
    if not results:
        return {"status": "green", "listed": False, "lists": [], "error": None}

    lists = []
    status = "yellow"

    for r in results:
        if r == "127.0.0.2":
            lists.append("SBL (Spamhaus Block List)")
            status = "red"
        elif r == "127.0.0.3":
            lists.append("SBL-CSS (Snowshoe Spam)")
            status = "red"
        elif r == "127.0.0.4" or r == "127.0.0.7":
            lists.append("XBL (Exploits Block List)")
            status = "red"
        elif r == "127.0.0.10" or r == "127.0.0.11":
            lists.append("PBL (Policy Block List)")
            status = "yellow"

    return {"status": status, "listed": True, "lists": lists, "error": None}

def check_barracuda(ip: str) -> dict:
    rev = reverse_ip(ip)
    results = dns_lookup(f"{rev}.b.barracudacentral.org")
    
    if not results:
        return {"status": "green", "listed": False, "error": None}
    
    return {"status": "red", "listed": True, "error": None}

def check_spamcop(ip: str) -> dict:
    rev = reverse_ip(ip)
    results = dns_lookup(f"{rev}.bl.spamcop.net")
    
    if not results:
        return {"status": "green", "listed": False, "error": None}
    
    return {"status": "yellow", "listed": True, "error": None}

def check_ptr(ip: str) -> dict:
    try:
        rev = dns.reversename.from_address(ip)
        resolver = dns.resolver.Resolver()
        resolver.nameservers = ["8.8.8.8", "8.8.4.4"]
        answers = resolver.resolve(rev, "PTR")
        hostname = str(answers[0]).rstrip(".")
        return {"status": "green", "hostname": hostname, "error": None}
    except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
        return {"status": "red", "hostname": None, "error": None}
    except Exception as e:
        return {"status": "unknown", "hostname": None, "error": str(e)}

def check_fcrdns(ip: str, ptr_hostname: str) -> dict:
    if not ptr_hostname:
        return {"status": "red", "confirmed": False, "error": "No PTR record"}
    
    try:
        resolver = dns.resolver.Resolver()
        resolver.nameservers = ["8.8.8.8", "8.8.4.4"]
        answers = resolver.resolve(ptr_hostname, "A")
        forward_ips = [str(r) for r in answers]
        
        if ip in forward_ips:
            return {"status": "green", "confirmed": True, "error": None}
        else:
            return {"status": "yellow", "confirmed": False, "error": None}
    except Exception as e:
        return {"status": "yellow", "confirmed": False, "error": str(e)}
