#!/usr/bin/env python3
"""US region FOFA scan + probe - targeted queries for high-value PII services."""
import urllib.request, re, ssl, json, time, sqlite3, os, sys
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path

SCRIPT_DIR = Path(os.path.dirname(os.path.abspath(__file__)))
DB_PATH = "/root/audit-scripts/results.db"

FOFA_KEY = "cha0ns3ffi98txp4uygg6x4ymxltf9rd"
FOFA_API = "https://fofoapi.com/api/v1/search/all"

ctx = ssl.create_default_context()
ctx.check_hostname = False
ctx.verify_mode = ssl.CERT_NONE

# ============================================================
# US-specific refined queries
# ============================================================
US_QUERIES = {
    # 1. SQL execution over SOAP (highest value)
    "us_sql_asmx": 'country="US" && body="asmx" && (body="ExecuteSql" || body="ExecuteSQL" || body="GetSingle" || body="GetDataWithArgs" || body="Query")',
    # 2. Customer PII ASMX
    "us_customer_asmx": 'country="US" && body="asmx" && (body="GetCustomer" || body="UpdateCustomer" || body="GetLead" || body="GetClient" || body="GetPatient" || body="GetMember")',
    # 3. Auth/login ASMX (credential harvesting)
    "us_auth_asmx": 'country="US" && body="asmx" && (body="Authorize" || body="checkLogin" || body="Authenticate" || body="ValidateUser" || body="LoginUser" || body="IsUserValid")',
    # 4. WCF .svc data services
    "us_wcf_svc": 'country="US" && body=".svc" && body="?wsdl" && (body="GetCustomer" || body="GetUser" || body="GetData" || body="GetClient")',
    # 5. Healthcare-specific (HIPAA data potential)
    "us_healthcare": 'country="US" && body="asmx" && (body="GetPatient" || body="GetMedical" || body="GetRx" || body="GetClaim" || body="GetProvider" || body="GetPrescription")',
    # 6. Insurance/financial ASMX
    "us_insurance": 'country="US" && body="asmx" && (body="GetPolicy" || body="GetClaim" || body="GetAccount" || body="GetLoan" || body="GetApplication" || body="GetBorrower")',
    # 7. Auto dealership CRM
    "us_auto_crm": 'country="US" && body="asmx" && (body="GetDeal" || body="GetInventory" || body="GetProspect" || body="GetVehicle" || body="SaveCustomer" || body="GetBuyer")',
    # 8. Real estate / property mgmt
    "us_realestate": 'country="US" && body="asmx" && (body="GetTenant" || body="GetLease" || body="GetProperty" || body="GetListing" || body="GetApplicant")',
    # 9. ERP / accounting services
    "us_erp": 'country="US" && body="asmx" && (body="GetVendor" || body="GetInvoice" || body="GetEmployee" || body="GetPayroll" || body="GetGL" || body="GetSupplier")',
    # 10. Delphi/DataSnap services (like the HK ERP)
    "us_delphi": 'country="US" && body="DataSnap" && body="asmx"',
    # 11. Travel/Hospitality CRM
    "us_travel": 'country="US" && body="asmx" && (body="GetBooking" || body="GetReservation" || body="GetGuest" || body="GetTraveler" || body="GetPassenger")',
    # 12. Legal services
    "us_legal": 'country="US" && body="asmx" && (body="GetCase" || body="GetClient" || body="GetDocket" || body="GetFiling" || body="GetAttorney")',
}

TIMEOUT = 12
MAX_PAGES = 3

def fofa_search(query, page=1, size=50):
    import base64
    encoded = base64.b64encode(query.encode()).decode()
    url = f"{FOFA_API}?key={FOFA_KEY}&qbase64={encoded}&page={page}&size={size}&fields=host,ip,port,title,country,org,protocol,lastupdatetime"
    try:
        r = urllib.request.urlopen(url, timeout=20)
        data = json.loads(r.read())
        if data.get("error"):
            print(f"  FOFA error: {data['error']}")
            return []
        return data.get("results", [])
    except Exception as e:
        print(f"  FOFA exception: {e}")
        return []

def probe_target(host, ip, port):
    """Quick probe: check if service is alive, extract WSDL operations."""
    result = {"host": host, "ip": ip, "port": port, "alive": False, "ops": [], "url": ""}

    for scheme in ["https", "http"] if port == 443 else ["http", "https"]:
        for path in ["/Service1.asmx", "/WebService.asmx", "/service1.asmx",
                      "/Services/Service.asmx", "/WS/Service.asmx",
                      "/Service.asmx", "/WebService1.asmx", "/API/service.asmx",
                      "/MobileService.asmx", "/DataService.asmx"]:
            base = f"{scheme}://{host}:{port}"
            url = f"{base}{path}"
            try:
                # GET the asmx page first
                r = urllib.request.urlopen(url, timeout=TIMEOUT)
                body = r.read().decode('utf-8', 'ignore')
                result["alive"] = True
                result["url"] = url

                # Extract operations from the page
                ops = re.findall(r'<a[^>]*href="[^"]*op=([^"]+)"', body)
                if not ops:
                    ops = re.findall(r'operation\s+name\s*=\s*"([^"]+)"', body, re.IGNORECASE)
                result["ops"] = list(set(ops))
                return result
            except Exception as e:
                if "CERTIFICATE" in str(e):
                    # Try SSL bypass
                    try:
                        r = urllib.request.urlopen(url, timeout=TIMEOUT, context=ctx)
                        body = r.read().decode('utf-8', 'ignore')
                        result["alive"] = True
                        result["url"] = url
                        ops = re.findall(r'<a[^>]*href="[^"]*op=([^"]+)"', body)
                        result["ops"] = list(set(ops))
                        return result
                    except:
                        pass
                continue

        # Also try WSDL directly
        for path in ["/Service1.asmx?wsdl", "/WebService.asmx?wsdl", "/Service.asmx?wsdl"]:
            try:
                url = f"{scheme}://{host}:{port}{path}"
                r = urllib.request.urlopen(url, timeout=TIMEOUT)
                body = r.read().decode('utf-8', 'ignore')
                if len(body) > 100:
                    ops = re.findall(r'<wsdl:operation name="([^"]+)"', body)
                    result["alive"] = True
                    result["url"] = url.replace("?wsdl", "")
                    result["ops"] = list(set(ops))
                    return result
            except:
                pass

    return result

def save_target(db, target, query_name):
    host, ip, port, title = target[0], target[1], target[2], target[3] if len(target) > 3 else ""
    try:
        db.execute("""INSERT OR IGNORE INTO us_targets (host, ip, port, title, query_source, found_at)
                      VALUES (?, ?, ?, ?, ?, datetime('now'))""",
                   (host, ip, int(port) if port else 80, title[:200] if title else "", query_name))
    except:
        db.execute("""CREATE TABLE IF NOT EXISTS us_targets (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            host TEXT, ip TEXT, port INTEGER, title TEXT, query_source TEXT,
            alive INTEGER DEFAULT 0, ops TEXT, url TEXT,
            found_at TEXT DEFAULT (datetime('now')),
            probed_at TEXT,
            UNIQUE(host, port)
        )""")
        db.execute("""INSERT OR IGNORE INTO us_targets (host, ip, port, title, query_source, found_at)
                      VALUES (?, ?, ?, ?, ?, datetime('now'))""",
                   (host, ip, int(port) if port else 80, title[:200] if title else "", query_name))
    db.commit()

def main():
    db = sqlite3.connect(DB_PATH)
    db.row_factory = sqlite3.Row
    db.execute("PRAGMA journal_mode=WAL")

    print("=" * 60)
    print("US Region FOFA Scan + Probe")
    print(f"Queries: {len(US_QUERIES)}")
    print(f"Max pages per query: {MAX_PAGES}")
    print("=" * 60)

    all_targets = set()

    # Phase 1: FOFA search
    for qname, query in US_QUERIES.items():
        print(f"\n--- FOFA: {qname} ---")
        print(f"  Query: {query[:100]}...")
        count = 0
        for page in range(1, MAX_PAGES + 1):
            results = fofa_search(query, page=page, size=50)
            if not results:
                break
            for r in results:
                host = r[0] if len(r) > 0 else ""
                ip = r[1] if len(r) > 1 else ""
                port_str = r[2] if len(r) > 2 and r[2] else ""
                title = r[3] if len(r) > 3 else ""
                # Strip port from host
                if ":" in host and not host.startswith("["):
                    hp, _, hp_port = host.rpartition(":")
                    if hp_port.isdigit():
                        host, port_str = hp, port_str or hp_port
                port = int(port_str) if port_str else 80
                if host and port:
                    all_targets.add((host, ip, port, title, qname))
                    save_target(db, (host, ip, port, title), qname)
                    count += 1
            print(f"  Page {page}: {len(results)} results")
            time.sleep(0.5)
        print(f"  Total for {qname}: {count}")

    print(f"\n{'='*60}")
    print(f"Total unique US targets: {len(all_targets)}")

    # Phase 2: Probe alive targets
    print("\n--- Probing targets ---")
    alive_count = 0
    pii_sensitive_count = 0

    pii_ops_keywords = [
        'customer', 'user', 'patient', 'client', 'member', 'lead',
        'account', 'loan', 'claim', 'policy', 'payroll', 'employee',
        'tenant', 'guest', 'passenger', 'traveler', 'borrower',
        'prescription', 'medical', 'provider', 'vendor', 'supplier',
        'invoice', 'booking', 'reservation', 'applicant'
    ]

    for i, t in enumerate(sorted(all_targets)):
        host, ip, port, title, qname = t
        result = probe_target(host, ip, port)

        if result["alive"]:
            alive_count += 1
            ops_str = ",".join(result["ops"][:20]) if result["ops"] else ""

            # Check if PII-sensitive
            ops_lower = ops_str.lower()
            is_pii = any(kw in ops_lower for kw in pii_ops_keywords)
            if is_pii:
                pii_sensitive_count += 1
                marker = " [PII-SENSITIVE]"
            else:
                marker = ""

            ops_preview = ops_str[:120] if ops_str else "(no ops detected)"
            print(f"  [{i+1}/{len(all_targets)}] {result['url']} [{len(result['ops'])} ops]{marker}")
            print(f"    Ops: {ops_preview}")

            # Save probe result
            db.execute("""UPDATE us_targets SET alive=1, ops=?, url=?, probed_at=datetime('now')
                          WHERE host=? AND port=?""",
                       (ops_str[:500], result["url"], host, port))
        else:
            if i % 50 == 0:
                print(f"  [{i+1}/{len(all_targets)}] probing... ({alive_count} alive so far)")

        db.commit()

        if i % 20 == 0:
            time.sleep(0.3)  # Rate limit

    print(f"\n{'='*60}")
    print(f"RESULTS:")
    print(f"  Total targets: {len(all_targets)}")
    print(f"  Alive: {alive_count}")
    print(f"  PII-sensitive: {pii_sensitive_count}")
    print("=" * 60)

    # Phase 3: Show top PII targets
    rows = db.execute("""SELECT host, port, title, ops, url FROM us_targets
                          WHERE alive=1 AND ops IS NOT NULL AND ops != ''
                          ORDER BY LENGTH(ops) DESC LIMIT 30""").fetchall()
    print("\n--- Top PII-sensitive targets ---")
    for r in rows:
        ops_list = r["ops"].split(",") if r["ops"] else []
        pii_ops = [op for op in ops_list if any(kw in op.lower() for kw in pii_ops_keywords)]
        if pii_ops:
            print(f"  {r['url']}")
            print(f"    Title: {r['title'][:100] if r['title'] else 'N/A'}")
            print(f"    PII ops: {pii_ops[:10]}")

    db.close()

if __name__ == "__main__":
    main()
