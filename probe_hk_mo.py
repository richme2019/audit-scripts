#!/usr/bin/env python3
"""Deep probe HK/MO WCF services."""
import json, urllib.request, ssl, sys

ctx = ssl.create_default_context()
ctx.check_hostname = False
ctx.verify_mode = ssl.CERT_NONE

def soap_call(url, action, body, timeout=15):
    req = urllib.request.Request(url, data=body.encode(),
        headers={'Content-Type': 'text/xml; charset=utf-8',
                 'SOAPAction': f'"{action}"'})
    try:
        r = urllib.request.urlopen(req, timeout=timeout, context=ctx)
        return r.status, r.read().decode('utf-8', 'ignore')[:2000]
    except Exception as e:
        return None, str(e)

def http_get(url, timeout=10):
    try:
        r = urllib.request.urlopen(url, timeout=timeout, context=ctx)
        return r.status, r.read().decode('utf-8', 'ignore')[:2000]
    except Exception as e:
        return None, str(e)

# ============================================================
# Test 1: HK Fotocine - IsUserValid (already have creds)
# ============================================================
print("=" * 60)
print("Test 1: HK Fotocine IsUserValid (with valid cred jwong:123456)")
print("=" * 60)
body = """<?xml version="1.0" encoding="utf-8"?>
<soap:Envelope xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/">
  <soap:Body>
    <IsUserValid xmlns="http://intranet.foto/">
      <strUser>jwong</strUser>
      <strPassword>123456</strPassword>
    </IsUserValid>
  </soap:Body>
</soap:Envelope>"""
status, resp = soap_call("https://103.26.123.237/Service1.asmx",
                          "http://intranet.foto/IsUserValid", body)
print(f"Status: {status}")
print(f"Response: {resp[:1000]}")
print()

# ============================================================
# Test 2: GetUser with valid cred
# ============================================================
print("=" * 60)
print("Test 2: HK Fotocine GetUser (jwong)")
print("=" * 60)
body = """<?xml version="1.0" encoding="utf-8"?>
<soap:Envelope xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/">
  <soap:Body>
    <GetUser xmlns="http://intranet.foto/">
      <strUserToGet>jwong</strUserToGet>
    </GetUser>
  </soap:Body>
</soap:Envelope>"""
status, resp = soap_call("https://103.26.123.237/Service1.asmx",
                          "http://intranet.foto/GetUser", body)
print(f"Status: {status}")
print(f"Response: {resp[:2000]}")
print()

# ============================================================
# Test 3: GetUserStatus for all known users
# ============================================================
print("=" * 60)
print("Test 3: HK Fotocine GetUserStatus (all 5 users)")
print("=" * 60)
for user in ["jwong", "afung", "gli", "jleung", "amak"]:
    body = f"""<?xml version="1.0" encoding="utf-8"?>
<soap:Envelope xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/">
  <soap:Body>
    <GetUserStatus xmlns="http://intranet.foto/">
      <strUser>{user}</strUser>
    </GetUserStatus>
  </soap:Body>
</soap:Envelope>"""
    status, resp = soap_call("https://103.26.123.237/Service1.asmx",
                              "http://intranet.foto/GetUserStatus", body)
    if status:
        # extract meaningful part
        import re
        m = re.search(r'<GetUserStatusResult[^>]*>(.*?)</GetUserStatusResult>', resp, re.DOTALL)
        result = m.group(1) if m else resp[:200]
        print(f"  {user}: {result.strip()}")
    else:
        print(f"  {user}: ERROR - {resp[:200]}")
print()

# ============================================================
# Test 4: Macau MasService Authorize
# ============================================================
print("=" * 60)
print("Test 4: Macau MasService - discover protocol")
print("=" * 60)

# Try WSDL
for wsdl_url in [
    "http://182.93.37.2:8088/?wsdl",
    "http://182.93.37.2:8088/Service1.asmx?wsdl",
    "http://182.93.37.2:8088/MasService.svc?wsdl",
]:
    status, resp = http_get(wsdl_url)
    print(f"  {wsdl_url}: status={status}, len={len(resp) if resp else 0}")
    if resp and 'wsdl' in resp.lower():
        print(f"    WSDL fragment: {resp[:500]}")

# Try common service endpoints
for url in [
    "http://182.93.37.2:8088/SecurityTokenService/Authorize",
    "http://182.93.37.2:8088/api/Authorize",
    "http://182.93.37.2:8088/Authorize",
]:
    for body, ct in [
        ('{}', 'application/json'),
        ('', 'application/x-www-form-urlencoded'),
        ('<Authorize xmlns="http://tempuri.org/" />', 'text/xml'),
    ]:
        try:
            req = urllib.request.Request(url, data=body.encode() if body else None,
                                         headers={'Content-Type': ct})
            r = urllib.request.urlopen(req, timeout=8)
            text = r.read().decode('utf-8', 'ignore')[:300]
            print(f"  {url} [{ct}]: {r.status} -> {text[:200]}")
        except Exception as e:
            err = str(e)[:100]
            if '401' in err or '403' in err or '405' in err or '500' in err:
                print(f"  {url} [{ct}]: {err}")
            # skip common errors silently
print()

# ============================================================
# Test 5: 42.200.90.140:88 SQL execution service
# ============================================================
print("=" * 60)
print("Test 5: 42.200.90.140:88 SQL execution service")
print("=" * 60)

# Get WSDL
status, wsdl = http_get("http://42.200.90.140:88/Service1.asmx?wsdl")
print(f"WSDL: status={status}, size={len(wsdl) if wsdl else 0}")

# Try HelloWorld
body = """<?xml version="1.0" encoding="utf-8"?>
<soap:Envelope xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/">
  <soap:Body>
    <HelloWorld xmlns="http://tempuri.org/" />
  </soap:Body>
</soap:Envelope>"""
status, resp = soap_call("http://42.200.90.140:88/Service1.asmx",
                          "http://tempuri.org/HelloWorld", body)
print(f"HelloWorld: status={status}, response={resp[:500] if resp else 'N/A'}")

# Try ExecuteSql (dangerous - just test parameter format)
body = """<?xml version="1.0" encoding="utf-8"?>
<soap:Envelope xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/">
  <soap:Body>
    <ExecuteSql xmlns="http://tempuri.org/">
      <sql>SELECT 1</sql>
    </ExecuteSql>
  </soap:Body>
</soap:Envelope>"""
status, resp = soap_call("http://42.200.90.140:88/Service1.asmx",
                          "http://tempuri.org/ExecuteSql", body)
print(f"ExecuteSql: status={status}")
if resp:
    print(f"Response: {resp[:1000]}")
print()

# ============================================================
# Test 6: 47.75.174.131:8096 Meeting/Account service
# ============================================================
print("=" * 60)
print("Test 6: 47.75.174.131:8096 Meeting/Account service")
print("=" * 60)
status, wsdl = http_get("http://47.75.174.131:8096/Service1.asmx?wsdl")
print(f"WSDL: status={status}, size={len(wsdl) if wsdl else 0}")
if wsdl and len(wsdl) > 50:
    # Find operation names
    import re
    ops = re.findall(r'<wsdl:operation name="([^"]+)"', wsdl)
    print(f"Operations: {ops[:20]}")

# Try CheckAccount
body = """<?xml version="1.0" encoding="utf-8"?>
<soap:Envelope xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/">
  <soap:Body>
    <CheckAccount xmlns="http://tempuri.org/">
      <account>test</account>
    </CheckAccount>
  </soap:Body>
</soap:Envelope>"""
status, resp = soap_call("http://47.75.174.131:8096/Service1.asmx",
                          "http://tempuri.org/CheckAccount", body)
print(f"CheckAccount: status={status}")
print(f"Response: {resp[:500] if resp else 'N/A'}")
print()

print("=" * 60)
print("Probe complete")
