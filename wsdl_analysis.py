#!/usr/bin/env python3
"""Analyze WSDL for services to understand parameter formats."""
import urllib.request, re, sys, html

def fetch(url, timeout=10):
    try:
        r = urllib.request.urlopen(url, timeout=timeout)
        return r.read().decode('utf-8', 'ignore')
    except Exception as e:
        return f"ERROR: {e}"

def analyze_wsdl(url, label):
    print(f"\n{'='*60}")
    print(f"WSDL Analysis: {label}")
    print(f"URL: {url}")
    print(f"{'='*60}")
    wsdl = fetch(url)
    print(f"Size: {len(wsdl)} bytes")

    # Operations
    ops = re.findall(r'<wsdl:operation name="([^"]+)"', wsdl)
    print(f"\nOperations ({len(ops)}):")
    for op in ops[:30]:
        print(f"  - {op}")

    # SOAP Actions
    actions = re.findall(r'soapAction="([^"]+)"', wsdl)
    print(f"\nSOAP Actions ({len(actions)}):")
    for a in actions[:20]:
        print(f"  - {a}")

    # Input message parts (parameter names)
    print("\nInput parameters:")
    # Find all input messages and their parts
    msgs = {}
    for m in re.finditer(r'<wsdl:message name="([^"]+)">(.*?)</wsdl:message>', wsdl, re.DOTALL):
        name = m.group(1)
        parts = re.findall(r'<wsdl:part[^>]*name="([^"]+)"[^>]*element="([^"]*)"[^>]*>', m.group(2))
        if not parts:
            parts = re.findall(r'<wsdl:part[^>]*name="([^"]+)"[^>]*type="([^"]*)"[^>]*>', m.group(2))
        msgs[name] = parts

    # Map operations to input messages
    for op in ops:
        op_pattern = rf'<wsdl:operation name="{op}">.*?<wsdl:input[^>]*message="[^"]*:([^"]+)"'
        m = re.search(op_pattern, wsdl, re.DOTALL)
        if m:
            msg_name = m.group(1)
            if msg_name in msgs:
                params = msgs[msg_name]
                if params:
                    param_str = ", ".join([f"{p[0]}:{p[1]}" for p in params])
                    print(f"  {op}: {param_str}")
                else:
                    print(f"  {op}: (no parts)")

    # Output messages
    print("\nOutput messages:")
    for msg_name, parts in msgs.items():
        if 'Response' in msg_name or 'Result' in msg_name:
            if parts:
                print(f"  {msg_name}: {parts}")

    # Check for complex types (schemas)
    schemas = re.findall(r'<s:schema[^>]*>(.*?)</s:schema>', wsdl, re.DOTALL)
    print(f"\nSchemas: {len(schemas)}")
    for i, schema in enumerate(schemas):
        # Find element definitions
        elements = re.findall(r'<s:element name="([^"]+)"[^>]*>(.*?)</s:element>', schema, re.DOTALL)
        for elem_name, elem_body in elements:
            seq = re.search(r'<s:sequence>(.*?)</s:sequence>', elem_body, re.DOTALL)
            if seq:
                fields = re.findall(r'<s:element[^>]*name="([^"]+)"[^>]*type="([^"]*)"[^>/>]*', seq.group(1))
                field_str = ", ".join([f"{f[0]}:{f[1]}" for f in fields])
                print(f"  {elem_name}: {field_str}")

    return wsdl

# Analyze both services
wsdl1 = analyze_wsdl("http://42.200.90.140:88/Service1.asmx?wsdl", "HK SQL Service (42.200.90.140:88)")
wsdl2 = analyze_wsdl("http://182.93.37.2:8088/?wsdl", "Macau MasService (182.93.37.2:8088)")

# Also try alternative URLs for Macau
for url in [
    "http://182.93.37.2:8088/Service1.asmx",
    "http://182.93.37.2:8088/MasService.asmx",
    "http://182.93.37.2:8088/MasService.svc",
]:
    wsdl = fetch(f"{url}?wsdl")
    if len(wsdl) > 100:
        analyze_wsdl(f"{url}?wsdl", f"Macau alt: {url}")
        break
