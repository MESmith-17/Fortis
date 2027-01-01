import json
import re
import asyncio
import time
from urllib.parse import urlencode
from urllib.request import urlopen
from urllib.error import URLError
from threading import Lock
from copy import deepcopy

NVD_API = "https://services.nvd.nist.gov/rest/json/cves/2.0"
CVE_CACHE = {}
CACHE_TTL = 3600
CACHE_MAX_SIZE = 256
CACHE_LOCK = Lock()

#Recognise CVE identifiers
CVE_pattern = re.compile(r"\bCVE-[0-9]{4}-[0-9]{4,}\b", re.IGNORECASE)
CVE_pattern_candidate = re.compile(r"\bCVE-[0-9]{4}-[A-Za-z0-9]+\b", re.IGNORECASE)

#Extracts identifiers and removes duplicates
def extract_cve_ids(text):
    return list(dict.fromkeys(
        match.upper()
        for match in CVE_pattern.findall(text)
    ))

def extract_cve_candidates(text):
    return list(dict.fromkeys(
        match.upper() 
        for match in CVE_pattern_candidate.findall(text)))

#Identifying different CVSS assessment versions
def extract_cvss(cve):
    metrics = cve.get("metrics", {})
    scores = []

    for metric_type in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV40"):
        for entry in metrics.get(metric_type, []):
            data = entry.get("cvssData", {})

            if data.get("baseScore") is None:
                continue

            scores.append({"version": data.get("version"), "base_score": data.get("baseScore"), "severity": data.get("baseSeverity"), "vector": data.get("vectorString"), "source": entry.get("source"), "type": entry.get("type")})

    return scores

#Requests the NVD record
def lookup_cve_nvd(cve_id):
    cve_id = cve_id.upper()

    if not CVE_pattern.fullmatch(cve_id):
        return{"id": cve_id, "status": "invalid"}

    url = NVD_API + "?" + urlencode({
        "cveIds": cve_id
    })
        
    try:
        with urlopen(url, timeout=10) as response:
            data = json.load(response)

    except (URLError, OSError, ValueError, TimeoutError):
        return{"id": cve_id, "status": "unavailable"}

    for item in data.get("vulnerabilities", []):
        cve = item.get("cve", {})

        if cve.get("id") != cve_id:
            continue

        if cve.get("vulnStatus") == "Rejected":
            return {"id": cve_id, "status": "rejected"}

        description = next((
            d["value"]
            for d in cve.get("descriptions", [])
            if d.get("lang") == "en"
        ),
        None
    )

        return {"id": cve_id, "status": "found", "description": description, "source": f"https://nvd.nist.gov/vuln/detail/{cve_id}", "last_modified": cve.get("lastModified"), "cvss": extract_cvss(cve)}

    return {"id": cve_id, "status": "not_found"}

#Implement caching
def lookup_cve(cve_id):
    cve_id = cve_id.upper()

    if not CVE_pattern.fullmatch(cve_id):
        return {"id": cve_id, "status": "invalid"}

    with CACHE_LOCK:
        now = time.monotonic()
        cached = CVE_CACHE.get(cve_id)

        if cached:
            timestamp, record = cached

            if now - timestamp < CACHE_TTL:
                return deepcopy(record)

            CVE_CACHE.pop(cve_id)

        record = lookup_cve_nvd(cve_id)

        if record["status"] == "found":
            if len(CVE_CACHE) >= CACHE_MAX_SIZE:
                oldest = next(iter(CVE_CACHE))
                CVE_CACHE.pop(oldest)

            CVE_CACHE[cve_id] = (time.monotonic(), deepcopy(record))

        return record

#Collect records
async def collect_cve_records(message):
    cve_ids = extract_cve_candidates(message)
    records = []

    for cve_id in cve_ids[:3]:
        record = await asyncio.to_thread(lookup_cve, cve_id)
        records.append(record)

    return records

#Context builder
def format_cve_context(records):
    if not records:
        return ""

    return("*** NVD Vulnerability Evidence ***\n" + json.dumps(records, indent=2))

async def build_cve_context(message):
    records = await collect_cve_records(message)
    return format_cve_context(records)

#Evidence resources
def format_cve_evidence(records):
    if not records:
        return ""
    
    lines = ["\n\n---\n", "*** Retrieved NVD Evidence ***"]

    for record in records:
        cve_id = record["id"]
        lines.append(f"\n**{cve_id}**")

        if record["status"] != "found":
            lines.append(f"- Verification status: {record['status']}")
            continue

        lines.append(f"- Source: [{cve_id}]({record['source']})")
        lines.append(f"- Last updated: {record.get('last_modified')}")

        scores = record.get("cvss", [])
        if not scores:
            lines.append("- CVSS unavailable")

        for score in scores:
            lines.append(f"- CVSS v{score['version']}: "
                         f"{score['base_score']} "
                         f"({score['severity']}) "
                         f"- Source: {score['source']}")

    lines.append("\nRetrieved evidence does not establish "
                 "organisational exposure or validate every "
                 "claim in the generated analysis")

    return "\n".join(lines)

#Abstention response
def format_abstention_reply(records):
    if not records:
        return ""

    if any(record["status"] == "found" for record in records):
        return ""

    lines = []

    for record in records:
        cve_id = record["id"]
        status = record["status"]

        if status == "invalid":
            lines.append(f"{cve_id} is not a valid CVE identifier.")

        elif status == "not_found":
            lines.append(f"{cve_id} could not be found in the NVD.")

        elif status == "rejected":
            lines.append(f"{cve_id} has been rejected.")

        else:
            lines.append( f"Verification of {cve_id} is unavailable.")

    lines.append("No vulnerability details or severity can be "
                 "confirmed from the available evidence.")

    return "\n\n".join(lines)
