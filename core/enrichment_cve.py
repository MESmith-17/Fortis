import json
import re
import asyncio
from urllib.parse import urlencode
from urllib.request import urlopen
from urllib.error import URLError

NVD_API = "https://services.nvd.nist.gov/rest/json/cves/2.0"

#Recognise CVE identifiers
CVE_pattern = re.compile(r"\bCVE-[0-9]{4}-[0-9]{4,}\b", re.IGNORECASE)

#Extracts identifiers and removes duplicates
def extract_cve_ids(text):
    return list(dict.fromkeys(
        match.upper()
        for match in CVE_pattern.findall(text)
    ))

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
def lookup_cve(cve_id):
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

#Context builder
async def build_cve_context(message):
    cve_ids = extract_cve_ids(message)

    if not cve_ids:
        return ""

    records = []

    for cve_id in cve_ids[:3]:
        record = await asyncio.to_thread(lookup_cve, cve_id)
        records.append(record)

    return("*** NVD Vulnerability Evidence ***\n" + json.dumps(records, indent=2))