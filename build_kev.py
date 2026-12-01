#!/usr/bin/env python3
"""Download the CISA Known Exploited Vulnerabilities (KEV) catalog and compile a compact local
kev.json the scanner loads for fast, offline, comprehensive CVE checks. Run: python3 build_kev.py"""
import json
import urllib.request

URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"


def main():
    with urllib.request.urlopen(URL, timeout=60) as response:
        data = json.load(response)
    vulns = data["vulnerabilities"]
    out = {
        "catalogVersion": data.get("catalogVersion"),
        "dateReleased": data.get("dateReleased"),
        "count": len(vulns),
        "cves": [{
            "cve": v["cveID"],
            "vendor": v["vendorProject"],
            "product": v["product"],
            "name": v["vulnerabilityName"],
            "ransomware": v.get("knownRansomwareCampaignUse") == "Known",
            "added": v.get("dateAdded"),
        } for v in vulns],
    }
    with open("kev.json", "w") as fh:
        json.dump(out, fh, separators=(",", ":"))
    print(f"wrote kev.json — catalog {out['catalogVersion']}, {out['count']} known-exploited CVEs")


if __name__ == "__main__":
    main()
