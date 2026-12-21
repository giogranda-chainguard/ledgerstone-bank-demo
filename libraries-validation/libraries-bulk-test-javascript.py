#!/usr/bin/env python3
"""
libraries-bulk-test-javascript.py — bulk validation of Chainguard Libraries (JavaScript).

Thin ecosystem adapter over libraries_bulk_core. Registry metadata is npm-style JSON;
in-house vs upstream is read per version from each version's dist.tarball URL
(/javascript/ = built in-house, /javascript-upstream/ = upstream mirror). Latest
version and publish date come from the public npm registry.

Run via libraries-bulk-test-javascript.sh (sets CG_PULL_USER/PASS/CG_CONSOLE_TOKEN).
"""
import json
import os
import re
import sys
import urllib.parse

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import libraries_bulk_core as core

REGISTRY = "libraries.cgr.dev"
TOP_JS = "https://unpkg.com/npm-high-impact@1.13.0/lib/top-download.js"


class Adapter:
    ECOSYSTEM = "javascript"
    BLOCKLIST_ECO = "npm"
    COMMON_DESC = "top npm packages by download (npm-high-impact)"
    UNCOMMON_DESC = "evenly sampled from the long tail of that list"
    NOTES = ""

    def __init__(self, out_dir):
        self.out_dir = out_dir

    @staticmethod
    def norm(name):
        return name.lower()

    @staticmethod
    def _enc(name):
        # scoped names (@scope/pkg) -> @scope%2Fpkg; keep '@'
        return urllib.parse.quote(name, safe="@")

    def load_lists(self, n_common, n_uncommon):
        cache = os.path.join(self.out_dir, ".npm-top.json")
        if os.path.exists(cache):
            names = json.load(open(cache))
        else:
            status, body = core.get(TOP_JS)
            if status != 200:
                sys.exit(f"ERROR: could not fetch npm top list (HTTP {status})")
            names = re.findall(r'["\']([^"\']+)["\']', body.decode("utf-8", "replace"))
            names = [n for n in names if n and n != "use strict"]
            json.dump(names, open(cache, "w"))
        common = names[:n_common]
        tail = names[max(n_common, len(names) // 2):]
        return common, core.spread(tail, n_uncommon)

    def resolve_legit(self, name):
        status, body = core.get(f"https://registry.npmjs.org/{self._enc(name)}")
        if status != 200:
            return {"test_ver": "", "age_days": None, "exists": False, "has_files": False}
        d = json.loads(body)
        latest = (d.get("dist-tags") or {}).get("latest", "")
        age = core.age_days((d.get("time") or {}).get(latest)) if latest else None
        has_files = latest in (d.get("versions") or {})
        return {"test_ver": latest, "age_days": age, "exists": True, "has_files": has_files}

    def age_of(self, name, version):
        status, body = core.get(f"https://registry.npmjs.org/{self._enc(name)}")
        if status != 200:
            return None
        return core.age_days((json.loads(body).get("time") or {}).get(version))

    def probe(self, name, test_ver):
        status, body = core.get(f"https://{REGISTRY}/{self.ECOSYSTEM}/{self._enc(name)}",
                                headers={"Authorization": f"Basic {core.basic_auth()}"})
        if status != 200:
            return {"served": False, "host": None, "cg_status": status, "served_count": 0}
        versions = json.loads(body).get("versions") or {}
        host = None
        if test_ver in versions:
            tb = (versions[test_ver].get("dist") or {}).get("tarball", "")
            host = "upstream" if f"/{self.ECOSYSTEM}-upstream/" in tb else "inhouse"
        return {"served": host is not None, "host": host,
                "cg_status": status, "served_count": len(versions)}


def main():
    here = os.path.dirname(os.path.abspath(__file__))
    out_dir = os.environ.get("OUT_DIR", os.path.join(here, "reports"))
    cfg = {
        "ORG": os.environ.get("ORG", "fakecorp.meme"),
        "N_COMMON": int(os.environ.get("N_COMMON", "400")),
        "N_UNCOMMON": int(os.environ.get("N_UNCOMMON", "400")),
        "N_MALWARE": int(os.environ.get("N_MALWARE", "200")),
        "COOLDOWN_DAYS": float(os.environ.get("COOLDOWN_DAYS", "7")),
        "MAX_WORKERS": int(os.environ.get("MAX_WORKERS", "16")),
        "OUT_DIR": out_dir,
        # Optional user-supplied list (one npm package per line). If it has entries,
        # it replaces the common/uncommon buckets. Override path with PACKAGES_FILE.
        "PACKAGES_FILE": os.environ.get("PACKAGES_FILE", os.path.join(here, "packages-javascript.txt")),
    }
    sys.exit(core.run(Adapter(out_dir), cfg))


if __name__ == "__main__":
    main()
