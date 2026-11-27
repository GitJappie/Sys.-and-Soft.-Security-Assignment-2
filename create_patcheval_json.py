import json
from pathlib import Path

patch_dir = Path("Git repositories and patches/patches")
entries = []
for p in patch_dir.glob("CVE-*.patch"):
    entries.append({
        "cve": p.stem, # "CVE-yyyy-x*"
        "fix_patch": p.read_text(encoding="utf-8"),
    })

with open("predictions.json", "w", encoding="utf-8") as f:
    json.dump(entries, f, indent=4)