import numpy as np
import json

with open("../Results Bin/reflexion_results.json", "r", encoding="utf-8") as f:
        data = json.load(f)

print(np.random.choice(list(set(x["cve_id"] for x in data)), size=20, replace=False))