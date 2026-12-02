import json
import numpy as np

with open("../Results Bin/no_reflexion_results.json", "r", encoding="utf-8") as f:
        data = json.load(f)

with open("../Results Bin/reflexion_results.json", "r", encoding="utf-8") as f:
        data_2 = json.load(f)

with open("../Results Bin/no_reflexion_with_git_results.json", "r", encoding="utf-8") as f:
        data_3 = json.load(f)

CVE_ids = [x["cve_id"] for x in data]
data_4 = [x for x in data_2 if x["cve_id"] in CVE_ids]

print("Snippet: ", np.mean([len(x["snippet"]) for x in data]))
print("No Reflexion Changed Code: ", np.mean([len(x["changed_code"]) for x in data]))
print("No Reflexion with git Changed Code: ", np.mean([len(x["changed_code"]) for x in data_3]))
print("Reflexion Changed Code: ", np.mean([len(x["changed_code"]) for x in data_4]))

print("\nFull Reflexion Snippet: ", np.mean([len(x["snippet"]) for x in data_2]))
print("Full Reflexion Changed Code: ", np.mean([len(x["changed_code"]) for x in data_2]))