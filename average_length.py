import json
import numpy as np

with open("reflexion_results.json", "r", encoding="utf-8") as f:
        data = json.load(f)

print("Snippet: ", np.mean([len(x["snippet"]) for x in data]))
print("Changed Code: ", np.mean([len(x["changed_code"]) for x in data]))