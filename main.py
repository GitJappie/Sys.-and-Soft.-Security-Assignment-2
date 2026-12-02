import json
import difflib
import re
import pandas as pd
from pathlib import Path
import time, random

from google import genai
from google.genai import types

client = genai.Client(http_options=types.HttpOptions(timeout=120_000))
STATE = Path("agent_state.json")

def call_llm(prompt: str, max_retries: int = 3) -> str:
    for attempt in range(max_retries):
        try:
            return client.interactions.create(
                model="gemini-3.5-flash-lite", input=prompt
            ).output_text
        except Exception as e:
            wait = min(5 * 2 ** attempt, 300) + random.uniform(0, 1)  # up to 5 min
            print(f"LLM call failed ({type(e).__name__}), retry {attempt+1}/{max_retries} in {wait:.0f}s")
            time.sleep(wait)
    return None


def load_data(path_to_data="patcheval_verified.json") -> pd.DataFrame:
    with open(path_to_data, "r", encoding="utf-8") as f:
        data = json.load(f)

    rows = [
        {
            "cve_id": x["cve_id"],
            "programming_language": x["programming_language"],
            "file_path": vul_function["file_path"],
            "start_line": int(vul_function["start_line"]),
            "end_line": int(vul_function["end_line"]),
            "snippet": vul_function["snippet"],
        }
        for x in data
        for vul_function in x["vul_func"]
    ]

    return pd.DataFrame(rows)

def extract_code(response: str, fallback: str) -> str:
    marker = "FIXED_CODE_SNIPPET:"
    if marker not in response:
        return fallback
    code = response.split(marker)[-1].strip()
    code = re.sub(r"^```[\w+-]*\n", "", code)      # strip opening fence
    code = re.sub(r"\n?```\s*$", "", code)         # strip closing fence
    return code if code.strip() else fallback

class ReflexionAgent:
    def __init__(self, data: pd.DataFrame):
        self.data = data.copy().reset_index(drop=True)
        n = len(self.data)
        self.data["changed_code"] = None
        self.responses = [[] for _ in range(n)]
        self.feedback = [[] for _ in range(n)]
        if STATE.exists():
            s = json.loads(STATE.read_text(encoding="utf-8"))
            self.data["changed_code"] = s["changed_code"]
            self.responses, self.feedback = s["responses"], s["feedback"]
            print("Resumed from saved state")

    def save_state(self):
        tmp = STATE.with_suffix(".tmp")
        tmp.write_text(json.dumps({
            "changed_code": self.data["changed_code"].tolist(),
            "responses": self.responses,
            "feedback": self.feedback,
        }), encoding="utf-8")
        tmp.replace(STATE)

    def step(self, s: int) -> pd.DataFrame:
        for i, row in self.data.iterrows():
            if len(self.responses[i]) > s:      # already done this round
                continue
            prompt = f"""
            You are a security expert. You are given a code snippet in {row['programming_language']} that contains a vulnerability. 
            The code snippet is as follows:
            {row['snippet']}"""

            if row["changed_code"] is not None:
                prompt += f"""
                Previously, you have attempted a fix for this vulnerability and received feedback on it. Your response history is as follows:"""
                for j, response in enumerate(self.responses[i]):
                    prompt += f"""
                    Attempt {j+1}: {response}
                    Feedback {j+1}: {self.feedback[i][j]}"""

            prompt += """
            Provide a new code snippet that fixes the vulnerability. Think step by step. Output explanation of the vulnerability and how you fixed it.
            Keep the code a drop-in replacement for the original snippet (same function signature, same surrounding structure). 
            End your response with FIXED_CODE_SNIPPET: followed by the fixed code snippet only, without any additional text or explanation."""

            if row["changed_code"] is not None:
                prompt += """
                If you believe your previous fix was correct, repeat it.
                """
            response = call_llm(prompt)
            if response is None:
                continue
            self.save_state()
            changed_code = extract_code(response, row["changed_code"] if row["changed_code"] is not None else row["snippet"])
            self.data.at[i, "changed_code"] = changed_code
            self.responses[i].append(response)
            print(f"Snippet: {row['snippet']}\nChanged Code: {changed_code}\n")

    def reflexion_step(self, s: int):
        for i, row in self.data.iterrows():
            if row["changed_code"] is None or len(self.feedback[i]) > s:
                continue
            else:
                prompt = f"""
                You are a security expert. Someone has previously attempted to fix a vulnerability in the following code snippet in {row['programming_language']}:
                {row['snippet']}
                The attempt to fix it was as follows:
                {self.responses[i][-1]}
                The fixed code snippet provided was:
                {row['changed_code']}
                Give feedback: what is correct, what is missing, and what could break functionality? 
                """
                response = call_llm(prompt)
                self.feedback[i].append(response if response is not None else "(no feedback: LLM call failed)")
                self.save_state()

    def run(self, steps: int = 3):
        for step in range(steps):
            print(f"Step {step + 1}/{steps}")
            self.step(step)
            if step < steps - 1:
                self.reflexion_step(step)

    def get_results(self) -> pd.DataFrame:
        return self.data[["cve_id", "programming_language", "file_path", "start_line", "end_line", "snippet", "changed_code"]]

if __name__ == "__main__":
    agent = ReflexionAgent(load_data())
    agent.run(steps=3)
    results = agent.get_results()
    results.to_json("Results Bin/reflexion_results.json", orient="records", indent=4)

