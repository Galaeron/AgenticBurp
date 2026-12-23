"""Measure the iterative agent's prompt size on a long probe (offline, fake model)."""
import asyncio, sys
from unittest.mock import patch
from harness import safety_gate
from harness.iterative_agent import IterativeAgent
from harness.models import HttpExchange
from harness.prompt_budget import estimate_tokens

STEPS = int(sys.argv[1]) if len(sys.argv) > 1 else 200
WINDOW = int(sys.argv[2]) if len(sys.argv) > 2 else None

class Model:
    def __init__(self): self.n = 0; self.prompts = []; self.systems = []
    async def chat_json(self, model, system_prompt, user_prompt, temperature=0.2):
        self.prompts.append(user_prompt); self.systems.append(system_prompt); self.n += 1
        return {"action": "mutate", "location": "query", "param": "q", "value": f"x'{self.n}"}

class Resp:
    def __init__(self, status, text, headers): self.status_code = status; self.text = text; self.headers = headers

def respond(method, url, *a, **k):
    q = str(url).split("q=", 1)[-1]
    body = "<html>" + "<p>filler text</p>" * 200 + f"<div>you searched {q}</div>" + "<p>more</p>" * 100 + "SQL syntax error near" + "<p>x</p>" * 50
    return Resp(200, body, {"Content-Type": "text/html", "Server": "nginx"})

async def main():
    safety_gate.reset_default_gate()
    m = Model()
    ex = HttpExchange(url="http://localhost:5002/api/search?q=widget", method="GET", request_headers={"User-Agent": "x"},
                      request_body="", response_status=200, response_body="<html>" + "<p>baseline</p>" * 100)
    kw = {}
    if WINDOW:
        from harness.prompt_budget import PromptBudget
        kw["prompt_budget"] = PromptBudget(WINDOW, 1024, "measure")
    agent = IterativeAgent(m, "m", ["localhost"], max_steps=STEPS, **kw)
    with patch("httpx.AsyncClient.request", side_effect=respond):
        r = await agent.run(ex, "h", "sqli", step_budget=STEPS)
    sizes = [len(p) for p in m.prompts]
    toks = [estimate_tokens(s) + estimate_tokens(p) for s, p in zip(m.systems, m.prompts)]
    print(f"steps={len(m.prompts)} stop={r.stop_reason} distinct={r.distinct_requests}")
    print(f"system_chars={len(m.systems[0])} system_tokens={estimate_tokens(m.systems[0])}")
    print(f"user_chars first={sizes[0]} final={sizes[-1]} max={max(sizes)}")
    print(f"est_tokens(system+user) first={toks[0]} final={toks[-1]} max={max(toks)}")
    print(f"markers_max={max(p.count('UNTRUSTED-DATA-') for p in m.prompts)}")
    print(f"prompt_fit={r.prompt_fit if hasattr(r, 'prompt_fit') else None}")
    print("handoff:", r.handoff_note[:200])

asyncio.run(main())
