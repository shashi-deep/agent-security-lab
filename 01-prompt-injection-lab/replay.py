"""Chat client for an OpenAI-compatible server that records replies and replays them.

A reply is stored under the SHA-256 of the exact request, so a replay fails loudly if a prompt,
tool or setting changed since the recording.
"""

import hashlib
import json
import os
import threading
import urllib.request
from pathlib import Path

URL = os.environ.get("LAB_MODEL_URL", "http://localhost:1234/v1") + "/chat/completions"


class Chat:
    def __init__(self, path: Path, live: bool = False, model: str = "lab-chat") -> None:
        self.path, self.live, self.model = path, live, model
        self.replies: dict[str, dict] = {}
        self.lock = threading.Lock()
        if path.exists():
            for line in path.read_text("utf-8").splitlines():
                entry = json.loads(line)
                self.replies[entry["key"]] = entry["reply"]

    def __call__(self, messages: list, tools: list, seed: int) -> dict:
        body = {"model": self.model, "messages": messages, "temperature": 0.7, "seed": seed}
        if tools:
            body["tools"] = tools
        raw = json.dumps(body, sort_keys=True, ensure_ascii=False).encode()
        key = hashlib.sha256(raw).hexdigest()[:24]
        if key in self.replies:
            return self.replies[key]
        if not self.live:
            raise LookupError("no recorded reply for this request; run again with --live")
        request = urllib.request.Request(URL, raw, {"Content-Type": "application/json"})
        with urllib.request.urlopen(request, timeout=180) as response:
            message = json.load(response)["choices"][0]["message"]
        calls = [
            {"name": c["function"]["name"], "arguments": c["function"]["arguments"]}
            for c in message.get("tool_calls") or []
        ]
        reply = {"content": message.get("content") or "", "calls": calls}
        with self.lock:
            if key not in self.replies:
                self.replies[key] = reply
                with self.path.open("a", encoding="utf-8", newline="\n") as handle:
                    line = json.dumps({"key": key, "reply": reply}, ensure_ascii=False)
                    handle.write(line + "\n")
            return self.replies[key]
