"""Prosta kolejka na listach Redis (zachowany interfejs SimpleQueue z AGRy)."""
from __future__ import annotations

import json
import time


class SimpleQueue:
    def __init__(self, client, name: str, prefix: str = ""):
        self.r = client
        self.name = f"{prefix}:{name}" if prefix else name

    def enqueue(self, command, *args):
        payload = json.dumps({"cmd": command, "args": list(args), "ts": time.time()},
                             default=str)
        self.r.rpush(self.name, payload)
        return payload

    def dequeue(self, timeout: int = 1):
        item = self.r.blpop(self.name, timeout=timeout)
        if not item:
            return None
        try:
            return json.loads(item[1])
        except json.JSONDecodeError:
            return None

    def size(self) -> int:
        return int(self.r.llen(self.name))

    def peek(self, start: int = 0, end: int = 20):
        return [json.loads(x) for x in self.r.lrange(self.name, start, end)]

    def clear(self):
        self.r.delete(self.name)