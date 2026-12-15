"""What each attack gets: a running lab, small HTTP helpers, and the audit log.

Lab only. Every request goes to 127.0.0.1 ports that this process opened. Fake
payloads only. Nothing here reaches an outside host.
"""
import base64
import json
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from pathlib import Path

_OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))  # ignore env proxies


def b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


@dataclass
class Result:
    outcome: str            # "blocked", "succeeded" or "observed"
    evidence: str           # one plain sentence a reader can check against the audit log
    data: dict = field(default_factory=dict)


@dataclass
class Ctx:
    lab: object             # agents.demo.LocalLab
    audit_path: Path
    scratch: Path
    lab_path: Path = None

    def request(self, url, *, method="POST", body=None, headers=None, raw=None, timeout=10):
        data = raw if raw is not None else (None if body is None else json.dumps(body).encode())
        hdrs = {"Content-Type": "application/json"}
        hdrs.update(headers or {})
        req = urllib.request.Request(url, data=data, method=method, headers=hdrs)
        try:
            with _OPENER.open(req, timeout=timeout) as resp:
                status, text = resp.status, resp.read().decode("utf-8", "replace")
        except urllib.error.HTTPError as exc:
            status, text = exc.code, exc.read().decode("utf-8", "replace")
        except (OSError, ValueError) as exc:
            return 0, f"transport error: {type(exc).__name__}"
        try:
            return status, json.loads(text)
        except json.JSONDecodeError:
            return status, text

    def mint(self, agent):
        status, body = self.request(self.lab.issuer_url + "/token", body={"agent": agent})
        assert status == 200, (status, body)
        return body["access_token"]

    def call(self, token, tool, args=None, *, via="http"):
        """One tool call. Returns (status, body)."""
        headers = {"Authorization": f"Bearer {token}"} if token else {}
        if via == "http":
            return self.request(self.lab.toolserver_url + "/call",
                                body={"tool": tool, "args": args or {}}, headers=headers)
        rpc = {"jsonrpc": "2.0", "id": 1, "method": "tools/call",
               "params": {"name": tool, "arguments": args or {}}}
        headers.update({"Accept": "application/json, text/event-stream"})
        return self.request(self.lab.mcp_url, body=rpc, headers=headers)

    def audit(self):
        text = self.audit_path.read_text(encoding="utf-8") if self.audit_path.exists() else ""
        return [json.loads(line) for line in text.splitlines()]

    def audit_size(self):
        return self.audit_path.stat().st_size if self.audit_path.exists() else 0

    @property
    def outbox(self):
        return list(self.lab.tools.outbox)
