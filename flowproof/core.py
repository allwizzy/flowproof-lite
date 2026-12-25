"""Pure functions; never execute workflows, contact services or resolve expressions."""
from __future__ import annotations

from collections import Counter
from copy import deepcopy
from dataclasses import asdict, dataclass
import re
from typing import Any

MAX_BYTES = 8 * 1024 * 1024
REDACTED = "[REDACTED]"
SECRET_KEYS = {
    "apikey", "accesstoken", "refreshtoken", "token", "password", "passwd",
    "secret", "clientsecret", "privatekey", "authorization", "bearertoken",
    "cookie", "setcookie", "xapikey", "signingsecret", "webhooksecret",
    "authtoken", "credential", "credentials", "sessiontoken",
}
# These fields can contain entire business records or environment state.
DROP_KEYS = {"pindata", "staticdata", "webhookid", "executiondata", "binarydata"}
HEADER_NAME_KEYS = {"name", "key", "header"}
HEADER_VALUE_KEYS = {"value", "headervalue"}
SECRET_RE = re.compile(
    r"(?i)(?:\bBearer\s+(?!\[REDACTED\])[^\s\"']+|"
    r"\b(?:sk-proj-|sk-|ghp_|gho_|github_pat_|xox[baprs]-)[A-Za-z0-9_-]{12,}|"
    r"-----BEGIN [A-Z ]*PRIVATE KEY-----|"
    r"\b(?:https?|postgres(?:ql)?|mysql|redis)://[^/\s:@]+:[^/\s@]+@|"
    r"[?&](?:api[_-]?key|access[_-]?token|token|secret|password)=[^&\s]+)"
)
EXECUTION_TYPES = {"n8n-nodes-base.code", "n8n-nodes-base.executecommand",
                   "n8n-nodes-base.ssh", "n8n-nodes-base.function",
                   "n8n-nodes-base.functionitem"}
EXTERNAL_TYPES = {"n8n-nodes-base.httprequest", "n8n-nodes-base.webhook",
                  "n8n-nodes-base.respondtowebhook"}

@dataclass(frozen=True)
class Finding:
    level: str
    code: str
    location: str
    detail: str

def normalized(key: str) -> str:
    return re.sub(r"[^a-z0-9]", "", key.lower())

def sensitive_key(key: str) -> bool:
    n = normalized(key)
    return n in SECRET_KEYS or n.endswith(("apikey", "accesstoken", "privatekey", "password", "clientsecret"))

def secret_value(value: Any) -> bool:
    if value is None or value == "" or value == REDACTED:
        return False
    return True

def header_pair(obj: dict) -> bool:
    return any(isinstance(v, str) and sensitive_key(v)
               for k, v in obj.items() if normalized(k) in HEADER_NAME_KEYS)

def _scan(obj: Any, path: str, out: list[Finding]) -> None:
    """Use positional locations; never copy user-controlled values into reports."""
    if isinstance(obj, dict):
        header = header_pair(obj)
        for i, (key, value) in enumerate(obj.items()):
            loc = f"{path}/field[{i}]"
            n = normalized(key)
            if n in DROP_KEYS and value not in (None, "", {}, []):
                out.append(Finding("warning", "EMBEDDED_DATA", loc, "Export contains embedded data or runtime metadata."))
            elif (sensitive_key(key) or (header and n in HEADER_VALUE_KEYS)) and secret_value(value):
                out.append(Finding("warning", "CREDENTIAL_FIELD", loc, "A field may contain a credential or reference."))
            else:
                _scan(value, loc, out)
    elif isinstance(obj, list):
        for i, value in enumerate(obj):
            _scan(value, f"{path}/item[{i}]", out)
    elif isinstance(obj, str) and SECRET_RE.search(obj):
        out.append(Finding("warning", "SECRET_PATTERN", path, "Text resembles an access token, private key or credentialed URL."))

def audit(workflow: Any) -> dict:
    out: list[Finding] = []
    def add(level, code, loc, detail):
        out.append(Finding(level, code, loc, detail))
    if not isinstance(workflow, dict):
        add("error", "ROOT_TYPE", "/", "Expected one workflow object, not an array or scalar.")
        return report(out, 0, 0)
    nodes = workflow.get("nodes")
    connections = workflow.get("connections")
    if not isinstance(nodes, list):
        add("error", "NODES_TYPE", "/nodes", "Expected a list of nodes.")
        nodes = []
    if not isinstance(connections, dict):
        add("error", "CONNECTIONS_TYPE", "/connections", "Expected a connection map.")
        connections = {}
    names = []
    ids = []
    for i, node in enumerate(nodes):
        loc = f"/nodes/{i}"
        if not isinstance(node, dict):
            add("error", "NODE_TYPE", loc, "Expected a node object.")
            continue
        name = node.get("name")
        if not isinstance(name, str) or not name.strip():
            add("error", "NODE_NAME", loc, "Node requires a nonempty name.")
        else:
            names.append(name)
        nid = node.get("id")
        if isinstance(nid, str) and nid:
            ids.append(nid)
        t = node.get("type")
        if not isinstance(t, str) or not t:
            add("error", "NODE_KIND", loc, "Node requires a type.")
        elif t.lower() in EXECUTION_TYPES:
            add("warning", "REVIEW_EXECUTION", loc, "Node can execute code or commands; review manually.")
        elif t.lower() in EXTERNAL_TYPES:
            add("info", "REVIEW_EXTERNAL", loc, "Node can communicate with an external system.")
    for collection, code in [(names, "DUPLICATE_NAME"), (ids, "DUPLICATE_ID")]:
        for _ in range(sum(v > 1 for v in Counter(collection).values())):
            add("error", code, "/nodes", "A node name or identifier is repeated.")
    known = set(names)
    edges = 0
    for si, (source, by_type) in enumerate(connections.items()):
        loc = f"/connections/source[{si}]"
        if source not in known:
            add("error", "UNKNOWN_SOURCE", loc, "Source node does not exist.")
        if not isinstance(by_type, dict):
            add("error", "CONNECTION_SHAPE", loc, "Expected connection types mapped to output groups.")
            continue
        for ti, groups in enumerate(by_type.values()):
            tloc = f"{loc}/type[{ti}]"
            if not isinstance(groups, list):
                add("error", "CONNECTION_SHAPE", tloc, "Expected a list of output groups.")
                continue
            for gi, group in enumerate(groups):
                gloc = f"{tloc}/group[{gi}]"
                if not isinstance(group, list):
                    add("error", "CONNECTION_SHAPE", gloc, "Expected a list of destinations.")
                    continue
                for ei, destination in enumerate(group):
                    eloc = f"{gloc}/edge[{ei}]"
                    if not isinstance(destination, dict):
                        add("error", "EDGE_TYPE", eloc, "Expected a destination object.")
                        continue
                    edges += 1
                    target = destination.get("node")
                    if not isinstance(target, str) or target not in known:
                        add("error", "UNKNOWN_TARGET", eloc, "Destination node does not exist.")
                    index = destination.get("index")
                    if type(index) is not int or index < 0:
                        add("error", "EDGE_INDEX", eloc, "Destination index must be a nonnegative integer.")
                    if not isinstance(destination.get("type"), str) or not destination["type"]:
                        add("error", "EDGE_KIND", eloc, "Destination requires a connection type.")
    _scan(workflow, "", out)
    return report(out, len(nodes), edges)

def report(findings, nodes, edges):
    return {"summary": {"nodes": nodes, "edges": edges,
                        "errors": sum(f.level == "error" for f in findings),
                        "warnings": sum(f.level == "warning" for f in findings)},
            "findings": [asdict(f) for f in findings]}

def sanitize(workflow: dict) -> tuple[dict, int]:
    """Return a copy; potentially destroys configuration, not a runnable backup."""
    if not isinstance(workflow, dict):
        raise ValueError("Expected one workflow object.")
    count = 0
    def clean(obj):
        nonlocal count
        if isinstance(obj, dict):
            result = {}
            header = header_pair(obj)
            for key, value in obj.items():
                n = normalized(key)
                if n in DROP_KEYS or n == "credentials":
                    count += 1
                    continue
                if sensitive_key(key) or (header and n in HEADER_VALUE_KEYS):
                    if secret_value(value):
                        count += 1
                        result[key] = REDACTED
                    else:
                        result[key] = deepcopy(value)
                else:
                    result[key] = clean(value)
            return result
        if isinstance(obj, list):
            return [clean(v) for v in obj]
        if isinstance(obj, str) and SECRET_RE.search(obj):
            count += 1
            return REDACTED
        return obj
    cleaned = clean(workflow)
    # A sanitized export should never turn on a workflow automatically.
    if cleaned.get("active") is not False:
        cleaned["active"] = False
        count += 1
    return cleaned, count
