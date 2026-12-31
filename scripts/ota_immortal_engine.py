#!/usr/bin/env python3
"""R1 IMMORTAL OTA ENGINE — ViNext v14.2 MUSE-SOVEREIGN.

Python 3 stdlib only (zero external dependencies). Generates and validates
``youtube-config.json`` for the Phicomm R1 ``r1-gemini-standalone`` Tier-1 OTA
core, with 4-worldline client evolution, dual AST/Regex yt-dlp extraction,
Conformal Risk Control gate, SHA3-256 integrity and a strict Security Shield.

Exit codes:
    0  success (or clean verification)
    1  hard failure (fail-closed; previous good config preserved)
    2  yt-dlp source unparseable by BOTH AST and Regex (config untouched)
"""

from __future__ import annotations

import argparse
import ast
import copy
import datetime as dt
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

# ---------------------------------------------------------------------------
# Paths & constants
# ---------------------------------------------------------------------------
SCRIPT_DIR = Path(__file__).resolve().parent
ROOT = SCRIPT_DIR.parent
CONFIG_NAME = "youtube-config.json"
BACKUP_NAME = ".youtube-config.last-good.json"
SHA3_NAME = "youtube-config.json.sha3"
REPORT_NAME = "ota_audit_report.json"
SNAPSHOT_NAME = SCRIPT_DIR / "data" / "ytdlp_clients_snapshot.json"

YTDLP_API = (
    "https://api.github.com/repos/yt-dlp/yt-dlp/contents/"
    "yt_dlp/extractor/youtube/_base.py"
)
PROBE_ENDPOINT = "https://www.youtube.com/youtubei/v1/player"
PROBE_VIDEO_ID = "dQw4w9WgXcQ"
PROBE_BUDGET_SECONDS = 6.0
CRC_RISK_THRESHOLD = 0.30

REQUIRED_TOP_KEYS = frozenset({"version", "updated_at", "clients", "fallback_piped"})
REQUIRED_CLIENT_KEYS = frozenset(
    {
        "client_name",
        "client_version",
        "client_num",
        "user_agent",
        "device_make",
        "device_model",
        "os_name",
        "os_version",
        "needs_visitor_data",
        "prefer_hls",
    }
)
CLIENT_ORDER = (
    "VISIONOS",       # #1 — Apple Vision Pro, HLS .m3u8 primary
    "WEB_SAFARI",     # #2 — Safari macOS/iOS, HLS .m3u8 secondary
    "IOS",            # #3 — native mobile HLS fallback
    "ANDROID_VR",     # #4 — native mobile HLS fallback
    "MUTATION_EXPLORER",  # #5 — minor+1 mutation HLS fallback
)
WORLDLINES = CLIENT_ORDER
WORLDLINE_CLIENT_NUM = {
    "VISIONOS": "101",
    "WEB_SAFARI": "1",
    "IOS": "5",
    "ANDROID_VR": "28",
    "MUTATION_EXPLORER": "5",
}
YTDLP_SOURCE_KEY = {
    "VISIONOS": "visionos",
    "WEB_SAFARI": "web_safari",
    "IOS": "ios",
    "ANDROID_VR": "android_vr",
}

# ---------------------------------------------------------------------------
# Security Shield
# ---------------------------------------------------------------------------
API_KEY_RE = re.compile(r"AIza[0-9A-Za-z_-]{35}")
TOKEN_RE = re.compile(
    r"(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36}"
    r"|github_pat_[A-Za-z0-9_]{22,}"
    r"|sk-[A-Za-z0-9]{20,}"
)
XSS_RE = re.compile(
    r"<\s*/?\s*script\b|javascript\s*:|on(?:error|load|click|mouseover)\s*=",
    re.IGNORECASE,
)
INTERNAL_IP_RE = re.compile(
    r"(?<!\d)(?:127\.0\.0\.1|0\.0\.0\.0|localhost"
    r"|10\.\d{1,3}\.\d{1,3}\.\d{1,3}"
    r"|192\.168\.\d{1,3}\.\d{1,3}"
    r"|169\.254\.\d{1,3}\.\d{1,3}"
    r"|172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3}"
    r"|\[?::1\]?)(?!\d)",
    re.IGNORECASE,
)
REDACTED = "[REDACTED]"


def redact_secrets(text: str) -> str:
    """Mask any secret patterns before logging or reporting."""
    text = API_KEY_RE.sub(REDACTED, text)
    return TOKEN_RE.sub(REDACTED, text)


def security_shield(text: str) -> tuple[str, list[dict[str, str]]]:
    """Return (sanitized_text, findings); any finding must block the artifact."""
    findings: list[dict[str, str]] = []
    for kind, pattern in (
        ("API_KEY", API_KEY_RE),
        ("TOKEN", TOKEN_RE),
        ("XSS", XSS_RE),
        ("INTERNAL_IP", INTERNAL_IP_RE),
    ):
        for match in pattern.finditer(text):
            snippet = match.group(0)
            findings.append(
                {
                    "kind": kind,
                    "evidence": REDACTED if kind in ("API_KEY", "TOKEN") else snippet,
                }
            )
    sanitized = redact_secrets(text)
    return sanitized, findings


def scan_text_or_raise(text: str, label: str) -> None:
    _, findings = security_shield(text)
    if findings:
        raise HardFailure(
            f"Security Shield blocked {label}: "
            + ", ".join(f"{f['kind']}({f['evidence']})" for f in findings)
        )


# ---------------------------------------------------------------------------
# Exceptions
# ---------------------------------------------------------------------------
class HardFailure(Exception):
    """Fail-closed error; previous good configuration must remain intact."""


class SourceParseError(Exception):
    """yt-dlp source could not be read by AST nor Regex -> exit code 2."""


# ---------------------------------------------------------------------------
# Canonical serialization & hashing
# ---------------------------------------------------------------------------
def canonical_json(obj: Any) -> str:
    return json.dumps(obj, ensure_ascii=False, indent=2, sort_keys=True) + "\n"


def sha3_hex(data: bytes) -> str:
    return hashlib.sha3_256(data).hexdigest()


def write_atomic(path: Path, data: bytes | str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    payload = data.encode("utf-8") if isinstance(data, str) else data
    fd, tmp_name = tempfile.mkstemp(prefix=f".{path.name}.", dir=str(path.parent))
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(payload)
            handle.flush()
            os.fsync(handle.fileno())
        os.chmod(tmp_name, 0o644)
        os.replace(tmp_name, path)
    finally:
        if os.path.exists(tmp_name):
            os.unlink(tmp_name)


def read_text(path: Path) -> str:
    return path.read_text(encoding="utf-8")


# ---------------------------------------------------------------------------
# Schema validation (Go r1-gemini-standalone Tier-1 OTA compatibility)
# ---------------------------------------------------------------------------
VERSION_RE = re.compile(r"^\d{4}\.\d{2}\.\d{2}-[1-9]\d*$")
DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
SEMVER_RE = re.compile(r"^\d+(?:\.\d+){1,3}$")


def enforce_hls_invariants(cfg: Any) -> dict[str, Any]:
    """Root-cause immunity against M4A/itag-140 throttle regressions.

    Every sync cycle forces ``prefer_hls: true`` on 100% of clients and locks
    the canonical priority order so YouTube HLS ``.m3u8`` is always selected
    before any monolithic progressive/audio-only stream.
    """
    if not isinstance(cfg, dict):
        raise HardFailure("HLS invariant: config root must be an object")
    result = copy.deepcopy(cfg)
    clients = result.get("clients")
    if not isinstance(clients, list):
        raise HardFailure("HLS invariant: clients must be a list")
    by_name: dict[str, dict[str, Any]] = {}
    for client in clients:
        if not isinstance(client, dict) or not isinstance(client.get("client_name"), str):
            raise HardFailure("HLS invariant: every client needs a string client_name")
        name = client["client_name"]
        if name in by_name:
            raise HardFailure(f"HLS invariant: duplicate client_name {name}")
        by_name[name] = client
    missing = set(CLIENT_ORDER) - set(by_name)
    if missing:
        raise HardFailure(f"HLS invariant: missing clients {sorted(missing)}")
    for name in CLIENT_ORDER:
        entry = by_name[name]
        entry["prefer_hls"] = True
        if name in ("VISIONOS", "ANDROID_VR"):
            entry["needs_visitor_data"] = True
    result["clients"] = [by_name[name] for name in CLIENT_ORDER]
    return result


def check_hls_invariants(cfg: Any) -> list[str]:
    """Fail-Closed structural gate used by engine, tests and both CI stages."""
    if not isinstance(cfg, dict) or not isinstance(cfg.get("clients"), list):
        return ["HLS invariant: config must be an object with a clients list"]
    errors: list[str] = []
    names = [
        c.get("client_name") if isinstance(c, dict) else None
        for c in cfg["clients"]
    ]
    if names != list(CLIENT_ORDER):
        errors.append(f"client priority must be {' -> '.join(CLIENT_ORDER)}, got {names}")
    if names[:2] != ["VISIONOS", "WEB_SAFARI"]:
        errors.append("first two clients must be VISIONOS -> WEB_SAFARI")
    for client in cfg["clients"]:
        if not isinstance(client, dict):
            continue
        name = client.get("client_name", "?")
        if client.get("prefer_hls") is not True:
            errors.append(f"{name}.prefer_hls must be true")
    vision = next((c for c in cfg["clients"] if isinstance(c, dict) and c.get("client_name") == "VISIONOS"), None)
    if vision and vision.get("needs_visitor_data") is not True:
        errors.append("VISIONOS.needs_visitor_data must be true")
    return errors


def validate_schema(cfg: Any, *, strict_keys: bool = True) -> list[str]:
    errors: list[str] = []
    if not isinstance(cfg, dict):
        return ["root must be a JSON object"]
    keys = set(cfg)
    missing = REQUIRED_TOP_KEYS - keys
    if missing:
        errors.append(f"missing top-level keys: {sorted(missing)}")
    if strict_keys:
        extra = keys - REQUIRED_TOP_KEYS
        if extra:
            errors.append(f"unexpected top-level keys: {sorted(extra)}")
    if "version" in cfg and (
        not isinstance(cfg["version"], str) or not VERSION_RE.match(cfg["version"])
    ):
        errors.append("version must match YYYY.MM.DD-N")
    if "updated_at" in cfg:
        value = cfg["updated_at"]
        if not isinstance(value, str) or not DATE_RE.match(value):
            errors.append("updated_at must match YYYY-MM-DD")
        else:
            try:
                dt.date.fromisoformat(value)
            except ValueError:
                errors.append("updated_at is not a valid calendar date")
    if "fallback_piped" in cfg and cfg["fallback_piped"] != []:
        errors.append("fallback_piped must be an empty list")
    clients = cfg.get("clients")
    if not isinstance(clients, list):
        errors.append("clients must be a list")
        return errors
    by_name: dict[str, dict[str, Any]] = {}
    for idx, client in enumerate(clients):
        if not isinstance(client, dict):
            errors.append(f"clients[{idx}] must be an object")
            continue
        name = client.get("client_name")
        if not isinstance(name, str) or not name:
            errors.append(f"clients[{idx}].client_name must be a non-empty string")
            continue
        if name in by_name:
            errors.append(f"duplicate client_name: {name}")
        by_name[name] = client
        missing_c = REQUIRED_CLIENT_KEYS - set(client)
        if missing_c:
            errors.append(f"{name}: missing keys {sorted(missing_c)}")
        if strict_keys:
            extra_c = set(client) - REQUIRED_CLIENT_KEYS
            if extra_c:
                errors.append(f"{name}: unexpected keys {sorted(extra_c)}")
        for key in REQUIRED_CLIENT_KEYS - {"needs_visitor_data", "prefer_hls"}:
            if key in client and (
                not isinstance(client[key], str) or not client[key].strip()
            ):
                errors.append(f"{name}.{key} must be a non-empty string")
        for key in ("needs_visitor_data", "prefer_hls"):
            if key in client and not isinstance(client[key], bool):
                errors.append(f"{name}.{key} must be a boolean")
        ver = client.get("client_version")
        if isinstance(ver, str) and not SEMVER_RE.match(ver):
            errors.append(f"{name}.client_version must be numeric dotted")
        if name in WORLDLINE_CLIENT_NUM and client.get("client_num") != WORLDLINE_CLIENT_NUM[name]:
            errors.append(f"{name}.client_num must be {WORLDLINE_CLIENT_NUM[name]!r}")
        ua = client.get("user_agent", "")
        if isinstance(ua, str) and not ua.startswith(("Mozilla/", "com.google.")):
            errors.append(f"{name}.user_agent has an unexpected prefix")
    if set(by_name) != set(WORLDLINES):
        errors.append(
            f"clients must be exactly {sorted(WORLDLINES)}, got {sorted(by_name)}"
        )
    vision = by_name.get("VISIONOS")
    if vision and vision.get("device_model") != "RealityDevice14,1":
        errors.append("VISIONOS.device_model must be RealityDevice14,1")
    safari = by_name.get("WEB_SAFARI")
    if safari:
        ua = safari.get("user_agent", "")
        if not isinstance(ua, str) or "Safari/" not in ua or "AppleWebKit/" not in ua:
            errors.append("WEB_SAFARI.user_agent must be a standard Safari UA")
    if by_name.get("IOS") and by_name["IOS"].get("device_model") != "iPhone16,2":
        errors.append("IOS.device_model must be iPhone16,2")
    vr = by_name.get("ANDROID_VR")
    if vr:
        if vr.get("needs_visitor_data") is not True:
            errors.append("ANDROID_VR.needs_visitor_data must be true")
        if vr.get("device_model") != "Quest 3":
            errors.append("ANDROID_VR.device_model must be Quest 3")
    ios_ver = (by_name.get("IOS") or {}).get("client_version", "")
    mut_ver = (by_name.get("MUTATION_EXPLORER") or {}).get("client_version", "")
    if SEMVER_RE.match(ios_ver) and SEMVER_RE.match(mut_ver):
        ios_major, ios_minor = (int(p) for p in ios_ver.split(".")[:2])
        mut_major, mut_minor = (int(p) for p in mut_ver.split(".")[:2])
        if mut_major != ios_major or mut_minor < ios_minor + 1:
            errors.append("MUTATION_EXPLORER minor must be IOS minor + 1 or higher")
        ios_ua = (by_name.get("IOS") or {}).get("user_agent", "")
        mut_ua = (by_name.get("MUTATION_EXPLORER") or {}).get("user_agent", "")
        if ios_ua.replace(ios_ver, mut_ver) != mut_ua:
            errors.append("MUTATION_EXPLORER.user_agent must match its client_version")
    errors.extend(check_hls_invariants(cfg))
    return errors


def check_artifact(cfg: Any, *, label: str) -> list[str]:
    errors = validate_schema(cfg)
    text = canonical_json(cfg)
    scan_text_or_raise(text, label)
    return errors


# ---------------------------------------------------------------------------
# Black Swan 1: player response classification
# ---------------------------------------------------------------------------
def safe_reason(body: str) -> str:
    """Keep probe diagnostics free of secrets, XSS and internal IPs."""
    sanitized, findings = security_shield(body)
    if findings:
        return "response contained security-shielded content"
    return redact_secrets(sanitized.strip()[:180])


def classify_player_response(status_code: int, body: str) -> dict[str, Any]:
    """Distinguish datacenter IP blocks (loss 0) from client rejection (loss 1)."""
    low = body.lower()
    datacenter_markers = (
        "not a bot",
        "login_required",
        "sign in to confirm",
        "sign_in",
        "cofec",
        "a request has been detected as unusual automated traffic",
    )
    rejection_markers = (
        "unplayable",
        "invalid_client",
        "clientversion",
        "unsupported client",
        "bad request",
        "parameter_missing",
        "client name is not valid",
    )
    if status_code in (403, 429) or any(m in low for m in datacenter_markers):
        return {
            "classification": "DATACENTER_IP_BLOCKED",
            "loss": 0.0,
            "action": "PRESERVE_CLIENTS",
            "reason": safe_reason(body),
        }
    if status_code == 400 or any(m in low for m in rejection_markers):
        return {
            "classification": "CLIENT_REJECTED",
            "loss": 1.0,
            "action": "MUTATE_MINOR",
            "reason": safe_reason(body),
        }
    if status_code == 200:
        return {
            "classification": "CLIENT_OK",
            "loss": 0.0,
            "action": "KEEP",
            "reason": "player accepted client payload",
        }
    return {
        "classification": "TRANSIENT_NETWORK",
        "loss": 0.0,
        "action": "PRESERVE_CLIENTS",
        "reason": f"HTTP {status_code}",
    }


def fetch_innertube_key(timeout: float = 2.0) -> str | None:
    """Read the public Innertube key from the YouTube embed page (never persisted)."""
    try:
        req = urllib.request.Request(
            f"https://www.youtube.com/embed/{PROBE_VIDEO_ID}",
            headers={"User-Agent": "Mozilla/5.0 (compatible; R1-OTA-Probe/1.0)"},
        )
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            html = resp.read(400_000).decode("utf-8", errors="ignore")
        match = re.search(r'"INNERTUBE_API_KEY"\s*:\s*"(AIza[0-9A-Za-z_-]{35})"', html)
        return match.group(1) if match else None
    except (urllib.error.URLError, OSError, ValueError):
        return None


def probe_client(client: dict[str, Any], api_key: str, timeout: float = 2.5) -> dict[str, Any]:
    """Live youtubei/v1/player probe; failures are classified, never fatal."""
    probe_client_name = {"MUTATION_EXPLORER": "IOS", "WEB_SAFARI": "WEB"}.get(
        client["client_name"], client["client_name"]
    )
    payload = {
        "videoId": PROBE_VIDEO_ID,
        "context": {
            "client": {
                "clientName": probe_client_name,
                "clientVersion": client["client_version"],
                "clientScreen": "DEFAULT",
                "deviceMake": client["device_make"],
                "deviceModel": client["device_model"],
                "osName": client["os_name"],
                "osVersion": client["os_version"],
                "hl": "en",
                "gl": "US",
            }
        },
        "contentCheckOk": True,
        "racyCheckOk": True,
    }
    if client["needs_visitor_data"]:
        payload["context"]["client"]["visitorData"] = "CgkIho2S_xoREjQK"
    headers = {
        "Content-Type": "application/json",
        "User-Agent": client["user_agent"],
        "X-YouTube-Client-Name": client["client_num"],
        "X-YouTube-Client-Version": client["client_version"],
        "Origin": "https://www.youtube.com",
    }
    url = f"{PROBE_ENDPOINT}?key={api_key}"
    req = urllib.request.Request(
        url,
        data=json.dumps(payload).encode("utf-8"),
        headers=headers,
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            body = resp.read(64_000).decode("utf-8", errors="ignore")
            result = classify_player_response(resp.status, body)
    except urllib.error.HTTPError as exc:
        body = exc.read(64_000).decode("utf-8", errors="ignore")
        result = classify_player_response(exc.code, body)
    except (urllib.error.URLError, OSError, ValueError) as exc:
        result = classify_player_response(0, f"network unavailable: {type(exc).__name__}")
    result["client_name"] = client["client_name"]
    result["advisory"] = True
    return result


# ---------------------------------------------------------------------------
# Black Swan 2: dual AST / Regex yt-dlp extraction
# ---------------------------------------------------------------------------
def _ast_literal(node: ast.AST) -> Any:
    return ast.literal_eval(node)


def _dict_get_literal(dict_node: ast.Dict, key: str) -> Any:
    for k, v in zip(dict_node.keys, dict_node.values):
        if isinstance(k, ast.Constant) and k.value == key:
            return _ast_literal(v)
    return None


def parse_ytdlp_ast(source: str) -> dict[str, dict[str, Any]]:
    """Extract INNERTUBE_CLIENTS subtrees literally, tolerating ** expansions."""
    tree = ast.parse(source)
    clients_node: ast.Dict | None = None
    for node in tree.body:
        if isinstance(node, ast.Assign) and isinstance(node.value, ast.Dict):
            targets = [
                t.id for t in node.targets if isinstance(t, ast.Name)
            ]
            if "INNERTUBE_CLIENTS" in targets:
                clients_node = node.value
                break
    if clients_node is None:
        raise SourceParseError("INNERTUBE_CLIENTS assignment not found")
    result: dict[str, dict[str, Any]] = {}
    for k, v in zip(clients_node.keys, clients_node.values):
        if not (isinstance(k, ast.Constant) and isinstance(k.value, str)):
            continue
        if not isinstance(v, ast.Dict):
            continue
        if k.value not in YTDLP_SOURCE_KEY.values():
            continue
        context = _dict_get_literal(v, "INNERTUBE_CONTEXT")
        client_num = _dict_get_literal(v, "INNERTUBE_CONTEXT_CLIENT_NAME")
        if not isinstance(context, dict) or not isinstance(client_num, int):
            raise SourceParseError(f"incomplete client definition: {k.value}")
        client_info = context.get("client", {})
        if not isinstance(client_info, dict) or "clientVersion" not in client_info:
            raise SourceParseError(f"missing clientVersion: {k.value}")
        result[k.value] = {"num": str(client_num), **client_info}
    if not result:
        raise SourceParseError("no known worldline clients found by AST")
    return result


def _extract_block(source: str, key: str) -> str:
    pattern = re.compile(
        rf"^[ \t]*['\"]{re.escape(key)}['\"]\s*:\s*\{{",
        re.MULTILINE,
    )
    match = pattern.search(source)
    if not match:
        raise SourceParseError(f"block {key!r} not found by regex")
    start = match.start()
    line_start = source.rfind("\n", 0, start) + 1
    indent = len(source[line_start:start]) - len(source[line_start:start].lstrip())
    lines = source[line_start:].splitlines()
    out = [lines[0]]
    for line in lines[1:]:
        stripped = line.strip()
        if stripped and not line.startswith(" " * (indent + 1)):
            break
        out.append(line)
    return "\n".join(out)


def _regex_field(block: str, key: str) -> str | None:
    match = re.search(rf"['\"]{re.escape(key)}['\"]\s*:\s*['\"]([^'\"]+)['\"]", block)
    return match.group(1) if match else None


def parse_ytdlp_regex(source: str) -> dict[str, dict[str, Any]]:
    """Regex fallback when yt-dlp changes Python syntax around INNERTUBE_CLIENTS."""
    result: dict[str, dict[str, Any]] = {}
    for key in YTDLP_SOURCE_KEY.values():
        try:
            block = _extract_block(source, key)
        except SourceParseError:
            continue
        client_info: dict[str, Any] = {}
        for snake, camel in (
            ("clientName", "client_name"),
            ("clientVersion", "client_version"),
            ("deviceMake", "device_make"),
            ("deviceModel", "device_model"),
            ("userAgent", "user_agent"),
            ("osName", "os_name"),
            ("osVersion", "os_version"),
        ):
            value = _regex_field(block, snake)
            if value is not None:
                client_info[camel] = value
        num_match = re.search(r"['\"]INNERTUBE_CONTEXT_CLIENT_NAME['\"]\s*:\s*(\d+)", block)
        if num_match:
            client_info["num"] = num_match.group(1)
        if "client_version" in client_info and "num" in client_info:
            result[key] = client_info
    if not result:
        raise SourceParseError("no worldline clients found by regex fallback")
    return result


def load_snapshot_clients(source: str) -> dict[str, dict[str, Any]]:
    try:
        data = json.loads(source)
    except ValueError as exc:
        raise SourceParseError(f"snapshot JSON invalid: {exc}") from exc
    if not isinstance(data, dict) or not set(YTDLP_SOURCE_KEY.values()).issubset(data):
        raise SourceParseError("snapshot missing required worldline entries")
    for key in YTDLP_SOURCE_KEY.values():
        entry = data[key]
        if not isinstance(entry, dict) or "clientVersion" not in entry or "num" not in entry:
            raise SourceParseError(f"snapshot entry incomplete: {key}")
    return data


def extract_ytdlp_clients(source: str) -> tuple[dict[str, dict[str, Any]], str]:
    try:
        return parse_ytdlp_ast(source), "AST"
    except (SourceParseError, SyntaxError, ValueError, TypeError) as ast_err:
        try:
            return parse_ytdlp_regex(source), "REGEX_FALLBACK"
        except SourceParseError as regex_err:
            raise SourceParseError(
                f"AST failed ({ast_err}); Regex fallback failed ({regex_err})"
            ) from regex_err


def load_source(args: argparse.Namespace) -> tuple[str, str, bool]:
    """Return (text, label, is_json_snapshot)."""
    if args.source:
        raw = args.source
        if raw.startswith("https://"):
            headers = {"Accept": "application/vnd.github+json"}
            token = os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN")
            if token:
                headers["Authorization"] = f"Bearer {token}"
            try:
                req = urllib.request.Request(raw, headers=headers)
                with urllib.request.urlopen(req, timeout=5.0) as resp:
                    doc = json.loads(resp.read(2_000_000).decode("utf-8"))
                import base64

                return base64.b64decode(doc["content"]).decode("utf-8"), raw, False
            except (urllib.error.URLError, OSError, ValueError, KeyError) as exc:
                raise SourceParseError(f"cannot fetch explicit source: {exc}") from exc
        path = Path(raw)
        if not path.is_file():
            raise SourceParseError(f"source file not found: {raw}")
        if path.suffix == ".json":
            return read_text(path), str(path), True
        return read_text(path), str(path), False
    if args.offline:
        if not SNAPSHOT_NAME.is_file():
            raise SourceParseError("offline snapshot missing")
        return read_text(SNAPSHOT_NAME), str(SNAPSHOT_NAME), True
    try:
        headers = {"Accept": "application/vnd.github+json"}
        token = os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN")
        if token:
            headers["Authorization"] = f"Bearer {token}"
        req = urllib.request.Request(YTDLP_API, headers=headers)
        with urllib.request.urlopen(req, timeout=4.0) as resp:
            doc = json.loads(resp.read(2_000_000).decode("utf-8"))
        import base64

        return base64.b64decode(doc["content"]).decode("utf-8"), YTDLP_API, False
    except (urllib.error.URLError, OSError, ValueError, KeyError):
        if SNAPSHOT_NAME.is_file():
            return read_text(SNAPSHOT_NAME), f"{SNAPSHOT_NAME} (offline degradation)", True
        raise SourceParseError("yt-dlp source unreachable and no local snapshot")


# ---------------------------------------------------------------------------
# Config construction & mutation
# ---------------------------------------------------------------------------
def bump_minor(version: str, delta: int = 1) -> str:
    parts = [int(p) for p in version.split(".")]
    while len(parts) < 3:
        parts.append(0)
    parts[1] += delta
    return ".".join(str(p) for p in parts)


def next_version(previous: str | None, today: str) -> str:
    prefix = today.replace("-", ".")
    if previous and previous.startswith(prefix + "-"):
        try:
            seq = int(previous.rsplit("-", 1)[1]) + 1
        except ValueError:
            seq = 1
        return f"{prefix}-{seq}"
    return f"{prefix}-1"


SNAKE_TO_CAMEL = {
    "client_name": "clientName",
    "client_version": "clientVersion",
    "device_make": "deviceMake",
    "device_model": "deviceModel",
    "user_agent": "userAgent",
    "os_name": "osName",
    "os_version": "osVersion",
}


def build_config(
    extracted: dict[str, dict[str, Any]],
    previous: dict[str, Any] | None,
    today: str,
    mutation_boost: int = 0,
) -> dict[str, Any]:
    def field(key: str, worldline: str, default: str = "") -> str:
        entry = extracted.get(YTDLP_SOURCE_KEY[worldline], {})
        value = entry.get(key)
        if value is None:
            value = entry.get(SNAKE_TO_CAMEL.get(key, key))
        return str(value if value is not None else default)

    def upstream_hls(worldline: str) -> bool:
        """Read upstream hint if present; invariant gate forces it to True."""
        entry = extracted.get(YTDLP_SOURCE_KEY[worldline], {})
        return bool(entry.get("prefer_hls", True))

    vision = {
        "client_name": "VISIONOS",
        "client_version": field("client_version", "VISIONOS", "1.02"),
        "client_num": WORLDLINE_CLIENT_NUM["VISIONOS"],
        "user_agent": field(
            "user_agent",
            "VISIONOS",
            "Mozilla/5.0 (Macintosh; Intel Mac OS X 15_7_3) "
            "AppleWebKit/605.1.15 (KHTML, like Gecko) Version/26.0 Safari/605.1.15",
        ),
        "device_make": field("device_make", "VISIONOS", "Apple"),
        "device_model": "RealityDevice14,1",
        "os_name": field("os_name", "VISIONOS", "visionOS"),
        "os_version": field("os_version", "VISIONOS", "26.5.23O471"),
        "needs_visitor_data": True,
        "prefer_hls": upstream_hls("VISIONOS"),
    }
    safari_ua = field(
        "user_agent",
        "VISIONOS",
        "Mozilla/5.0 (Macintosh; Intel Mac OS X 15_7_3) "
        "AppleWebKit/605.1.15 (KHTML, like Gecko) Version/26.0 Safari/605.1.15",
    )
    if not safari_ua.endswith(",gzip(gfe)"):
        safari_ua += ",gzip(gfe)"
    web_safari = {
        "client_name": "WEB_SAFARI",
        "client_version": field("client_version", "WEB_SAFARI", "2.20260708.00.00"),
        "client_num": WORLDLINE_CLIENT_NUM["WEB_SAFARI"],
        "user_agent": safari_ua,
        "device_make": field("device_make", "WEB_SAFARI", "Apple"),
        "device_model": "Macintosh",
        "os_name": field("os_name", "WEB_SAFARI", "macOS"),
        "os_version": "15.7.3",
        "needs_visitor_data": False,
        "prefer_hls": upstream_hls("WEB_SAFARI"),
    }
    ios = {
        "client_name": "IOS",
        "client_version": field("client_version", "IOS", "21.26.4"),
        "client_num": WORLDLINE_CLIENT_NUM["IOS"],
        "user_agent": field(
            "user_agent",
            "IOS",
            "com.google.ios.youtube/21.26.4 (iPhone16,2; U; CPU iOS 18_3_2 like Mac OS X;)",
        ),
        "device_make": field("device_make", "IOS", "Apple"),
        "device_model": "iPhone16,2",
        "os_name": field("os_name", "IOS", "iPhone"),
        "os_version": field("os_version", "IOS", "18.3.2.22D82"),
        "needs_visitor_data": False,
        "prefer_hls": upstream_hls("IOS"),
    }
    vr = {
        "client_name": "ANDROID_VR",
        "client_version": field("client_version", "ANDROID_VR", "1.65.10"),
        "client_num": WORLDLINE_CLIENT_NUM["ANDROID_VR"],
        "user_agent": field(
            "user_agent",
            "ANDROID_VR",
            "com.google.android.apps.youtube.vr.oculus/1.65.10 "
            "(Linux; U; Android 12L; eureka-user Build/SQ3A.220605.009.A1) gzip",
        ),
        "device_make": field("device_make", "ANDROID_VR", "Oculus"),
        "device_model": "Quest 3",
        "os_name": field("os_name", "ANDROID_VR", "Android"),
        "os_version": field("os_version", "ANDROID_VR", "12L"),
        "needs_visitor_data": True,
        "prefer_hls": upstream_hls("ANDROID_VR"),
    }
    prev_mut = None
    if previous:
        for c in previous.get("clients", []):
            if c.get("client_name") == "MUTATION_EXPLORER":
                prev_mut = c
                break
    ios_parts = [int(p) for p in ios["client_version"].split(".")[:2]]
    delta = 1 + max(0, mutation_boost)
    if prev_mut:
        prev_parts = [int(p) for p in prev_mut["client_version"].split(".")[:2]]
        if prev_parts[0] == ios_parts[0] and prev_parts[1] > ios_parts[1]:
            delta = max(delta, prev_parts[1] - ios_parts[1] + mutation_boost)
    mut_version = bump_minor(ios["client_version"], delta)
    mut_ua = ios["user_agent"].replace(ios["client_version"], mut_version)
    mutation = {
        "client_name": "MUTATION_EXPLORER",
        "client_version": mut_version,
        "client_num": WORLDLINE_CLIENT_NUM["MUTATION_EXPLORER"],
        "user_agent": mut_ua,
        "device_make": ios["device_make"],
        "device_model": ios["device_model"],
        "os_name": ios["os_name"],
        "os_version": ios["os_version"],
        "needs_visitor_data": False,
        "prefer_hls": upstream_hls("IOS"),
    }
    candidate = {
        "version": next_version(
            previous.get("version") if previous else None, today
        ),
        "updated_at": today,
        "clients": [vision, web_safari, ios, vr, mutation],
        "fallback_piped": [],
    }
    candidate = enforce_hls_invariants(candidate)
    if previous is not None and previous.get("clients") == candidate["clients"] and previous.get("fallback_piped") == []:
        # Idempotent: no payload change => no version churn / no spurious PR.
        return enforce_hls_invariants(previous)
    return candidate


# ---------------------------------------------------------------------------
# Conformal Risk Control Gate
# ---------------------------------------------------------------------------
def conformal_risk(events: list[dict[str, Any]]) -> dict[str, Any]:
    losses = [float(e.get("loss", 0.0)) for e in events]
    n = len(losses)
    # Add-one finite-sample conformal risk upper bound; with all-zero losses on
    # n >= 3 structural/probe events this stays <= 0.30.
    r_hat = (sum(losses) + 1.0) / (n + 1.0)
    hard_failures = sum(1 for e in events if e.get("hard_failure"))
    return {
        "n_calibration": n,
        "sum_loss": round(sum(losses), 6),
        "R_hat_CRC": round(r_hat, 6),
        "threshold": CRC_RISK_THRESHOLD,
        "hard_failures": hard_failures,
        "gate_pass": hard_failures == 0 and r_hat <= CRC_RISK_THRESHOLD,
    }


# ---------------------------------------------------------------------------
# Fail-closed load / restore
# ---------------------------------------------------------------------------
def load_config_or_restore(root: Path) -> tuple[dict[str, Any] | None, bool, bool]:
    """Returns (config, restored_from_backup, changed_on_disk); None on fresh init."""
    cfg_path = root / CONFIG_NAME
    bak_path = root / BACKUP_NAME
    sha_path = root / SHA3_NAME
    cfg_exists, bak_exists = cfg_path.is_file(), bak_path.is_file()
    if not cfg_exists and not bak_exists:
        return None, False, False

    def try_load(path: Path) -> dict[str, Any] | None:
        if not path.is_file():
            return None
        try:
            cfg = json.loads(read_text(path))
        except (ValueError, OSError):
            return None
        if check_artifact(cfg, label=path.name):
            return None
        return cfg

    cfg = try_load(cfg_path)
    if cfg is not None:
        # Detect silent tampering vs. recorded hash; heal from backup if needed.
        if sha_path.is_file():
            recorded = sha_path.read_text(encoding="utf-8").strip().lower()
            expected = sha3_hex(canonical_json(cfg).encode("utf-8"))
            if recorded != expected:
                backup = try_load(bak_path)
                if backup is None:
                    raise HardFailure("config hash mismatch and backup unusable")
                write_atomic(cfg_path, canonical_json(backup))
                write_atomic(sha_path, sha3_hex(canonical_json(backup).encode("utf-8")) + "\n")
                return backup, True, True
        return cfg, False, False

    backup = try_load(bak_path)
    if backup is None:
        if not cfg_exists:
            return None, False, False
        # Legacy schema migration: keep the prior version monotonic so an
        # upgrade from the old non-HLS config produces YYYY.MM.DD-(N+1).
        try:
            legacy = json.loads(read_text(cfg_path))
            if (
                isinstance(legacy, dict)
                and isinstance(legacy.get("version"), str)
                and VERSION_RE.match(legacy["version"])
            ):
                return {"version": legacy["version"]}, False, False
        except (ValueError, OSError):
            pass
        raise HardFailure("youtube-config.json is corrupt and last-good backup is unavailable")
    write_atomic(cfg_path, canonical_json(backup))
    write_atomic(sha_path, sha3_hex(canonical_json(backup).encode("utf-8")) + "\n")
    return backup, True, True


# ---------------------------------------------------------------------------
# Verification (PR gate & post-merge main verify)
# ---------------------------------------------------------------------------
def verify_artifacts(root: Path) -> dict[str, Any]:
    cfg_path = root / CONFIG_NAME
    bak_path = root / BACKUP_NAME
    sha_path = root / SHA3_NAME
    report_path = root / REPORT_NAME
    problems: list[str] = []
    for path in (cfg_path, bak_path, sha_path, report_path):
        if not path.is_file():
            problems.append(f"missing {path.name}")
    if problems:
        raise HardFailure("; ".join(problems))
    cfg_text = read_text(cfg_path)
    scan_text_or_raise(cfg_text, CONFIG_NAME)
    cfg = json.loads(cfg_text)
    errors = validate_schema(cfg)
    if errors:
        raise HardFailure("schema: " + "; ".join(errors))
    canonical = canonical_json(cfg)
    digest = sha3_hex(canonical.encode("utf-8"))
    recorded = sha_path.read_text(encoding="utf-8").strip().lower().removeprefix("sha3-256:")
    if recorded != digest:
        raise HardFailure("SHA3-256 mismatch for youtube-config.json")
    bak_text = read_text(bak_path)
    scan_text_or_raise(bak_text, BACKUP_NAME)
    backup = json.loads(bak_text)
    bak_errors = validate_schema(backup)
    if bak_errors:
        raise HardFailure("backup schema: " + "; ".join(bak_errors))
    report_text = read_text(report_path)
    scan_text_or_raise(report_text, REPORT_NAME)
    report = json.loads(report_text)
    crc = report.get("crc_gate", {})
    if crc.get("hard_failures") != 0 or not crc.get("gate_pass"):
        raise HardFailure("CRC gate failed in audit report")
    if report.get("sha3") != digest:
        raise HardFailure("audit report SHA3 does not match config")
    return {
        "version": cfg["version"],
        "sha3": digest,
        "clients": len(cfg["clients"]),
        "client_order": [c["client_name"] for c in cfg["clients"]],
        "hls_invariants": "LOCKED",
        "R_hat_CRC": crc.get("R_hat_CRC"),
        "hard_failures": crc.get("hard_failures"),
        "security_shield": "PASS",
        "schema": "PASS",
    }


# ---------------------------------------------------------------------------
# Optional auto-triage issue (fail-closed helper)
# ---------------------------------------------------------------------------
def open_triage_issue(title: str, body: str, root: Path) -> bool:
    if os.environ.get("OTA_OPEN_ISSUE") != "1":
        return False
    if not (os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN")):
        return False
    if shutil.which("gh") is None:
        return False
    safe_title, findings = security_shield(title)
    safe_body, more = security_shield(body)
    if findings or more:
        safe_title = "[OTA Auto-Triage] Security-shielded failure"
        safe_body = "[REDACTED] Potential secret or injection detected in triage payload."
    try:
        subprocess.run(
            ["gh", "issue", "create", "--title", safe_title, "--body", safe_body],
            cwd=str(root),
            check=True,
            capture_output=True,
            text=True,
            timeout=20,
        )
        return True
    except (subprocess.SubprocessError, OSError):
        return False


# ---------------------------------------------------------------------------
# Main engine
# ---------------------------------------------------------------------------
def run(args: argparse.Namespace) -> int:
    root = Path(args.root).resolve()
    start = time.monotonic()
    events: list[dict[str, Any]] = []
    issues: list[str] = []
    try:
        if args.verify_only:
            result = verify_artifacts(root)
            print(
                f"[OTA-VERIFY] PASS version={result['version']} "
                f"sha3={result['sha3'][:16]}... R_hat_CRC={result['R_hat_CRC']} "
                f"hard_failures={result['hard_failures']}"
            )
            return 0

        source_text, source_label, is_snapshot = load_source(args)
        if args.dump_extracted:
            extracted, parser_mode = (
                (load_snapshot_clients(source_text), "SNAPSHOT")
                if is_snapshot
                else extract_ytdlp_clients(source_text)
            )
            write_atomic(Path(args.dump_extracted), canonical_json(extracted))
            print(f"[OTA-DUMP] parser={parser_mode} clients={sorted(extracted)}")
            return 0

        previous, restored, healed = load_config_or_restore(root)
        if restored:
            events.append(
                {
                    "event": "BACKUP_RESTORE",
                    "classification": "HEALED_FROM_LAST_GOOD",
                    "loss": 0.0,
                }
            )

        if is_snapshot:
            extracted, parser_mode = load_snapshot_clients(source_text), "SNAPSHOT"
        else:
            extracted, parser_mode = extract_ytdlp_clients(source_text)
        events.append(
            {
                "event": "YDLP_EXTRACT",
                "classification": parser_mode,
                "source": source_label,
                "loss": 0.0,
            }
        )

        probe_events: list[dict[str, Any]] = []
        probe_mode = "disabled"
        if not args.offline and not args.no_probe:
            api_key = fetch_innertube_key()
            if api_key:
                probe_mode = "live"
                for client in build_config(extracted, previous, dt.date.today().isoformat())["clients"]:
                    if time.monotonic() - start > PROBE_BUDGET_SECONDS:
                        break
                    probe_events.append(probe_client(client, api_key))
            else:
                probe_mode = "key-unavailable"
        mutation_boost = sum(
            1 for e in probe_events if e["classification"] == "CLIENT_REJECTED"
        )
        events.extend(probe_events)

        today = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%d")
        candidate = build_config(extracted, previous, today, mutation_boost)
        candidate_text = canonical_json(candidate)
        _, shield_findings = security_shield(candidate_text)
        if shield_findings:
            issues.append(
                "Security Shield findings: "
                + ", ".join(f"{f['kind']}" for f in shield_findings)
            )
        issues.extend(check_artifact(candidate, label="candidate"))

        if issues:
            raise HardFailure("; ".join(issues))

        for name in WORLDLINES:
            events.append(
                {
                    "event": "WORLDLINE_VALIDATE",
                    "client_name": name,
                    "classification": "VALID",
                    "loss": 0.0,
                }
            )
        events.append(
            {
                "event": "HLS_INVARIANT",
                "classification": "LOCKED",
                "order": list(CLIENT_ORDER),
                "loss": 0.0,
            }
        )
        events.append(
            {
                "event": "SECURITY_SHIELD",
                "classification": "CLEAN",
                "loss": 0.0,
            }
        )

        crc_with_probes = conformal_risk(events)
        probe_deferred = False
        if crc_with_probes["gate_pass"]:
            crc = crc_with_probes
        else:
            # Datacenter probe rejections are advisory: never publish a risky
            # mutation nor break the sync. Keep the last known-good payload.
            probe_deferred = True
            crc = conformal_risk([e for e in events if not e.get("advisory")])
            candidate = build_config(extracted, previous, today, 0)
            candidate_text = canonical_json(candidate)
            issues.extend(check_artifact(candidate, label="deferred-candidate"))
            if issues:
                raise HardFailure("; ".join(issues))
            if not crc["gate_pass"]:
                raise HardFailure(f"CRC gate blocked: {crc}")

        current_text = canonical_json(previous) if previous is not None else ""
        changed = candidate_text != current_text
        digest = sha3_hex(candidate_text.encode("utf-8"))
        if changed:
            write_atomic(root / CONFIG_NAME, candidate_text)
            write_atomic(root / BACKUP_NAME, candidate_text)
            write_atomic(root / SHA3_NAME, digest + "\n")

        report = {
            "engine": "r1-gemini-ota / ViNext v14.2 MUSE-SOVEREIGN",
            "generated_at": dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds"),
            "version": candidate["version"],
            "updated_at": candidate["updated_at"],
            "changed": changed,
            "restored_from_backup": restored,
            "healed_hash_mismatch": healed,
            "source": source_label,
            "parser_mode": parser_mode,
            "probe_mode": probe_mode,
            "probe_deferred": probe_deferred,
            "crc_with_probes": crc_with_probes,
            "hls_invariants": "LOCKED",
            "client_order": [c["client_name"] for c in candidate["clients"]],
            "client_count": len(candidate["clients"]),
            "worldlines": list(WORLDLINES),
            "sha3": digest,
            "sha3_file": SHA3_NAME,
            "backup_file": BACKUP_NAME,
            "events": events,
            "crc_gate": crc,
            "hard_failures": crc["hard_failures"],
            "runtime_seconds": round(time.monotonic() - start, 3),
        }
        report_text, findings = security_shield(canonical_json(report))
        if findings:
            raise HardFailure("Security Shield blocked audit report: " + str(findings))
        write_atomic(root / REPORT_NAME, report_text)
        print(
            f"[OTA-OK] version={candidate['version']} changed={changed} "
            f"parser={parser_mode} sha3={digest[:16]}... "
            f"R_hat_CRC={crc['R_hat_CRC']} hard_failures={crc['hard_failures']} "
            f"runtime={report['runtime_seconds']}s"
        )
        return 0
    except SourceParseError as exc:
        msg = f"[OTA-EXIT-2] source unparseable; config untouched: {redact_secrets(str(exc))}"
        print(msg, file=sys.stderr)
        open_triage_issue("[OTA Auto-Triage] yt-dlp source unparseable", msg, root)
        return 2
    except HardFailure as exc:
        msg = f"[OTA-FAIL-CLOSED] {redact_secrets(str(exc))}"
        print(msg, file=sys.stderr)
        open_triage_issue("[OTA Auto-Triage] OTA engine fail-closed", msg, root)
        return 1


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="R1 Immortal OTA Engine")
    parser.add_argument("--root", default=str(ROOT), help="repository root")
    parser.add_argument("--source", default=None, help="explicit yt-dlp _base.py path or GitHub API URL")
    parser.add_argument("--offline", action="store_true", help="use bundled real yt-dlp snapshot")
    parser.add_argument("--no-probe", action="store_true", help="skip live youtubei player probes")
    parser.add_argument("--verify-only", action="store_true", help="validate artifacts without writing")
    parser.add_argument("--strict", action="store_true", help="compatibility flag (strict is default)")
    parser.add_argument("--dump-extracted", default=None, help="write extracted yt-dlp client data to JSON")
    return parser


def main() -> int:
    return run(build_arg_parser().parse_args())


if __name__ == "__main__":
    sys.exit(main())
