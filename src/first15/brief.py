"""Incident-brief analysis over normalised Windows/Sysmon events."""

from __future__ import annotations

import base64
import binascii
import ipaddress
import math
import re
from collections import Counter, defaultdict
from collections.abc import Callable
from dataclasses import asdict, dataclass, field
from datetime import UTC, datetime, timedelta

from first15.events import Event

SEVERITY_POINTS = {"CRITICAL": 25, "HIGH": 10, "MEDIUM": 5, "LOW": 2, "INFO": 0}
_SEVERITY_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}

_OFFICE = {
    "winword.exe",
    "excel.exe",
    "powerpnt.exe",
    "outlook.exe",
    "visio.exe",
    "msaccess.exe",
    "onenote.exe",
}
_SCRIPT = {
    "powershell.exe",
    "pwsh.exe",
    "cmd.exe",
    "wscript.exe",
    "cscript.exe",
    "mshta.exe",
    "rundll32.exe",
    "regsvr32.exe",
}
_BROWSERS = {"chrome.exe", "firefox.exe", "msedge.exe", "iexplore.exe"}
_NET_SUSPICIOUS = {
    "powershell.exe": "HIGH",
    "pwsh.exe": "HIGH",
    "mshta.exe": "HIGH",
    "rundll32.exe": "HIGH",
    "regsvr32.exe": "MEDIUM",
    "certutil.exe": "MEDIUM",
    "bitsadmin.exe": "MEDIUM",
    "wscript.exe": "MEDIUM",
    "cscript.exe": "MEDIUM",
    "cmd.exe": "MEDIUM",
}
_INTERPRETERS = {
    "powershell.exe",
    "pwsh.exe",
    "cmd.exe",
    "mshta.exe",
    "rundll32.exe",
    "regsvr32.exe",
    "certutil.exe",
    "bitsadmin.exe",
    "wscript.exe",
    "cscript.exe",
}
_ADMIN_GROUPS = {
    "administrators",
    "domain admins",
    "enterprise admins",
    "schema admins",
}
_WRITABLE_SEGMENTS = {
    "temp",
    "tmp",
    "appdata",
    "public",
    "programdata",
    "downloads",
    "desktop",
}
_EXEC_EXTS = {
    ".exe",
    ".dll",
    ".scr",
    ".msi",
    ".bat",
    ".cmd",
    ".ps1",
    ".vbs",
    ".js",
    ".hta",
    ".com",
}
_PRIVATE_NETS = [
    ipaddress.ip_network(c)
    for c in (
        "10.0.0.0/8",
        "172.16.0.0/12",
        "192.168.0.0/16",
        "100.64.0.0/10",
        "127.0.0.0/8",
        "169.254.0.0/16",
        "0.0.0.0/8",
        "::1/128",
        "fc00::/7",
        "fe80::/10",
    )
]


@dataclass
class Config:
    burst_threshold: int = 10
    spray_threshold: int = 10
    window_hours: float = 24.0
    top_pairs: int = 10
    gap_minutes: float = 30.0
    lateral_threshold: int = 3


@dataclass
class Finding:
    severity: str
    code: str
    title: str
    section: str
    why: str
    evidence: list[str]
    action: str
    points: int = 0
    first_seen: str = ""

    def __post_init__(self) -> None:
        if not self.points:
            self.points = SEVERITY_POINTS.get(self.severity, 0)


@dataclass
class Analysis:
    summary: dict = field(default_factory=dict)
    findings: list[Finding] = field(default_factory=list)
    score: dict = field(default_factory=dict)
    process_pairs: list[dict] = field(default_factory=list)
    network_tops: list[dict] = field(default_factory=list)
    dns_tops: list[dict] = field(default_factory=list)
    logon_summary: list[dict] = field(default_factory=list)
    caveats: list[str] = field(default_factory=list)
    parse_errors: list[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {
            "summary": self.summary,
            "score": self.score,
            "findings": [asdict(f) for f in self.findings],
            "process_pairs": self.process_pairs,
            "network_tops": self.network_tops,
            "dns_tops": self.dns_tops,
            "logon_summary": self.logon_summary,
            "caveats": self.caveats,
            "parse_errors": self.parse_errors,
        }


def _first_token(path: str) -> str:
    text = (path or "").strip()
    if text.startswith('"'):
        end = text.find('"', 1)
        if end > 0:
            return text[1:end]
    return text.strip('"')


def basename(path: str) -> str:
    return re.split(r"[\\/]", _first_token(path))[-1].lower()


def segments(path: str) -> list[str]:
    return [s.lower() for s in re.split(r"[\\/]+", _first_token(path)) if s]


def in_writable_dir(path: str) -> bool:
    # "%PUBLIC%\x.exe" (service ImagePath values use env vars) counts too.
    return any(seg.strip("%") in _WRITABLE_SEGMENTS for seg in segments(path))


def is_private_ip(ip: str) -> bool:
    try:
        addr = ipaddress.ip_address(ip.strip())
    except ValueError:
        return True  # unknown text: do not claim it is external
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        addr = addr.ipv4_mapped
    if addr.is_loopback or addr.is_link_local or addr.is_multicast or addr.is_unspecified:
        return True
    return any(addr.version == net.version and addr in net for net in _PRIVATE_NETS)


def _stamp(ev: Event) -> str:
    return ev.timestamp.isoformat() if ev.timestamp else (ev.timestamp_raw or "?")


def _line(ev: Event, *bits: str) -> str:
    computer = re.sub(r"[\x00-\x1f\x7f]+", " ", ev.computer or "")
    host = f" on {computer}" if computer else ""
    detail = " ".join(b for b in bits if b)
    detail = re.sub(r"[\x00-\x1f\x7f]+", " ", detail)
    return f"{_stamp(ev)} [{ev.event_id}]{host}" + (f" {detail}" if detail else "")


def _truncate(text: str, limit: int = 240) -> str:
    flat = re.sub(r"\s+", " ", re.sub(r"[\x00-\x1f\x7f]", " ", text or "")).strip()
    return flat if len(flat) <= limit else flat[: limit - 3] + "..."


def _is_rc4(raw: str) -> bool:
    # Exporters write the type as 0x17, 23, "RC4" or "RC4-HMAC". Normalise
    # separators away and match whole values, not substrings.
    text = re.sub(r"[^a-z0-9]", "", (raw or "").strip().lower())
    if text in {"0x17", "23", "rc4", "rc4hmac", "rc4hmacnt", "rc4hmacmd5"}:
        return True
    return text.startswith("rc4hmac")


def _decode_encoded(token: str) -> str:
    padded = token.strip() + "=" * (-len(token.strip()) % 4)
    try:
        raw = base64.b64decode(padded, validate=False)
    except (binascii.Error, ValueError):
        return ""
    # PowerShell -EncodedCommand is UTF-16LE by specification. Score both
    # decodings by ASCII-printable share so UTF-8 payloads are not rendered
    # as CJK text decoded under the wrong encoding.
    best = ""
    best_score = 0.0
    for enc in ("utf-16-le", "utf-8"):
        try:
            text = raw.decode(enc)
        except UnicodeDecodeError:
            continue
        if not text:
            continue
        score = sum(1 for ch in text if 32 <= ord(ch) <= 126 or ch in "\r\n\t") / len(text)
        if score > best_score:
            best, best_score = text, score
    return _truncate(best, 220) if best_score > 0.8 else ""


def _encoded_token(command_line: str) -> str | None:
    # 12 base64 chars is a 8-byte UTF-16LE payload ("exit" with padding).
    # The dash must not be glued to a word character: ">-enc" in task XML
    # counts, "file-enc" does not.
    match = re.search(
        r"(?i)(?:^|[^A-Za-z0-9])-(?:encodedcommand|enc|ec|e)(?:\s+|=)[\"']?"
        r"([A-Za-z0-9+/=_-]{12,})",
        command_line or "",
    )
    return match.group(1) if match else None


def _has_encoded_flag(text: str) -> bool:
    return (
        re.search(r"(?i)(?:^|[^A-Za-z0-9])-(?:encodedcommand|enc|ec|e)(?:\s|=)", text or "")
        is not None
    )


def _entropy(text: str) -> float:
    if not text:
        return 0.0
    counts = Counter(text)
    n = len(text)
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


def _is_sysmon(ev: Event) -> bool:
    # Event IDs 1/3/7/8/10/11/13/19-22 are Sysmon only in the Sysmon channel. An
    # export that names Security/System/Application is saying these numbers
    # mean something else; an export with no channel gets the ID-only reading.
    channel = (ev.channel or ev.get("Channel") or "").strip().lower()
    provider = ev.get("Provider").strip().lower()
    if "sysmon" in channel or "sysmon" in provider:
        return True
    if "security-auditing" in channel or "security-auditing" in provider:
        return False
    if channel.startswith("microsoft-windows-security"):
        return False
    if not channel and not provider:
        return True
    return channel not in {"security", "system", "application"}


def _norm_source(raw: str) -> str:
    # 4624/4625 carry "-" (and a zero port) for local logons, and some
    # exporters simply omit IpAddress. Neither is a network source, so it
    # must not correlate a failure run from one place with a success from
    # another.
    text = (raw or "").strip()
    return "" if text in {"", "-"} else text


def _source_key(ev: Event) -> str:
    return _norm_source(ev.get("IpAddress")).lower()


def _failure_status_bits(ev: Event) -> str:
    return "".join(
        f" {name}={ev.get(name)}" for name in ("Status", "SubStatus") if ev.get(name)
    )


def _same_host(a: Event, b: Event) -> bool:
    # Missing computer names cannot contradict each other; two different
    # named hosts are not the same logon story.
    return (
        not a.computer.strip()
        or not b.computer.strip()
        or a.computer.strip().lower() == b.computer.strip().lower()
    )


def _before_within(prior: Event, later: Event, window: timedelta) -> bool:
    if prior.timestamp and later.timestamp:
        return timedelta(0) <= (later.timestamp - prior.timestamp) <= window
    return prior.order < later.order


def _max_window(evs: list[Event], window: timedelta) -> list[Event]:
    # Largest subset whose timestamps span at most `window`. If any event
    # lacks a timestamp the spread cannot be proved, so keep them all.
    if not evs or any(e.timestamp is None for e in evs):
        return list(evs)
    ordered = sorted(evs, key=lambda e: (e.timestamp, e.order))
    best: list[Event] = []
    left = 0
    for right, ev in enumerate(ordered):
        while (ev.timestamp - ordered[left].timestamp) > window:
            left += 1
        if right - left + 1 > len(best):
            best = ordered[left : right + 1]
    return best


def _spray_window(evs: list[Event], window: timedelta) -> list[Event]:
    # Window holding the most distinct accounts (ties: most events).
    if not evs or any(e.timestamp is None for e in evs):
        return list(evs)
    ordered = sorted(evs, key=lambda e: (e.timestamp, e.order))
    counts: Counter[str] = Counter()
    best = (0, 0, 0, 0)  # distinct, total, left, right inclusive
    left = 0
    for right, ev in enumerate(ordered):
        counts[ev.get("TargetUserName").lower()] += 1
        while (ev.timestamp - ordered[left].timestamp) > window:
            name = ordered[left].get("TargetUserName").lower()
            counts[name] -= 1
            if counts[name] <= 0:
                del counts[name]
            left += 1
        distinct = len(counts)
        total = right - left + 1
        if (distinct, total) > (best[0], best[1]):
            best = (distinct, total, left, right)
    return ordered[best[2] : best[3] + 1]


def _record_id(ev: Event) -> int | None:
    text = ev.get("EventRecordID").strip()
    match = re.fullmatch(r"(\d+)(?:\.0+)?", text)
    if not match:
        return None
    digits = match.group(1).lstrip("0") or "0"
    # Absurdly long digit strings cannot be a real record id; treating them
    # as missing also avoids the int() digit-limit ValueError.
    return int(digits) if len(digits) <= 18 else None


def _logon_type(ev: Event) -> str:
    text = ev.get("LogonType").strip()
    match = re.fullmatch(r"(\d+)(?:\.0+)?", text)
    if not match:
        return text
    digits = match.group(1).lstrip("0") or "0"
    return digits if len(digits) <= 18 else text


def _best_distinct_window(
    evs: list[Event], window: timedelta, key: Callable[[Event], str]
) -> list[Event]:
    # Subset spanning at most `window` with the most distinct key values
    # (ties: most events). Untimestamped events cannot be placed in a
    # window, so they are kept together, as in _max_window.
    if not evs or any(e.timestamp is None for e in evs):
        return list(evs)
    ordered = sorted(evs, key=lambda e: (e.timestamp, e.order))
    counts: Counter[str] = Counter()
    best = (0, 0, 0, 0)  # distinct, total, left, right inclusive
    left = 0
    for right, ev in enumerate(ordered):
        counts[key(ev)] += 1
        while (ev.timestamp - ordered[left].timestamp) > window:
            name = key(ordered[left])
            counts[name] -= 1
            if counts[name] <= 0:
                del counts[name]
            left += 1
        if (len(counts), right - left + 1) > (best[0], best[1]):
            best = (len(counts), right - left + 1, left, right)
    return ordered[best[2] : best[3] + 1]


def _gap_text(delta: timedelta) -> str:
    seconds = int(delta.total_seconds())
    if seconds < 60:
        return f"{seconds}s"
    minutes = seconds // 60
    if minutes < 60:
        return f"{minutes}m"
    hours, mins = divmod(minutes, 60)
    return f"{hours}h {mins:02d}m" if mins else f"{hours}h"


def _service_path(ev: Event) -> str:
    # 7045 (System) records the binary in ImagePath; 4697 (Security) uses
    # ServiceFileName. Both spellings occur in real exports.
    return ev.get("ServiceFileName") or ev.get("ImagePath")


def _service_key(path: str) -> str:
    # Compare binaries, not spellings: a quoted ImagePath with arguments and
    # a bare ServiceFileName can describe the same file.
    text = (path or "").strip().lower()
    if text.startswith('"'):
        end = text.find('"', 1)
        if end > 0:
            return text[1:end]
    match = re.match(r"^(.*?\.(?:exe|dll|sys|com|bat|cmd|ps1))(?=$|[\s])", text)
    return match.group(1) if match else text.strip('"')


def _is_interpreter_host(text: str) -> bool:
    return (
        re.search(
            r"(?i)(?:^|[\\/\"'])(?:powershell|pwsh|cmd|mshta|rundll32|regsvr32|"
            r"wscript|cscript|certutil|bitsadmin)\.exe(?:$|[\"'\s])",
            text or "",
        )
        is not None
    )


def _group_label(group: str) -> str:
    # "TESTLAB\Domain Admins" and "Administrators (S-1-5-32-544)" are the
    # same admin groups as the bare names.
    text = (group or "").strip().lower().rsplit("\\", 1)[-1].strip()
    return text.split("(", 1)[0].strip()


def _parse_access(raw: str) -> int | None:
    text = (raw or "").strip()
    if not text:
        return None
    try:
        return int(text, 16) if text.lower().startswith("0x") else int(text, 10)
    except ValueError:
        return None


def analyze(
    events: list[Event],
    config: Config,
    files: list[str],
    errors: list[str],
    duplicates_excluded: int = 0,
) -> Analysis:
    result = Analysis(parse_errors=list(errors))
    by_id: dict[int, list[Event]] = defaultdict(list)
    for ev in events:
        by_id[ev.event_id].append(ev)

    timestamps = [e.timestamp for e in events if e.timestamp]
    result.summary = {
        "files": files,
        "events_parsed": len(events),
        "parse_errors": len(errors),
        "duplicate_events_excluded": duplicates_excluded,
        "hosts": sorted({e.computer for e in events if e.computer}),
        "channels": dict(sorted(Counter(e.channel or "(none)" for e in events).items())),
        "event_ids": dict(
            sorted(Counter(str(e.event_id) for e in events).items(), key=lambda kv: int(kv[0]))
        ),
        "window_start": min(timestamps).isoformat() if timestamps else "",
        "window_end": max(timestamps).isoformat() if timestamps else "",
        "events_without_timestamp": sum(1 for e in events if not e.timestamp),
        "events_without_record_id": sum(1 for e in events if _record_id(e) is None),
    }
    findings: list[Finding] = result.findings

    def add(finding: Finding) -> None:
        findings.append(finding)

    # ---- logons -----------------------------------------------------
    failures: dict[tuple[str, str], list[Event]] = defaultdict(list)
    successes: dict[tuple[str, str], list[Event]] = defaultdict(list)
    for ev in by_id.get(4625, []):
        failures[(ev.get("TargetUserName").lower(), _source_key(ev))].append(ev)
    for ev in by_id.get(4624, []):
        successes[(ev.get("TargetUserName").lower(), _source_key(ev))].append(ev)

    logon_rows: dict[tuple[str, str], dict] = {}
    for key, evs in successes.items():
        logon_rows.setdefault(
            key,
            {
                "user": evs[0].get("TargetUserName") or "?",
                "source": _norm_source(evs[0].get("IpAddress")) or "(none)",
                "success": 0,
                "failure": 0,
                "logon_types": set(),
            },
        )
        logon_rows[key]["success"] += len(evs)
        logon_rows[key]["logon_types"].update(e.get("LogonType") for e in evs if e.get("LogonType"))
    for key, evs in failures.items():
        logon_rows.setdefault(
            key,
            {
                "user": evs[0].get("TargetUserName") or "?",
                "source": _norm_source(evs[0].get("IpAddress")) or "(none)",
                "success": 0,
                "failure": 0,
                "logon_types": set(),
            },
        )
        logon_rows[key]["failure"] += len(evs)
        logon_rows[key]["logon_types"].update(e.get("LogonType") for e in evs if e.get("LogonType"))
    result.logon_summary = [
        {**row, "logon_types": sorted(row["logon_types"])}
        for row in sorted(
            logon_rows.values(),
            key=lambda r: (-(r["success"] + r["failure"]), r["user"], r["source"]),
        )
    ]

    window = timedelta(hours=config.window_hours)
    burst_success_keys: set[tuple[str, str]] = set()
    burst_users: set[str] = set()
    for key, succs in successes.items():
        if not key[0] or not key[1]:
            # Two events that both lack an account name, or both lack a
            # source address, do not correlate into a burst-then-success.
            # "-" counts as lacking a source: it is the local-logon marker.
            continue
        for succ in succs:
            prior = []
            for fail in failures.get(key, []):
                if _same_host(fail, succ) and _before_within(fail, succ, window):
                    prior.append(fail)
            if len(prior) >= config.burst_threshold:
                burst_success_keys.add(key)
                if key[0]:
                    burst_users.add(key[0])
                user = succ.get("TargetUserName") or "?"
                src = _norm_source(succ.get("IpAddress")) or key[1]
                add(
                    Finding(
                        severity="HIGH",
                        code="BURST_THEN_SUCCESS",
                        title=f"{len(prior)} failed logons, then a success, for {user}",
                        section="Logons",
                        why=(
                            "A long run of failures immediately before a successful logon for the "
                            "same "
                            "account and source is the classic brute-force / password-spray "
                            "outcome. "
                            "The success needs to be explained or treated as a compromise until "
                            "cleared."
                        ),
                        evidence=[
                            _line(
                                prior[0],
                                f"first failure for {user}"
                                + (
                                    f" LogonType={prior[0].get('LogonType')}"
                                    if prior[0].get("LogonType")
                                    else ""
                                )
                                + _failure_status_bits(prior[0]),
                            ),
                            _line(
                                prior[-1],
                                f"last of {len(prior)} failures before the success"
                                + _failure_status_bits(prior[-1]),
                            ),
                            _line(
                                succ,
                                f"SUCCESS user={user} source={src}"
                                + (
                                    f" LogonType={succ.get('LogonType')}"
                                    if succ.get("LogonType")
                                    else ""
                                ),
                            ),
                        ],
                        action=(
                            "Confirm with the account owner whether this logon was theirs. If not, "
                            "disable or "
                            "force-reset the account, review 4672/4648 and process events for the "
                            "session, and "
                            "check whether the source appears against other accounts."
                        ),
                        first_seen=_stamp(prior[0]),
                    )
                )
                break  # one finding per account/source pair

    # A "burst" has to happen inside the configured window: ten failures
    # spread over ten months is a user mistyping sometimes, not a burst.
    failure_groups: dict[tuple[str, str, str], list[Event]] = defaultdict(list)
    for (user_l, src_l), evs in failures.items():
        for ev in evs:
            failure_groups[(user_l, src_l, ev.computer.strip().lower())].append(ev)
    for (user_l, src_l, _host), evs in failure_groups.items():
        if not user_l or (user_l, src_l) in burst_success_keys:
            continue
        subset = _max_window(evs, window)
        if len(subset) < config.burst_threshold:
            continue
        user = subset[0].get("TargetUserName") or "?"
        src = _norm_source(subset[0].get("IpAddress"))
        add(
            Finding(
                severity="MEDIUM",
                code="FAILURE_BURST",
                title=f"{len(subset)} failed logons for {user}" + (f" from {src}" if src else ""),
                section="Logons",
                why=(
                    "Repeated failures for one account inside the configured window suggest "
                    "password guessing against that account. "
                    "No success for this pair appears in the input, so this may be noise, a "
                    "mistyped "
                    "password, or an attack that has not landed yet."
                ),
                evidence=[
                    _line(
                        subset[0],
                        f"first failure in window user={user}"
                        + (f" source={src}" if src else "")
                        + _failure_status_bits(subset[0]),
                    ),
                    _line(
                        subset[-1],
                        f"last failure in window; {len(subset)} failures in window, "
                        f"{len(evs)} in total for this account/source/host"
                        + _failure_status_bits(subset[-1]),
                    ),
                ],
                action="Check for a matching success outside the export window; confirm the "
                "account is not locked into a bad saved credential on a known host.",
                first_seen=_stamp(subset[0]),
            )
        )

    by_source: dict[str, list[Event]] = defaultdict(list)
    for ev in by_id.get(4625, []):
        if _source_key(ev) and ev.get("TargetUserName"):
            by_source[_source_key(ev)].append(ev)
    for _src_l, evs in by_source.items():
        subset = _spray_window(evs, window)
        users = {e.get("TargetUserName").lower() for e in subset if e.get("TargetUserName")}
        per_user = Counter(
            e.get("TargetUserName").lower() for e in subset if e.get("TargetUserName")
        )
        if len(users) >= config.spray_threshold and (
            not per_user or max(per_user.values()) < config.burst_threshold
        ):
            ip = _norm_source(subset[0].get("IpAddress")) or _src_l
            add(
                Finding(
                    severity="MEDIUM",
                    code="LOGON_SPRAY",
                    title=f"Failures against {len(users)} accounts from one source ({ip})",
                    section="Logons",
                    why=(
                        "One source trying many accounts once or twice each inside the configured "
                        "window is password spraying: "
                        "each "
                        "account stays under lockout thresholds while the source covers the "
                        "directory. "
                        "The per-account view misses this; the per-source view does not."
                    ),
                    evidence=[
                        _line(
                            subset[0],
                            f"{len(subset)} failures from {ip} across {len(users)} accounts "
                            f"in window ({len(evs)} in total from this source)"
                            + _failure_status_bits(subset[0]),
                        ),
                        _line(
                            subset[-1],
                            "last failure in the window" + _failure_status_bits(subset[-1]),
                        ),
                        "accounts: " + ", ".join(sorted(users)[:20]),
                    ],
                    action="Block or investigate the source, force password resets for accounts "
                    "that later succeeded from it, and check for a matching 4624 from the same "
                    "source.",
                    first_seen=_stamp(subset[0]),
                )
            )

    # Lateral movement: successful network logons (4624 type 3/10, plus
    # untyped logons where the export omits LogonType) by one account on
    # several hosts, or from one source to several hosts/accounts, inside
    # the window. Interactive and service logons (type 2, 5, ...) are not
    # network movement and stay out.
    net_logons = [
        ev for ev in by_id.get(4624, []) if _logon_type(ev) in {"", "3", "10"}
    ]
    lateral_by_account: dict[str, list[Event]] = defaultdict(list)
    for ev in net_logons:
        user_l = ev.get("TargetUserName").lower()
        if user_l and ev.computer.strip():
            lateral_by_account[user_l].append(ev)
    for user_l, evs in lateral_by_account.items():
        subset = _best_distinct_window(evs, window, lambda e: e.computer.strip().lower())
        hosts: dict[str, str] = {}
        first_by_host: dict[str, Event] = {}
        for ev in subset:
            hosts.setdefault(ev.computer.strip().lower(), ev.computer.strip())
            first_by_host.setdefault(ev.computer.strip().lower(), ev)
        if len(hosts) < config.lateral_threshold:
            continue
        user = subset[0].get("TargetUserName") or "?"
        host_list = sorted(hosts.values(), key=str.lower)
        evidence = [
            _line(
                subset[0],
                f"{len(subset)} successful network logon(s) for {user} on "
                f"{len(hosts)} host(s) inside the window",
            )
        ]
        for host_l in sorted(first_by_host, key=lambda h: hosts[h].lower())[:10]:
            ev = first_by_host[host_l]
            src = _norm_source(ev.get("IpAddress"))
            evidence.append(
                _line(
                    ev,
                    f"SUCCESS user={user} source={src or '?'}"
                    + (f" LogonType={_logon_type(ev)}" if _logon_type(ev) else ""),
                )
            )
        if len(hosts) > 10:
            evidence.append(f"and {len(hosts) - 10} more host(s)")
        add(
            Finding(
                severity="MEDIUM",
                code="ACCOUNT_MULTI_HOST_LOGON",
                title=f"{user} logged on successfully to {len(hosts)} hosts: "
                + ", ".join(host_list[:6])
                + ("..." if len(host_list) > 6 else ""),
                section="Logons",
                why=(
                    "One account with successful network logons (4624, type 3 or 10) on "
                    "several hosts inside the configured window is the shape of lateral "
                    "movement with stolen credentials. Admin tools and service accounts "
                    "also log on to many hosts, so this is a list to explain account by "
                    "account, not proof on its own."
                ),
                evidence=evidence,
                action="Confirm each host logon with the account owner. For any logon "
                "nobody owns, treat the account as compromised: check 4648/4672 and "
                "process creation on the destination host, and rotate the password.",
                first_seen=_stamp(subset[0]),
            )
        )
    lateral_by_source: dict[str, list[Event]] = defaultdict(list)
    for ev in net_logons:
        if _source_key(ev):
            lateral_by_source[_source_key(ev)].append(ev)
    for source_l, evs in lateral_by_source.items():
        host_evs = [e for e in evs if e.computer.strip()]
        acct_evs = [e for e in evs if e.get("TargetUserName")]
        host_subset = (
            _best_distinct_window(host_evs, window, lambda e: e.computer.strip().lower())
            if host_evs
            else []
        )
        acct_subset = (
            _best_distinct_window(acct_evs, window, lambda e: e.get("TargetUserName").lower())
            if acct_evs
            else []
        )
        hosts = {e.computer.strip().lower() for e in host_subset}
        accounts = {e.get("TargetUserName").lower() for e in acct_subset if e.get("TargetUserName")}
        if len(hosts) < config.lateral_threshold and len(accounts) < config.lateral_threshold:
            continue
        ip = _norm_source(host_subset[0].get("IpAddress")) if host_subset else source_l
        if not ip and acct_subset:
            ip = _norm_source(acct_subset[0].get("IpAddress")) or source_l
        anchor = host_subset[0] if host_subset else acct_subset[0]
        evidence = [
            _line(
                anchor,
                f"successful network logons from {ip} to {len(hosts)} host(s) and "
                f"{len(accounts)} account(s) inside the window",
            )
        ]
        first_by_host = {}
        for ev in host_subset:
            first_by_host.setdefault(ev.computer.strip().lower(), ev)
        for host_l in sorted(first_by_host)[:10]:
            ev = first_by_host[host_l]
            evidence.append(
                _line(
                    ev,
                    f"SUCCESS user={ev.get('TargetUserName') or '?'} "
                    f"host={ev.computer.strip()}"
                    + (f" LogonType={_logon_type(ev)}" if _logon_type(ev) else ""),
                )
            )
        if accounts:
            evidence.append("accounts: " + ", ".join(sorted(accounts)[:20]))
        add(
            Finding(
                severity="MEDIUM",
                code="SOURCE_MULTI_HOST_LOGON",
                title=f"Successful logons from one source ({ip}) to {len(hosts)} host(s), "
                f"{len(accounts)} account(s)",
                section="Logons",
                why=(
                    "Successful network logons (4624, type 3 or 10) from a single source "
                    "to several hosts or accounts inside the configured window is how "
                    "one foothold is used to reach the rest of the network. Jump boxes "
                    "and admin workstations also look like this, so match the source "
                    "to a known admin path before treating it as hostile."
                ),
                evidence=evidence,
                action="Identify the source host and who was using it. If the logons "
                "are not expected admin activity, isolate the source and review the "
                "destination hosts for follow-on process and persistence events.",
                first_seen=_stamp(anchor),
            )
        )

    # 4771 is a failed Kerberos pre-authentication. On a domain controller a
    # run of them followed by a TGT (4768) is the Kerberos version of the
    # 4625 burst above, and it does not always come with a 4625.
    preauth_fail: dict[tuple[str, str], list[Event]] = defaultdict(list)
    for ev in by_id.get(4771, []):
        user_l = ev.get("TargetUserName").lower()
        src_l = _source_key(ev)
        if user_l and src_l:
            preauth_fail[(user_l, src_l)].append(ev)
    tgts: dict[tuple[str, str], list[Event]] = defaultdict(list)
    for ev in by_id.get(4768, []):
        user_l = ev.get("TargetUserName").lower()
        src_l = _source_key(ev)
        if user_l and src_l:
            tgts[(user_l, src_l)].append(ev)
    preauth_done: set[tuple[str, str]] = set()
    for key, succs in tgts.items():
        for succ in succs:
            prior = [
                f
                for f in preauth_fail.get(key, [])
                if _same_host(f, succ) and _before_within(f, succ, window)
            ]
            if len(prior) < config.burst_threshold:
                continue
            preauth_done.add(key)
            user = succ.get("TargetUserName") or "?"
            src = _norm_source(succ.get("IpAddress")) or key[1]
            add(
                Finding(
                    severity="HIGH",
                    code="KERBEROS_PREAUTH_BURST_THEN_TGT",
                    title=(
                        f"{len(prior)} failed Kerberos pre-authentications, then a TGT, "
                        f"for {user}"
                    ),
                    section="Logons",
                    why=(
                        "4771 records a failed Kerberos pre-authentication. A run of them for "
                        "one account and source immediately before a TGT was issued (4768) is "
                        "password guessing against the Kerberos service, with the same meaning "
                        "as a 4625 burst followed by a 4624."
                    ),
                    evidence=[
                        _line(
                            prior[0],
                            f"first pre-auth failure for {user}"
                            + (
                                f" FailureCode={prior[0].get('FailureCode')}"
                                if prior[0].get("FailureCode")
                                else ""
                            ),
                        ),
                        _line(prior[-1], f"last of {len(prior)} failures before the TGT"),
                        _line(
                            succ,
                            f"TGT user={user} source={src} "
                            f"service={succ.get('ServiceName') or '?'}",
                        ),
                    ],
                    action="Confirm with the account owner whether the TGT was theirs; rotate "
                    "the password if not, and check ticket requests (4769) for that account.",
                    first_seen=_stamp(prior[0]),
                )
            )
            break
    for key, evs in preauth_fail.items():
        if key in preauth_done:
            continue
        subset = _max_window(evs, window)
        if len(subset) < config.burst_threshold:
            continue
        user = subset[0].get("TargetUserName") or "?"
        src = _norm_source(subset[0].get("IpAddress")) or key[1]
        add(
            Finding(
                severity="MEDIUM",
                code="KERBEROS_PREAUTH_FAILURE_BURST",
                title=f"{len(subset)} failed Kerberos pre-authentications for {user} from {src}",
                section="Logons",
                why=(
                    "Repeated 4771 failures for one account and source inside the configured "
                    "window suggest guessing against Kerberos pre-authentication. A single "
                    "FailureCode (for example a wrong-password code) repeated at this rate is "
                    "not an expired-password accident; check the codes in the evidence."
                ),
                evidence=[
                    _line(
                        subset[0],
                        f"first failure in window user={user} source={src}"
                        + (
                            f" FailureCode={subset[0].get('FailureCode')}"
                            if subset[0].get("FailureCode")
                            else ""
                        ),
                    ),
                    _line(
                        subset[-1],
                        f"last failure in window; {len(subset)} in window, {len(evs)} in total",
                    ),
                ],
                action="Check whether a TGT was issued for this account outside the window; "
                "confirm the account password is not expiring or mistyped by a service.",
                first_seen=_stamp(subset[0]),
            )
        )

    priv_groups: dict[str, list[Event]] = defaultdict(list)
    for ev in by_id.get(4672, []):
        user = ev.get("SubjectUserName") or ev.get("TargetUserName")
        if user:
            priv_groups[user.lower()].append(ev)
    for key, evs in priv_groups.items():
        user = evs[0].get("SubjectUserName") or evs[0].get("TargetUserName") or "?"
        privs = sorted({ev.get("PrivilegeList") for ev in evs if ev.get("PrivilegeList")})
        escalated = key in burst_users
        add(
            Finding(
                # Every admin logon generates a 4672. Alone that is a fact,
                # not a finding (INFO, no points, exit code stays clean);
                # after a burst-then-success it becomes evidence, MEDIUM.
                severity="MEDIUM" if escalated else "INFO",
                code="PRIVILEGE_LOGON",
                title=f"Special-privilege logon (4672) for {user}, {len(evs)} time(s)",
                section="Accounts & privilege",
                why=(
                    "4672 means the logon carried admin-equivalent privileges. "
                    + (
                        "This is the same account that had a failure burst followed by a success. "
                        if escalated
                        else "On its own it is the normal record of an admin logon, so it is "
                        "listed at INFO and carries no points."
                    )
                ),
                evidence=[
                    _line(
                        evs[0],
                        f"user={user}"
                        + (f" privileges={_truncate(privs[0], 160)}" if privs else ""),
                    )
                ]
                + ([_line(evs[-1], "last 4672 in the group")] if len(evs) > 1 else []),
                action="Match each 4672 to a known admin task for that account and time; "
                "investigate any that follow a failure burst.",
                first_seen=_stamp(evs[0]),
            )
        )

    explicit: dict[tuple[str, str], list[Event]] = defaultdict(list)
    for ev in by_id.get(4648, []):
        subj = ev.get("SubjectUserName").lower()
        target = ev.get("TargetUserName").lower()
        if subj or target:
            explicit[(subj, target)].append(ev)
    for (subj, target), evs in explicit.items():
        # Explicit credentials for the same account (a service re-authenticating
        # as itself) are routine: INFO. A different target account is the
        # pattern worth explaining: MEDIUM.
        sev = "MEDIUM" if subj and target and subj != target else "INFO"
        ev0 = evs[0]
        bits = []
        if ev0.get("SubjectUserName"):
            bits.append(f"subject={ev0.get('SubjectUserName')}")
        if ev0.get("TargetUserName"):
            bits.append(f"target={ev0.get('TargetUserName')}")
        if ev0.get("LogonType"):
            bits.append(f"LogonType={ev0.get('LogonType')}")
        if ev0.get("IpAddress"):
            bits.append(f"source={ev0.get('IpAddress')}")
        add(
            Finding(
                severity=sev,
                code="EXPLICIT_CREDENTIAL_LOGON",
                title=f"Logon with explicit credentials (4648), {len(evs)} time(s)",
                section="Logons",
                why=(
                    "4648 records a logon using alternate credentials (runas, mapped drive, "
                    "service, "
                    "or an attacker reusing stolen credentials under a different account). It "
                    "matters "
                    "most when the subject and target accounts differ."
                ),
                evidence=[_line(ev0, " ".join(bits))]
                + ([_line(evs[-1], f"last of {len(evs)}")] if len(evs) > 1 else []),
                action="Confirm the requested target account is a known service or admin pattern "
                "for this user; check what the session did next.",
                first_seen=_stamp(ev0),
            )
        )

    kerb: dict[tuple[int, str, str], list[Event]] = defaultdict(list)
    for eid in (4768, 4769):
        for ev in by_id.get(eid, []):
            user_l = ev.get("TargetUserName").lower()
            svc_l = ev.get("ServiceName").lower()
            if _is_rc4(ev.get("TicketEncryptionType")) and (user_l or svc_l):
                kerb[(eid, user_l, svc_l)].append(ev)
    for (eid, _user, _svc), evs in kerb.items():
        ev0 = evs[0]
        user = ev0.get("TargetUserName") or "?"
        svc = ev0.get("ServiceName") or "(service not in export)"
        sev = "HIGH" if eid == 4769 else "MEDIUM"
        kind = "service ticket (4769)" if eid == 4769 else "TGT (4768)"
        add(
            Finding(
                severity=sev,
                code="KERBEROS_RC4",
                title=f"RC4 Kerberos {kind} for {user} ({svc}), {len(evs)} time(s)",
                section="Logons",
                why=(
                    "TicketEncryptionType 0x17 is RC4. A service ticket downgraded to RC4 is the "
                    "pattern "
                    "left by Kerberoasting against a weak service account password; an RC4 TGT is "
                    "weaker "
                    "than the AES (0x12) tickets a modern domain normally issues. Not proof on its "
                    "own: "
                    "some legacy services still negotiate RC4."
                ),
                evidence=[
                    _line(
                        ev0,
                        f"user={user} service={svc} "
                        f"TicketEncryptionType={ev0.get('TicketEncryptionType')}"
                        + (f" source={ev0.get('IpAddress')}" if ev0.get("IpAddress") else ""),
                    )
                ]
                + ([_line(evs[-1], f"last of {len(evs)}")] if len(evs) > 1 else []),
                action=f"Check whether {user} requested tickets for {svc} legitimately, rotate "
                f"that service account password to a long random value, and confirm AES is "
                f"preferred for the account.",
                first_seen=_stamp(ev0),
            )
        )

    # ---- account changes -------------------------------------------
    for ev in by_id.get(4720, []):
        target = ev.get("TargetUserName")
        if not target:
            continue
        add(
            Finding(
                severity="MEDIUM",
                code="ACCOUNT_CREATED",
                title=f"Account created: {target}",
                section="Accounts & privilege",
                why="A new account is a standard persistence step. It is only a finding once you "
                "cannot tie it to a change ticket.",
                evidence=[
                    _line(
                        ev,
                        f"created={target}"
                        + (f" by={ev.get('SubjectUserName')}" if ev.get("SubjectUserName") else ""),
                    )
                ],
                action="Match against change records; if unexplained, disable the account and "
                "check its logons and group memberships.",
                first_seen=_stamp(ev),
            )
        )

    group_adds: dict[tuple[int, str, str], list[Event]] = defaultdict(list)
    for eid in (4728, 4732, 4756):
        for ev in by_id.get(eid, []):
            member = ev.get("MemberName") or ev.get("MemberSid")
            group = ev.get("TargetUserName")
            if member and group:
                group_adds[(eid, group.lower(), member.lower())].append(ev)
    for (eid, _g, _m), evs in group_adds.items():
        ev0 = evs[0]
        group = ev0.get("TargetUserName") or "?"
        member = ev0.get("MemberName") or ev0.get("MemberSid") or "?"
        is_admin = _group_label(group) in _ADMIN_GROUPS
        add(
            Finding(
                severity="HIGH" if is_admin else "MEDIUM",
                code="GROUP_ADDED",
                title=f"{member} added to {group} ({eid})",
                section="Accounts & privilege",
                why=(
                    "Added to an administrators group, this is a direct privilege grant. "
                    if is_admin
                    else "Group membership grants whatever that group can do; check the group's "
                    "rights before dismissing it. "
                )
                + "Confirm the add was approved and by whom.",
                evidence=[
                    _line(
                        ev0,
                        f"member={member} group={group}"
                        + (
                            f" by={ev0.get('SubjectUserName')}"
                            if ev0.get("SubjectUserName")
                            else ""
                        ),
                    )
                ]
                + ([_line(evs[-1], f"repeated {len(evs)} times")] if len(evs) > 1 else []),
                action="Revert if not approved; review what the member account did after the add.",
                first_seen=_stamp(ev0),
            )
        )

    # ---- defence tampering -----------------------------------------
    # 1102 clears the Security (audit) log; 104 clears the System log. Both
    # can be generated around the same clear operation, so a 104 and a 1102
    # by the same actor on the same host within ten minutes are one finding
    # with two evidence lines, not two scored findings. Two clears of the
    # same log are two findings.
    cleared_events: list[Event] = sorted(
        by_id.get(1102, []) + by_id.get(104, []),
        key=lambda e: (e.timestamp or _MIN_TS, e.order),
    )
    used_cleared: set[int] = set()
    for cidx, ev in enumerate(cleared_events):
        if cidx in used_cleared:
            continue
        used_cleared.add(cidx)
        group = [ev]
        for jdx in range(cidx + 1, len(cleared_events)):
            other = cleared_events[jdx]
            if jdx in used_cleared or any(e.event_id == other.event_id for e in group):
                continue
            if not _same_host(ev, other):
                continue
            actor_a = ev.get("SubjectUserName").lower()
            actor_b = other.get("SubjectUserName").lower()
            if actor_a and actor_b and actor_a != actor_b:
                continue
            close = True
            if ev.timestamp and other.timestamp:
                close = abs((other.timestamp - ev.timestamp).total_seconds()) <= 600
            if close:
                group.append(other)
                used_cleared.add(jdx)
        channels_shown: list[str] = []
        for e in group:
            ch = e.get("Channel") or e.channel or ("Security" if e.event_id == 1102 else "System")
            if ch not in channels_shown:
                channels_shown.append(ch)
        actor = next((e.get("SubjectUserName") for e in group if e.get("SubjectUserName")), "?")
        ids_shown = ", ".join(str(e.event_id) for e in group)
        add(
            Finding(
                severity="HIGH",
                code="LOG_CLEARED",
                title=f"Event log cleared ({', '.join(channels_shown)})",
                section="Hardening & tampering",
                why=(
                    f"Events {ids_shown} mean someone cleared the log (1102 clears the Security "
                    "audit log, 104 clears the System log), destroying the record of whatever "
                    "happened before "
                    "on that host. Clearing is rare in normal administration and is treated as "
                    "tampering "
                    "until an administrator accounts for it."
                ),
                evidence=[
                    _line(
                        e,
                        f"actor={e.get('SubjectUserName') or actor} "
                        f"channel={e.get('Channel') or e.channel or '?'}",
                    )
                    for e in group
                ],
                action="Preserve a copy immediately, find who/when from surviving sources (DC, "
                "SIEM, Sysmon forwarding), and assume the local log is incomplete "
                "before that time.",
                first_seen=_stamp(group[0]),
            )
        )

    # ---- gaps in the record ----------------------------------------
    # Deleting individual records leaves no 1102/104. Two signals are
    # checked per Computer+Channel group: EventRecordID holes, scored only
    # when the export is dense enough that missing numbers are anomalous
    # (a filtered export is sparse and produces the same holes honestly),
    # and silences longer than --gap-minutes, reported at LOW because a
    # quiet host, a filter and record deletion all leave silence.
    gap_enabled = config.gap_minutes > 0
    sparse_gap_groups: list[str] = []
    if gap_enabled:
        groups: dict[tuple[str, str], list[Event]] = defaultdict(list)
        group_labels: dict[tuple[str, str], tuple[str, str]] = {}
        for ev in events:
            channel_key = (ev.channel or ev.get("Channel") or "(none)").strip()
            gkey = (ev.computer.strip().lower(), channel_key.lower())
            groups[gkey].append(ev)
            group_labels.setdefault(
                gkey, (ev.computer.strip() or "(unknown host)", channel_key)
            )
        for gkey, group in groups.items():
            if len(group) < 2:
                continue
            host_label, channel_label = group_labels[gkey]
            ordered = sorted(
                group, key=lambda e: (e.timestamp is None, e.timestamp or _MIN_TS, e.order)
            )
            rids = [rid for rid in (_record_id(e) for e in ordered) if rid is not None]
            holes: list[tuple[Event, Event, int, int]] = []
            for first, second in zip(ordered, ordered[1:], strict=False):
                rid_a, rid_b = _record_id(first), _record_id(second)
                if rid_a is not None and rid_b is not None and rid_b > rid_a + 1:
                    holes.append((first, second, rid_a + 1, rid_b - 1))
            if rids and len(set(rids)) >= 2:
                span = max(rids) - min(rids) + 1
                coverage = len(set(rids)) / span if span else 0.0
                if holes and coverage >= 0.5:
                    missing_total = sum(hi - lo + 1 for _a, _b, lo, hi in holes)
                    evidence = [
                        f"record coverage: {len(set(rids))} of {span} EventRecordID(s) "
                        f"present between {min(rids)} and {max(rids)} on {host_label} "
                        f"({channel_label})"
                    ]
                    for first, second, lo, hi in holes[:5]:
                        evidence.append(
                            _line(first, f"EventRecordID={_record_id(first)} present")
                        )
                        evidence.append(
                            _line(
                                second,
                                f"EventRecordID={_record_id(second)} present; records "
                                f"{lo}-{hi} absent ({hi - lo + 1} missing)",
                            )
                        )
                    if len(holes) > 5:
                        evidence.append(f"and {len(holes) - 5} more hole(s)")
                    add(
                        Finding(
                            severity="MEDIUM",
                            code="EVENT_RECORD_GAP",
                            title=f"Missing event records on {host_label} ({channel_label}): "
                            f"{missing_total} record(s) absent",
                            section="Hardening & tampering",
                            why=(
                                "EventRecordID values are assigned in order within a log on "
                                "one host. Records absent between two present records, in an "
                                "export that is otherwise dense, is the shape left by deleting "
                                "individual records. A filtered export can remove record "
                                "numbers too, which is why sparse exports are caveated "
                                "instead of scored."
                            ),
                            evidence=evidence,
                            action="Get a full copy of the log from the host or a "
                            "forwarding source and compare record numbers across the "
                            "gap. Until the missing records are explained, treat the "
                            "interval as evidence removed, and check for 1102/104 and "
                            "admin logons around it.",
                            first_seen=_stamp(holes[0][0]),
                        )
                    )
                elif holes and coverage < 0.5:
                    sparse_gap_groups.append(f"{host_label}/{channel_label}")
            # A silence only counts when it is long in absolute terms and
            # long compared with this group's own typical spacing: a
            # monthly filtered export is silent for weeks by construction.
            intervals = [
                (b.timestamp - a.timestamp).total_seconds()
                for a, b in zip(ordered, ordered[1:], strict=False)
                if a.timestamp and b.timestamp and b.timestamp > a.timestamp
            ]
            median_seconds = 0.0
            if intervals:
                ordered_intervals = sorted(intervals)
                mid = len(ordered_intervals) // 2
                if len(ordered_intervals) % 2:
                    median_seconds = ordered_intervals[mid]
                else:
                    median_seconds = (
                        ordered_intervals[mid - 1] + ordered_intervals[mid]
                    ) / 2
            silence_floor = max(config.gap_minutes * 60, median_seconds * 10)
            silences: list[tuple[Event, Event, timedelta]] = []
            for first, second in zip(ordered, ordered[1:], strict=False):
                if first.timestamp and second.timestamp:
                    delta = second.timestamp - first.timestamp
                    if delta.total_seconds() > silence_floor:
                        silences.append((first, second, delta))
            if silences:
                evidence = []
                for first, second, delta in silences[:5]:
                    evidence.append(
                        _line(first, f"last event before a {_gap_text(delta)} silence")
                    )
                    evidence.append(
                        _line(second, f"first event after {_gap_text(delta)} with no "
                        f"{channel_label} events from this host")
                    )
                if median_seconds:
                    typical = _gap_text(timedelta(seconds=median_seconds))
                    evidence.append(
                        f"typical spacing between events in this group is about "
                        f"{typical}; only silences over both {config.gap_minutes:g} "
                        f"minutes and ten times that spacing are listed"
                    )
                if len(silences) > 5:
                    evidence.append(f"and {len(silences) - 5} more silence(s) over the limit")
                add(
                    Finding(
                        severity="LOW",
                        code="EVENT_LOG_TIME_GAP",
                        title=f"Silence in the {host_label} ({channel_label}) log: "
                        f"{len(silences)} gap(s) over {config.gap_minutes:g} minutes",
                        section="Hardening & tampering",
                        why=(
                            "A quiet host, an export filtered by time or event type, log "
                            "rollover and deleted records all leave a silence, so a time "
                            "gap on its own is a lead to check against a second source, "
                            "not proof of tampering. Compare the interval with a full "
                            "export or a forwarding copy before drawing a conclusion."
                        ),
                        evidence=evidence,
                        action="Compare the silent interval with the domain controller, "
                        "SIEM or collector copy of the same log. Look for 1102/104, "
                        "service stops, reboots or a record-number hole at the edges.",
                        first_seen=_stamp(silences[0][0]),
                    )
                )

    # ---- persistence: services -------------------------------------
    service_events: list[Event] = sorted(
        by_id.get(7045, []) + by_id.get(4697, []), key=lambda e: (e.timestamp or _MIN_TS, e.order)
    )
    used_service_idx: set[int] = set()
    for idx, ev in enumerate(service_events):
        if idx in used_service_idx:
            continue
        group = [ev]
        used_service_idx.add(idx)
        for jdx in range(idx + 1, len(service_events)):
            other = service_events[jdx]
            if jdx in used_service_idx or not _same_host(ev, other):
                continue
            ev_name = ev.get("ServiceName").lower()
            other_name = other.get("ServiceName").lower()
            ev_file = _service_key(_service_path(ev))
            other_file = _service_key(_service_path(other))
            same_identity = bool(
                (ev_name and ev_name == other_name) or (ev_file and ev_file == other_file)
            )
            compatible_file = not ev_file or not other_file or ev_file == other_file
            close = True
            if ev.timestamp and other.timestamp:
                close = abs((other.timestamp - ev.timestamp).total_seconds()) <= 600
            if same_identity and compatible_file and close:
                group.append(other)
                used_service_idx.add(jdx)
        name = next((e.get("ServiceName") for e in group if e.get("ServiceName")), "?")
        suspicious = any(
            in_writable_dir(p) or _is_interpreter_host(p) or bool(_encoded_token(p))
            for p in (_service_path(e) for e in group)
            if p
        )
        ids = ", ".join(str(e.event_id) for e in group)
        add(
            Finding(
                severity="HIGH" if suspicious else "MEDIUM",
                code="SERVICE_CREATED",
                title=f"Service installed: {name}",
                section="Persistence",
                why=(
                    "A new service is persistence that survives reboot and usually runs as SYSTEM. "
                    + (
                        "The service path is a writable directory or a scripting/interpreter host, "
                        "which is not how vendor services are normally installed. "
                        if suspicious
                        else "Confirm it is a known installer and the binary is signed and "
                        "expected."
                    )
                    + f"Events {ids} describe the same install and are shown as one finding."
                ),
                evidence=[
                    _line(
                        e,
                        f"service={e.get('ServiceName') or name} "
                        f"file={_service_path(e) or '(path not in export)'}"
                        + (f" by={e.get('SubjectUserName')}" if e.get("SubjectUserName") else ""),
                    )
                    for e in group
                ],
                action="Stop and disable the service if unrecognised, capture the binary for "
                "hashing, and check what it wrote or connected to.",
                first_seen=_stamp(group[0]),
            )
        )

    for ev in by_id.get(4698, []):
        task = ev.get("TaskName") or "?"
        content = ev.get("TaskContent") or ""
        suspicious = bool(_encoded_token(content)) or (
            re.search(
                r"(?i)\b(?:powershell|pwsh|mshta|rundll32|certutil)(?:\.exe)?\b", content
            )
            is not None
            and (in_writable_dir(content) or _has_encoded_flag(content))
        )
        add(
            Finding(
                severity="HIGH" if suspicious else "MEDIUM",
                code="SCHEDULED_TASK_CREATED",
                title=f"Scheduled task created: {task}",
                section="Persistence",
                why="A new scheduled task is durable, often SYSTEM-level persistence. The task "
                "content shows exactly what will run, so read it before trusting the name.",
                evidence=[
                    _line(
                        ev,
                        f"task={task}"
                        + (f" by={ev.get('SubjectUserName')}" if ev.get("SubjectUserName") else ""),
                    ),
                    f"  task content: {_truncate(content, 300)}"
                    if content
                    else "  task content: (not in export)",
                ],
                action="Export the task XML, confirm the action and trigger are expected, and "
                "disable/delete if unexplained.",
                first_seen=_stamp(ev),
            )
        )

    run_groups: dict[tuple[str, str, str], list[Event]] = defaultdict(list)
    for ev in by_id.get(13, []):
        if not _is_sysmon(ev):
            continue
        target = ev.get("TargetObject")
        segs = segments(target)
        if (
            len(segs) < 2
            or segs[-1] not in {"run", "runonce", "runonceex"}
            or segs[-2] != "currentversion"
        ):
            continue
        etype = ev.get("EventType")
        if etype and etype.lower() not in {"setvalue", "createkey"}:
            continue
        run_groups[(ev.get("Image").lower(), target.lower(), ev.get("Details").lower())].append(ev)
    for evs in run_groups.values():
        ev0 = evs[0]
        details = ev0.get("Details") or "?"
        suspicious = in_writable_dir(details) or basename(details) in _INTERPRETERS
        add(
            Finding(
                severity="HIGH" if suspicious else "MEDIUM",
                code="RUN_KEY_SET",
                title=f"Run key set: {ev0.get('TargetObject')}",
                section="Persistence",
                why=(
                    "Sysmon 13 shows a value being written under a Run/RunOnce/RunOnceEx key: "
                    "program will "
                    "start at logon. "
                    + (
                        "The value points at a writable path or an interpreter. "
                        if suspicious
                        else ""
                    )
                    + "The writing process (Image) is the evidence to start from."
                ),
                evidence=[
                    _line(ev0, f"image={ev0.get('Image') or '?'} value={_truncate(details, 160)}")
                ]
                + ([_line(evs[-1], f"written {len(evs)} times")] if len(evs) > 1 else []),
                action="Remove the value if unrecognised, capture the target file, and check what "
                "else the writing process did.",
                first_seen=_stamp(ev0),
            )
        )

    wmi_groups: dict[tuple[int, str], list[Event]] = defaultdict(list)
    for eid in (19, 20, 21):
        for ev in by_id.get(eid, []):
            if not _is_sysmon(ev):
                continue
            ident = (
                ev.get("Name")
                or ev.get("Consumer")
                or ev.get("Filter")
                or ev.get("Destination")
            )
            wmi_groups[(eid, ident.lower())].append(ev)
    for (eid, _ident), evs in wmi_groups.items():
        ev0 = evs[0]
        shown = [
            f"{field}={ev0.get(field)}"
            for field in (
                "Name",
                "Type",
                "Consumer",
                "Filter",
                "Destination",
                "Namespace",
                "Query",
                "CommandLineTemplate",
                "ExecutablePath",
            )
            if ev0.get(field)
        ]
        detail = " ".join(shown) if shown else "(no name/type fields in export)"
        suspicious = bool(_encoded_token(detail)) or in_writable_dir(detail)
        kind = {19: "event filter", 20: "event consumer", 21: "filter-to-consumer binding"}[
            eid
        ]
        add(
            Finding(
                severity="HIGH" if suspicious else "MEDIUM",
                code="WMI_PERSISTENCE",
                title=f"WMI {kind} created (Sysmon {eid})",
                section="Persistence",
                why=(
                    "Sysmon 19/20/21 record creation of a WMI event filter, event consumer, "
                    "and the binding between them. That binding is durable persistence: it "
                    "fires the consumer whenever the filter's WQL query matches, with no "
                    "Run key, service or task to find in the usual places. Management "
                    "software also uses WMI subscriptions, so confirm the binding is known."
                ),
                evidence=[_line(ev0, detail)]
                + ([_line(evs[-1], f"seen {len(evs)} times")] if len(evs) > 1 else []),
                action="List the subscription on the host (root\\subscription "
                "__EventFilter, __EventConsumer and __FilterToConsumerBinding) and "
                "remove any binding you cannot tie to management software.",
                first_seen=_stamp(ev0),
            )
        )

    # ---- processes --------------------------------------------------
    def _parent_child(ev: Event) -> tuple[str, str]:
        parent = ev.get("ParentImage") or ev.get("ParentProcessName")
        child = ev.get("Image") or ev.get("NewProcessName")
        return parent, child

    pair_counter: Counter[tuple[str, str]] = Counter()
    pair_display: dict[tuple[str, str], tuple[str, str]] = {}
    pair_sources: dict[tuple[str, str], set[str]] = defaultdict(set)
    process_events: list[Event] = []
    for ev in by_id.get(1, []):
        if not _is_sysmon(ev):
            continue
        parent, child = _parent_child(ev)
        if parent and child:
            key = (parent.lower(), child.lower())
            pair_display.setdefault(key, (parent, child))
            pair_counter[key] += 1
            pair_sources[key].add("Sysmon 1")
        process_events.append(ev)
    for ev in by_id.get(4688, []):
        parent, child = _parent_child(ev)
        if parent and child:
            key = (parent.lower(), child.lower())
            pair_display.setdefault(key, (parent, child))
            pair_counter[key] += 1
            pair_sources[key].add("4688")
        process_events.append(ev)

    result.process_pairs = []
    for key, count in pair_counter.most_common(config.top_pairs):
        parent, child = pair_display[key]
        result.process_pairs.append(
            {
                "parent": parent,
                "child": child,
                "count": count,
                "sources": sorted(pair_sources[key]),
            }
        )

    spawn_groups: dict[tuple[str, str, str], list[Event]] = defaultdict(list)
    for ev in process_events:
        parent, child = _parent_child(ev)
        if not parent or not child:
            continue
        spawn_groups[(parent.lower(), child.lower(), ev.get("CommandLine").lower())].append(ev)
    # group again by pair for the finding, keeping example commands
    pair_to_events: dict[tuple[str, str], list[Event]] = defaultdict(list)
    for (pl, cl, _cmd), evs in spawn_groups.items():
        pair_to_events[(pl, cl)].extend(evs)
    for (pl, cl), evs in pair_to_events.items():
        ev0 = evs[0]
        parent = ev0.get("ParentImage") or ev0.get("ParentProcessName")
        child = ev0.get("Image") or ev0.get("NewProcessName")
        pb, cb = basename(parent), basename(child)
        if pb in _OFFICE and cb in _SCRIPT:
            sev, code = "HIGH", "OFFICE_SPAWNED_SCRIPT"
            why = (
                "Office applications do not normally launch script interpreters or shells. A "
                "document "
                "process spawning PowerShell/cmd/mshta is the standard macro/dropper shape; check "
                "the "
                "document that was open at that time."
            )
        elif pb in _BROWSERS and cb in _SCRIPT:
            sev, code = "MEDIUM", "BROWSER_SPAWNED_SHELL"
            why = (
                "Browsers do not normally launch shells or script interpreters. This can be a "
                "user running a downloaded file by hand, a drive-by, or a helper process; either "
                "way it needs explaining."
            )
        else:
            continue
        commands = []
        for e in evs[:3]:
            if e.get("CommandLine") and e.get("CommandLine") not in commands:
                commands.append(e.get("CommandLine"))
        add(
            Finding(
                severity=sev,
                code=code,
                title=f"{basename(parent)} spawned {basename(child)} ({len(evs)} time(s))",
                section="Process activity",
                why=why,
                evidence=[_line(ev0, f"parent={parent} child={child}")]
                + [f"  command: {_truncate(c, 220)}" for c in commands],
                action="Identify the document or download tied to the first spawn, isolate the "
                "host if unexplained, and capture the child command line for the report.",
                first_seen=_stamp(ev0),
            )
        )

    encoded_groups: dict[tuple[str, str], list[Event]] = defaultdict(list)
    encoded_tokens: dict[tuple[str, str], str] = {}
    for ev in process_events:
        cmdline = ev.get("CommandLine")
        if not cmdline:
            continue
        image = ev.get("Image") or ev.get("NewProcessName")
        stripped_cmd = cmdline.strip()
        if stripped_cmd.startswith('"'):
            first_token = _first_token(stripped_cmd)
        else:
            first_token = stripped_cmd.split()[0] if stripped_cmd else ""
        if basename(image) not in {"powershell.exe", "pwsh.exe"} and basename(first_token) not in {
            "powershell.exe",
            "pwsh.exe",
        }:
            continue
        token = _encoded_token(cmdline)
        if token:
            # Group by image name + payload, not the whole command line or
            # full path, so the same spawn recorded by Sysmon 1 (full path)
            # and 4688 (sometimes a bare name) merges into one finding.
            key = (basename(image), token)
            encoded_groups[key].append(ev)
            encoded_tokens[key] = token
    for key, evs in encoded_groups.items():
        ev0 = evs[0]
        decoded = _decode_encoded(encoded_tokens[key])
        evidence = [
            _line(
                ev0,
                f"image={ev0.get('Image') or ev0.get('NewProcessName')} ({len(evs)} occurrence(s))",
            )
        ]
        if ev0.get("CommandLine"):
            evidence.append(f"  command: {_truncate(ev0.get('CommandLine'), 220)}")
        if decoded:
            evidence.append(f"  decoded (UTF-16LE): {decoded}")
        else:
            evidence.append("  decoded: could not be decoded to printable text")
        add(
            Finding(
                severity="HIGH",
                code="ENCODED_POWERSHELL",
                title="PowerShell run with an encoded command",
                section="Process activity",
                why=(
                    "An encoded PowerShell command hides the payload from plain log review. "
                    "Legitimate "
                    "admin scripts use it too, which is why the decoded text is printed here: "
                    "judge the "
                    "decoded content, not the flag."
                ),
                evidence=evidence,
                action="Review the decoded command, identify who/what launched it (see parent "
                "process), and block the decoded indicators if malicious.",
                first_seen=_stamp(ev0),
            )
        )

    writable_groups: dict[str, list[Event]] = defaultdict(list)
    for ev in process_events:
        image = ev.get("Image") or ev.get("NewProcessName")
        if image and in_writable_dir(image):
            writable_groups[image.lower()].append(ev)
    for evs in writable_groups.values():
        ev0 = evs[0]
        image = ev0.get("Image") or ev0.get("NewProcessName")
        cmds = [e.get("CommandLine") for e in evs if e.get("CommandLine")][:2]
        add(
            Finding(
                severity="MEDIUM",
                code="PROCESS_FROM_WRITABLE_PATH",
                title=f"Process running from a writable path: {basename(image)}",
                section="Process activity",
                why=(
                    "Executables under Temp, AppData, Downloads, Desktop, Users\\Public or "
                    "ProgramData are running from locations any user can write. That is where "
                    "droppers land; some legitimate updaters also live there, so confirm the "
                    "signer and publisher."
                ),
                evidence=[_line(ev0, f"image={image}")]
                + [f"  command: {_truncate(c, 200)}" for c in cmds],
                action="Hash and sign-check the binary, confirm its publisher, and remove it if it "
                "is not a known updater.",
                first_seen=_stamp(ev0),
            )
        )

    # ---- Sysmon network / file / DNS --------------------------------
    net_tops: Counter[tuple[str, str, str]] = Counter()
    net_groups: dict[tuple[str, str, str], list[Event]] = defaultdict(list)
    for ev in by_id.get(3, []):
        if not _is_sysmon(ev):
            continue
        dest = ev.get("DestinationIp")
        port = ev.get("DestinationPort") or "?"
        image = ev.get("Image") or "?"
        if dest:
            net_tops[(image, dest, port)] += 1
        sev = _NET_SUSPICIOUS.get(basename(image))
        if sev and dest and not is_private_ip(dest):
            net_groups[(image.lower(), dest, port)].append(ev)
    result.network_tops = [
        {"image": img, "destination_ip": ip, "destination_port": port, "count": count}
        for (img, ip, port), count in net_tops.most_common(10)
    ]
    for evs in net_groups.values():
        ev0 = sorted(evs, key=lambda e: e.order)[0]
        image = ev0.get("Image") or "?"
        dest = ev0.get("DestinationIp")
        sev = _NET_SUSPICIOUS.get(basename(image), "MEDIUM")
        extra = ""
        if ev0.get("DestinationHostname") and ev0.get("DestinationHostname") != dest:
            extra = f" host={ev0.get('DestinationHostname')}"
        add(
            Finding(
                severity=sev,
                code="SUSPICIOUS_NETWORK_CONNECTION",
                title=f"{basename(image)} connected to {dest}:{ev0.get('DestinationPort') or '?'} "
                f"({len(evs)} time(s))",
                section="Network, files & DNS",
                why=(
                    "Sysmon 3 is a network connection made by the process in Image. Script "
                    "interpreters and "
                    "LOLBins connecting to external addresses are download/C2 shapes; ordinary "
                    "browsers "
                    "doing this would be unremarkable, which is why the rule is limited to those "
                    "images."
                ),
                evidence=[
                    _line(
                        ev0,
                        f"image={image} "
                        f"destination={dest}:{ev0.get('DestinationPort') or '?'}{extra}",
                    )
                ],
                action="Check proxy/firewall records for the destination, capture the connecting "
                "process command line, and block the destination if the connection is "
                "unexplained.",
                first_seen=_stamp(ev0),
            )
        )

    file_groups: dict[tuple[str, str], list[Event]] = defaultdict(list)
    for ev in by_id.get(11, []):
        if not _is_sysmon(ev):
            continue
        target = ev.get("TargetFilename")
        if not target:
            continue
        name = target.lower().replace("/", "\\")
        ext = "." + name.rsplit(".", 1)[-1] if "." in basename(target) else ""
        if ext not in _EXEC_EXTS:
            continue
        key = (ev.get("Image").lower(), target.lower())
        file_groups[key].append(ev)
    for evs in file_groups.values():
        ev0 = evs[0]
        target = ev0.get("TargetFilename")
        sev = "MEDIUM" if in_writable_dir(target) else "LOW"
        add(
            Finding(
                severity=sev,
                code="EXECUTABLE_FILE_CREATED",
                title=f"Executable/script file created: {basename(target)}",
                section="Network, files & DNS",
                why=(
                    "Sysmon 11 is a file creation by the process in Image (Sysmon 11 carries no "
                    "ParentImage; "
                    "the creator is the Image field). Dropping an executable or script, especially "
                    "into a "
                    "writable path, is a staging step worth tying to the process and commands "
                    "around it."
                ),
                evidence=[_line(ev0, f"image={ev0.get('Image') or '?'} created={target}")]
                + ([_line(evs[-1], f"created {len(evs)} times")] if len(evs) > 1 else []),
                action="Hash the file if still present, check its signature, and look for the "
                "created file being executed (Sysmon 1) or opened by a service/task.",
                first_seen=_stamp(ev0),
            )
        )

    dns_counter: Counter[str] = Counter()
    dns_groups: dict[tuple[str, str], list[Event]] = defaultdict(list)
    for ev in by_id.get(22, []):
        if not _is_sysmon(ev):
            continue
        name = ev.get("QueryName")
        if not name:
            continue
        dns_counter[name] += 1
        labels = [lbl for lbl in name.split(".") if lbl]
        longest = max(labels, key=len) if labels else ""
        if len(longest) >= 32 or (len(longest) >= 24 and _entropy(longest) >= 3.8):
            dns_groups[(ev.get("Image").lower(), name.lower())].append(ev)
    result.dns_tops = [
        {"query_name": name, "count": count} for name, count in dns_counter.most_common(10)
    ]
    for evs in dns_groups.values():
        ev0 = evs[0]
        add(
            Finding(
                severity="LOW",
                code="DNS_LONG_LABEL",
                title=f"Long/high-entropy DNS name queried: {_truncate(ev0.get('QueryName'), 120)}",
                section="Network, files & DNS",
                why=(
                    "Sysmon 22 is a DNS query by the process in Image. Very long or high-entropy "
                    "subdomains "
                    "can be DNS tunnelling or encoded exfiltration, but CDNs and security products "
                    "also "
                    "generate names like this. Treat it as inspect, not as a verdict."
                ),
                evidence=[
                    _line(ev0, f"image={ev0.get('Image') or '?'} query={ev0.get('QueryName')}")
                ]
                + ([_line(evs[-1], f"queried {len(evs)} times")] if len(evs) > 1 else []),
                action="Check the full query volume for the parent domain and whether the querying "
                "process should be resolving names at all.",
                first_seen=_stamp(ev0),
            )
        )

    # ---- Sysmon 7/8/10/12: image load, remote thread, process access, registry create
    # Kept narrow on purpose: these three event types also fire for ordinary
    # system and security-product activity, so each rule below needs a
    # second, value-backed condition (a sensitive target, a writable source,
    # an unsigned load, a Run key) instead of firing on the event ID alone.
    _system_sources = {
        "wininit.exe",
        "winlogon.exe",
        "csrss.exe",
        "smss.exe",
        "services.exe",
        "lsass.exe",
        "spoolsv.exe",
        "msmpeng.exe",
        "sense.exe",
    }

    def _known_system_source(image: str) -> bool:
        # A system binary name running from a writable directory is a
        # masquerade, not a known-good source.
        return basename(image) in _system_sources and not in_writable_dir(image)

    access_groups: dict[tuple[str, str], list[Event]] = defaultdict(list)
    for ev in by_id.get(10, []):
        if not _is_sysmon(ev):
            continue
        source = ev.get("SourceImage")
        target = ev.get("TargetImage")
        if not source or basename(target) != "lsass.exe":
            continue
        if _known_system_source(source):
            continue
        granted = _parse_access(ev.get("GrantedAccess"))
        # 0x10 PROCESS_VM_READ / 0x20 PROCESS_VM_WRITE are the rights that
        # read credential memory. A present mask with neither (a query-only
        # open) is not flagged; an absent mask cannot be cleared that way.
        if granted is not None and not granted == 0x1FFFFF and not (granted & 0x30):
            continue
        access_groups[(source.lower(), target.lower())].append(ev)
    for evs in access_groups.values():
        ev0 = evs[0]
        source = ev0.get("SourceImage") or "?"
        target = ev0.get("TargetImage") or "?"
        sev = "HIGH" if in_writable_dir(source) else "MEDIUM"
        bits = f"source={source} target={target}"
        if ev0.get("GrantedAccess"):
            bits += f" GrantedAccess={ev0.get('GrantedAccess')}"
        if ev0.get("CallTrace"):
            bits += f" CallTrace={_truncate(ev0.get('CallTrace'), 120)}"
        add(
            Finding(
                severity=sev,
                code="PROCESS_ACCESS_LSASS",
                title=f"{basename(source)} accessed lsass.exe (Sysmon 10, {len(evs)} time(s))",
                section="Process activity",
                why=(
                    "Sysmon 10 is an OpenProcess against the target. Opening lsass.exe with "
                    "VM read/write rights is the credential-dumping shape; some backup and "
                    "security products open it too, which is why the source path and signer "
                    "need checking before calling it dumping."
                ),
                evidence=[_line(ev0, bits)]
                + ([_line(evs[-1], f"accessed {len(evs)} times")] if len(evs) > 1 else []),
                action="Identify and hash the source binary, check its signer and parent, and "
                "force a credential rotation for accounts logged on around that time if it "
                "cannot be tied to a known product.",
                first_seen=_stamp(ev0),
            )
        )

    thread_groups: dict[tuple[str, str], list[Event]] = defaultdict(list)
    _thread_targets = {
        "lsass.exe",
        "explorer.exe",
        "winword.exe",
        "excel.exe",
        "powerpnt.exe",
        "chrome.exe",
        "firefox.exe",
        "msedge.exe",
    }
    _thread_debuggers = {"windbg.exe", "cdb.exe", "ntsd.exe", "procexp.exe", "procexp64.exe"}
    for ev in by_id.get(8, []):
        if not _is_sysmon(ev):
            continue
        source = ev.get("SourceImage")
        target = ev.get("TargetImage")
        if not source or not target or source.lower() == target.lower():
            continue
        if _known_system_source(source) or basename(source) in _thread_debuggers:
            continue
        interesting = (
            basename(target) in _thread_targets
            or in_writable_dir(source)
            or in_writable_dir(ev.get("StartModule"))
        )
        if not interesting:
            continue
        thread_groups[(source.lower(), target.lower())].append(ev)
    for evs in thread_groups.values():
        ev0 = evs[0]
        source = ev0.get("SourceImage") or "?"
        target = ev0.get("TargetImage") or "?"
        sev = (
            "HIGH"
            if basename(target) == "lsass.exe" or in_writable_dir(source)
            else "MEDIUM"
        )
        bits = f"source={source} target={target}"
        for fname in ("StartModule", "StartFunction", "StartAddress"):
            if ev0.get(fname):
                bits += f" {fname}={_truncate(ev0.get(fname), 120)}"
        add(
            Finding(
                severity=sev,
                code="REMOTE_THREAD_CREATED",
                title=(
                    f"{basename(source)} created a remote thread in {basename(target)} "
                    f"(Sysmon 8, {len(evs)} time(s))"
                ),
                section="Process activity",
                why=(
                    "Sysmon 8 records a thread created in another process, the injection step "
                    "behind process hollowing and remote code execution in a trusted process. "
                    "Debuggers and security products do this legitimately; an unknown source "
                    "in a writable path, or a target such as lsass.exe, does not have that "
                    "excuse."
                ),
                evidence=[_line(ev0, bits)]
                + ([_line(evs[-1], f"seen {len(evs)} times")] if len(evs) > 1 else []),
                action="Capture the source binary and the target process memory if unexplained, "
                "and treat the target process as compromised until cleared.",
                first_seen=_stamp(ev0),
            )
        )

    load_groups: dict[tuple[str, str], list[Event]] = defaultdict(list)
    for ev in by_id.get(7, []):
        if not _is_sysmon(ev):
            continue
        loaded = ev.get("ImageLoaded")
        if not loaded:
            continue
        name = loaded.lower().replace("/", "\\")
        ext = "." + name.rsplit(".", 1)[-1] if "." in basename(loaded) else ""
        signed = ev.get("Signed").strip().lower()
        if ext not in {".dll", ".ocx"} or signed not in {"false", "0", "no"}:
            continue
        if not in_writable_dir(loaded):
            continue
        load_groups[(ev.get("Image").lower(), loaded.lower())].append(ev)
    for evs in load_groups.values():
        ev0 = evs[0]
        loaded = ev0.get("ImageLoaded") or "?"
        add(
            Finding(
                severity="MEDIUM",
                code="UNSIGNED_DLL_LOADED",
                title=f"Unsigned DLL loaded from a writable path: {basename(loaded)}",
                section="Process activity",
                why=(
                    "Sysmon 7 is an image load by the process in Image, and this export records "
                    "the DLL as not signed, loaded from a user-writable directory. DLL "
                    "drop-in / sideloading next to a legitimate executable uses exactly that "
                    "shape; signed loads from the same paths are normal installer behaviour "
                    "and are not flagged here."
                ),
                evidence=[
                    _line(
                        ev0,
                        f"image={ev0.get('Image') or '?'} loaded={loaded} "
                        f"Signed={ev0.get('Signed')}"
                        + (
                            f" Signature={ev0.get('Signature')}"
                            if ev0.get("Signature")
                            else ""
                        ),
                    )
                ]
                + ([_line(evs[-1], f"loaded {len(evs)} times")] if len(evs) > 1 else []),
                action="Hash the DLL and the loading executable, check both signers, and look "
                "for the same DLL name in legitimate install directories.",
                first_seen=_stamp(ev0),
            )
        )

    # Sysmon 12 creates/deletes keys. The persistence-relevant case is
    # creating a Run/RunOnce/RunOnceEx key; when the value set that follows
    # is also in the input, the Sysmon 13 finding already tells that story.
    run13_pairs = {(img, tgt) for (img, tgt, _det) in run_groups}
    reg_groups: dict[tuple[str, str], list[Event]] = defaultdict(list)
    for ev in by_id.get(12, []):
        if not _is_sysmon(ev):
            continue
        if (ev.get("EventType").strip().lower()) not in {"createkey", "create"}:
            continue
        target = ev.get("TargetObject")
        segs = segments(target)
        if (
            len(segs) < 2
            or segs[-1] not in {"run", "runonce", "runonceex"}
            or segs[-2] != "currentversion"
        ):
            continue
        if (ev.get("Image").lower(), target.lower()) in run13_pairs:
            continue
        reg_groups[(ev.get("Image").lower(), target.lower())].append(ev)
    for evs in reg_groups.values():
        ev0 = evs[0]
        image = ev0.get("Image") or "?"
        sev = "HIGH" if in_writable_dir(image) or basename(image) in _INTERPRETERS else "MEDIUM"
        add(
            Finding(
                severity=sev,
                code="RUN_KEY_CREATED",
                title=f"Run key created (Sysmon 12): {ev0.get('TargetObject')}",
                section="Persistence",
                why=(
                    "Sysmon 12 shows a registry key being created. Creating a "
                    "CurrentVersion\\Run (or RunOnce/RunOnceEx) key prepares logon "
                    "persistence; no matching value set (Sysmon 13) is in this input, so "
                    "the value that will run at logon is not in the evidence."
                ),
                evidence=[_line(ev0, f"image={image} target={ev0.get('TargetObject')}")]
                + ([_line(evs[-1], f"seen {len(evs)} times")] if len(evs) > 1 else []),
                action="Read the Run key on the host to see what value was set, and check what "
                "else the writing process did.",
                first_seen=_stamp(ev0),
            )
        )

    # ---- caveats + score --------------------------------------------
    channels = result.summary["channels"]
    security_ids = {
        4624, 4625, 4648, 4672, 4697, 4698, 4720, 4728, 4732, 4756, 4768, 4769, 4771, 1102,
    }
    sysmon_ids = {1, 3, 7, 8, 10, 11, 12, 13, 19, 20, 21, 22}
    has_security = any(k.lower().startswith("security") for k in channels) or bool(
        security_ids & set(by_id)
    )
    has_sysmon = any("sysmon" in k.lower() for k in channels) or bool(sysmon_ids & set(by_id))
    if not has_security:
        result.caveats.append(
            "No Security-channel events in the input: logon, account and Kerberos sections cannot "
            "be assessed from this evidence."
        )
    if not has_sysmon:
        result.caveats.append(
            "No Sysmon events in the input: process, network, file and DNS sections rest on "
            "Security 4688 only, if present."
        )
    if not by_id.get(4624) and not by_id.get(4625):
        result.caveats.append(
            "No 4624/4625 logon events in the input: burst and spray sections are empty because "
            "the evidence is missing, not because logons were clean."
        )
    if result.summary["events_without_timestamp"]:
        result.caveats.append(
            f"{result.summary['events_without_timestamp']} event(s) had no parseable timestamp; "
            f"time-window checks used file order for those."
        )
    if errors:
        result.caveats.append(
            f"{len(errors)} malformed item(s) were excluded before analysis; counts in this brief "
            f"cover parsed events only."
        )
    if duplicates_excluded:
        result.caveats.append(
            f"{duplicates_excluded} duplicate record(s) were excluded before analysis "
            f"(same EventRecordID, Computer and Channel exported more than once); counts in "
            f"this brief cover unique records only."
        )
    if gap_enabled and result.summary["events_without_record_id"]:
        result.caveats.append(
            f"{result.summary['events_without_record_id']} of {len(events)} event(s) carry "
            "no EventRecordID: record-number gap checks cannot run on those events, and "
            "missing numbers were not guessed. Time-gap checks still apply where "
            "timestamps parse."
        )
    if sparse_gap_groups:
        shown = ", ".join(sparse_gap_groups[:3])
        extra = (
            f" and {len(sparse_gap_groups) - 3} more group(s)"
            if len(sparse_gap_groups) > 3
            else ""
        )
        result.caveats.append(
            f"EventRecordID coverage is sparse for {shown}{extra} (present IDs cover "
            "under half the span): missing record numbers there were not scored as "
            "gaps, because a filtered export leaves the same picture. Use a full "
            "channel export to check for surgically deleted records."
        )
    events_4688 = by_id.get(4688, [])
    missing_cmd = sum(1 for e in events_4688 if not e.get("CommandLine"))
    if events_4688 and missing_cmd:
        result.caveats.append(
            f"{missing_cmd} of {len(events_4688)} Security 4688 event(s) carry no CommandLine: "
            f"that field needs the 'Include command line in process creation events' audit "
            f"setting, so 4688 findings here rest on image and parent only."
        )

    findings.sort(
        key=lambda f: (
            _SEVERITY_ORDER.get(f.severity, 9),
            f.first_seen,
            f.code,
            " ".join(f.evidence),
        )
    )
    total = sum(f.points for f in findings)
    breakdown = [
        {
            "severity": f.severity,
            "code": f.code,
            "title": f.title,
            "points": f.points,
            "reason": f.why.split(".")[0].strip() + ".",
        }
        for f in findings
        if f.points
    ]
    result.score = {
        "total": total,
        "note": "Triage aid only; every point above is itemised with its reason.",
        "breakdown": breakdown,
    }
    return result


_MIN_TS = datetime.min.replace(tzinfo=UTC)


# ---- rendering ------------------------------------------------------


def _finding_lines(finding: Finding, markdown: bool) -> list[str]:
    if markdown:
        lines = [
            f"### [{finding.severity}] {finding.code} - {finding.title} ({finding.points} pts)",
            "",
            f"**What happened:** {finding.title}.",
            "",
            f"**Why it matters:** {finding.why}",
            "",
            "**Evidence:**",
        ]
        lines += [f"- {e}" for e in finding.evidence]
        lines += ["", f"**Check / fix:** {finding.action}", ""]
        return lines
    lines = [
        f"[{finding.severity}] {finding.code} - {finding.title} ({finding.points} pts)",
        f"  Why it matters: {finding.why}",
        "  Evidence:",
    ]
    lines += [f"    - {e}" for e in finding.evidence]
    lines += [f"  Check / fix: {finding.action}"]
    return lines


_SECTIONS = [
    "Logons",
    "Accounts & privilege",
    "Process activity",
    "Persistence",
    "Hardening & tampering",
    "Network, files & DNS",
]


def render_human(analysis: Analysis, tool: str, version: str) -> str:
    s = analysis.summary
    out: list[str] = []
    out.append(f"{tool} incident brief (v{version})")
    out.append("=" * 60)
    out.append(f"Files: {', '.join(s['files']) or '(none)'}")
    events_line = (
        f"Events parsed: {s['events_parsed']}  Malformed items excluded: {s['parse_errors']}"
    )
    if s.get("duplicate_events_excluded"):
        events_line += f"  Duplicate records excluded: {s['duplicate_events_excluded']}"
    out.append(events_line)
    out.append(f"Hosts: {', '.join(s['hosts']) or '(none in input)'}")
    window = f"{s['window_start']} -> {s['window_end']}" if s["window_start"] else "(no timestamps)"
    out.append(f"Window: {window}")
    chans = ", ".join(f"{k}={v}" for k, v in s["channels"].items()) or "(none)"
    out.append(f"Channels: {chans}")
    out.append("")
    out.append(f"Score: {analysis.score['total']} points (triage aid only, itemised below)")
    if analysis.score["breakdown"]:
        for item in analysis.score["breakdown"]:
            out.append(f"  +{item['points']} [{item['severity']}] {item['code']}: {item['title']}")
    else:
        out.append("  No scored findings. INFO items, if any, carry no points.")
    out.append("")

    if analysis.logon_summary:
        out.append("Logon picture (4624/4625 by account and source):")
        for row in analysis.logon_summary[:15]:
            types = "/".join(row["logon_types"]) or "?"
            out.append(
                f"  {row['user']:<24} from {row['source']:<18} success={row['success']} "
                f"failure={row['failure']} LogonType={types}"
            )
        if len(analysis.logon_summary) > 15:
            extra = len(analysis.logon_summary) - 15
            out.append(f"  ... and {extra} more account/source pair(s) (see --json for all)")
        out.append("")

    for section in _SECTIONS:
        section_findings = [f for f in analysis.findings if f.section == section]
        out.append(section.upper())
        out.append("-" * len(section))
        if not section_findings:
            out.append("  No findings in this section for the parsed input.")
            out.append("")
        for finding in section_findings:
            out += _finding_lines(finding, markdown=False)
            out.append("")

    out.append("PROCESS PAIRS (top parent -> child)")
    out.append("-" * 36)
    if analysis.process_pairs:
        for pair in analysis.process_pairs:
            out.append(
                f"  {pair['count']:>4}  {pair['parent']} -> {pair['child']}  "
                f"({', '.join(pair['sources'])})"
            )
    else:
        out.append(
            "  No parent/child pairs in the input (Sysmon 1 ParentImage/Image or 4688 "
            "ParentProcessName/NewProcessName)."
        )
    out.append("")

    out.append("NETWORK (Sysmon 3 destinations)")
    out.append("-" * 32)
    if analysis.network_tops:
        for row in analysis.network_tops:
            out.append(
                f"  {row['count']:>4}  {row['image']} -> "
                f"{row['destination_ip']}:{row['destination_port']}"
            )
    else:
        out.append("  No Sysmon 3 events in the input.")
    out.append("")

    out.append("DNS (Sysmon 22 most queried)")
    out.append("-" * 28)
    if analysis.dns_tops:
        for row in analysis.dns_tops:
            out.append(f"  {row['count']:>4}  {row['query_name']}")
    else:
        out.append("  No Sysmon 22 events in the input.")
    out.append("")

    out.append("CAVEATS")
    out.append("-" * 7)
    if analysis.caveats:
        out += [f"  - {c}" for c in analysis.caveats]
    else:
        out.append("  None beyond the parsed input itself.")
    out.append("")
    return "\n".join(out)


def render_markdown(analysis: Analysis, tool: str, version: str) -> str:
    s = analysis.summary
    out: list[str] = [f"# {tool} incident brief (v{version})", ""]
    out.append(f"- Files: {', '.join(s['files']) or '(none)'}")
    md_events = (
        f"- Events parsed: {s['events_parsed']} (malformed items excluded: {s['parse_errors']}"
    )
    if s.get("duplicate_events_excluded"):
        md_events += f", duplicate records excluded: {s['duplicate_events_excluded']}"
    out.append(md_events + ")")
    out.append(f"- Hosts: {', '.join(s['hosts']) or '(none in input)'}")
    out.append(f"- Window: {s['window_start'] or '(no timestamps)'} -> {s['window_end'] or ''}")
    out.append(f"- Channels: {', '.join(f'{k}={v}' for k, v in s['channels'].items()) or '(none)'}")
    out.append("")
    out.append(f"**Score: {analysis.score['total']} points** (triage aid only; breakdown below).")
    out.append("")
    if analysis.score["breakdown"]:
        out.append("| Points | Severity | Code | Finding |")
        out.append("|---:|---|---|---|")
        for item in analysis.score["breakdown"]:
            title = item["title"].replace("|", "\\|")
            out.append(f"| {item['points']} | {item['severity']} | {item['code']} | {title} |")
        out.append("")
    if analysis.logon_summary:
        out.append("## Logon picture")
        out.append("")
        out.append("| User | Source | Success | Failure | LogonType |")
        out.append("|---|---|---:|---:|---|")
        for row in analysis.logon_summary[:15]:
            types = "/".join(row["logon_types"]) or "?"
            out.append(
                f"| {row['user']} | {row['source']} | {row['success']} | {row['failure']} | "
                f"{types} |"
            )
        if len(analysis.logon_summary) > 15:
            extra = len(analysis.logon_summary) - 15
            out.append(f"- ... and {extra} more account/source pair(s) (see --json for all)")
        out.append("")
    for section in _SECTIONS:
        section_findings = [f for f in analysis.findings if f.section == section]
        out.append(f"## {section}")
        out.append("")
        if not section_findings:
            out.append("No findings in this section for the parsed input.")
            out.append("")
        for finding in section_findings:
            out += _finding_lines(finding, markdown=True)
    out.append("## Process pairs")
    out.append("")
    if analysis.process_pairs:
        out.append("| Count | Parent -> Child | Sources |")
        out.append("|---:|---|---|")
        for pair in analysis.process_pairs:
            out.append(
                f"| {pair['count']} | {pair['parent']} -> {pair['child']} | "
                f"{', '.join(pair['sources'])} |"
            )
        out.append("")
    else:
        out.append("No parent/child pairs in the input.")
        out.append("")
    out.append("## Caveats")
    out.append("")
    out += [f"- {c}" for c in analysis.caveats] or ["- None beyond the parsed input itself."]
    out.append("")
    return "\n".join(out)
