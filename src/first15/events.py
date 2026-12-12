"""Parsing and normalisation for Windows Security/Sysmon exports."""

from __future__ import annotations

import csv
import json
import re
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path

# Key normalisation: exporter variants ("Event ID", "EventID", "event_id")
# collapse to one lookup key. Values are the canonical field names used in
# the real event schemas. Unknown keys are kept under their original name.
_ALIASES = {
    "eventid": "EventID",
    "id": "EventID",
    "timecreated": "Timestamp",
    "timestamp": "Timestamp",
    "systime": "Timestamp",
    "utctime": "Timestamp",
    "datetime": "Timestamp",
    "eventtime": "Timestamp",
    "time": "Timestamp",
    "computer": "Computer",
    "computername": "Computer",
    "machinename": "Computer",
    "hostname": "Computer",
    "channel": "Channel",
    "providername": "Provider",
    "provider": "Provider",
    "sourceaddress": "IpAddress",
    "ipaddress": "IpAddress",
    "sourcenetworkaddress": "IpAddress",
    "targetusername": "TargetUserName",
    "subjectusername": "SubjectUserName",
    "subjectdomainname": "SubjectDomainName",
    "targetdomainname": "TargetDomainName",
    "membersid": "MemberSid",
    "membername": "MemberName",
    "eventrecordid": "EventRecordID",
    "recordid": "EventRecordID",
    "imagepath": "ImagePath",
    "sourceip": "IpAddress",
    "clientaddress": "IpAddress",
    "sourceimage": "SourceImage",
    "targetimage": "TargetImage",
    "grantedaccess": "GrantedAccess",
    "calltrace": "CallTrace",
    "imageloaded": "ImageLoaded",
    "signed": "Signed",
    "signaturestatus": "SignatureStatus",
    "signature": "Signature",
    "startmodule": "StartModule",
    "startfunction": "StartFunction",
    "startaddress": "StartAddress",
    "failurecode": "FailureCode",
    "preauthtype": "PreAuthType",
    "logontype": "LogonType",
    "newprocessname": "NewProcessName",
    "commandline": "CommandLine",
    "parentprocessname": "ParentProcessName",
    "parentimage": "ParentImage",
    "image": "Image",
    "destinationip": "DestinationIp",
    "destinationport": "DestinationPort",
    "destinationhostname": "DestinationHostname",
    "targetfilename": "TargetFilename",
    "targetobject": "TargetObject",
    "queryname": "QueryName",
    "querytype": "QueryType",
    "ticketencryptiontype": "TicketEncryptionType",
    "servicename": "ServiceName",
    "servicefilename": "ServiceFileName",
    "servicetype": "ServiceType",
    "starttype": "StartType",
    "taskname": "TaskName",
    "taskcontent": "TaskContent",
    "privilegelist": "PrivilegeList",
    "processid": "ProcessId",
    "processguid": "ProcessGuid",
    "eventtype": "EventType",
    "details": "Details",
    "message": "Message",
    "status": "Status",
    "substatus": "SubStatus",
}

_SUPPORTED = {".json", ".jsonl", ".ndjson", ".xml", ".csv", ".evtx"}


def _norm_key(key: str) -> str:
    return re.sub(r"[^a-z0-9]", "", key.lower())


def _canonical(key: str) -> str:
    return _ALIASES.get(_norm_key(key), key.strip())


def _clean_field(text: str) -> str:
    # One field must stay on one evidence line: drop control characters
    # (ESC included) and collapse every whitespace run to a single space.
    text = re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f\ud800-\udfff]", "", text or "")
    return re.sub(r"\s+", " ", text).strip()


def _container_too_deep(value: object, limit: int = 20) -> bool:
    # Iterative, so measuring a hostile value cannot recurse.
    stack: list[tuple[object, int]] = [(value, 1)]
    while stack:
        node, depth = stack.pop()
        if depth > limit:
            return True
        if isinstance(node, dict):
            stack.extend((child, depth + 1) for child in node.values())
        elif isinstance(node, (list, tuple)):
            stack.extend((child, depth + 1) for child in node)
    return False


def _stringify(value: object) -> str:
    # Unwrap Value/#text wrappers in a bounded loop instead of recursing:
    # exporter objects can nest those wrappers far deeper than the Python
    # recursion limit, and the C JSON decoder's own depth limit varies by
    # platform. Anything still nested after the bound is dropped.
    for _ in range(100):
        if value is None:
            return ""
        if isinstance(value, bool):
            return str(value).lower()
        if isinstance(value, (int, float)):
            return str(value)
        if isinstance(value, str):
            return value
        if isinstance(value, dict) and set(value) == {"Value"}:
            value = value["Value"]
            continue
        if isinstance(value, dict) and "#text" in value:
            value = value["#text"]
            continue
        break
    else:
        return ""
    if isinstance(value, (dict, list, tuple)) and _container_too_deep(value):
        # A field nested this deep is not evidence text; drop the field
        # rather than serialising an arbitrarily deep structure.
        return ""
    try:
        return json.dumps(value, ensure_ascii=False, sort_keys=True)
    except (RecursionError, TypeError, ValueError):
        return ""


def _decode_bytes(data: bytes) -> str:
    # PowerShell 5.1 Out-File writes UTF-16LE; wevtutil and other exporters
    # write UTF-8. Accept both, with or without a BOM, instead of replacing
    # undecodable bytes and silently losing the events.
    if data.startswith((b"\xff\xfe\x00\x00", b"\x00\x00\xfe\xff")):
        return data.decode("utf-32", errors="replace")
    if data.startswith((b"\xff\xfe", b"\xfe\xff")):
        return data.decode("utf-16", errors="replace")
    if data.startswith(b"\xef\xbb\xbf"):
        return data.decode("utf-8-sig", errors="replace")
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        return data.decode("utf-16", errors="replace")
    if "\x00" in text[:200]:
        # UTF-16 without a BOM decodes as UTF-8 with NULs between characters.
        even_nulls = text[0:200:2].count("\x00")
        odd_nulls = text[1:200:2].count("\x00")
        if max(even_nulls, odd_nulls) > 20:
            return data.decode("utf-16-le" if odd_nulls > even_nulls else "utf-16-be",
                                errors="replace")
    return text


def parse_timestamp(raw: str) -> datetime | None:
    text = (raw or "").strip()
    if not text:
        return None
    match = re.match(r"^/Date\((-?\d+)(?:[+-]\d{4})?\)/$", text)
    if match:
        try:
            return datetime.fromtimestamp(int(match.group(1)) / 1000, tz=UTC)
        except (OverflowError, OSError, ValueError):
            return None
    candidate = text[:-1] + "+00:00" if text.endswith("Z") else text
    try:
        parsed = datetime.fromisoformat(candidate)
    except ValueError:
        parsed = None
        for fmt in (
            "%Y-%m-%d %H:%M:%S.%f",
            "%Y-%m-%d %H:%M:%S",
            "%Y/%m/%d %H:%M:%S",
            "%m/%d/%Y %H:%M:%S",
            "%d/%m/%Y %H:%M:%S",
            "%m/%d/%Y %I:%M:%S %p",
            "%m/%d/%Y %I:%M:%S.%f %p",
        ):
            try:
                parsed = datetime.strptime(text, fmt)
                break
            except ValueError:
                continue
        if parsed is None:
            return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=UTC)
    try:
        return parsed.astimezone(UTC)
    except OverflowError:
        # A year-9999 (or year-1) local time whose UTC conversion falls
        # outside the representable range is unparseable, not fatal.
        return None


@dataclass
class Event:
    event_id: int
    timestamp_raw: str = ""
    timestamp: datetime | None = None
    computer: str = ""
    channel: str = ""
    source_file: str = ""
    order: int = 0
    fields: dict[str, str] = field(default_factory=dict)

    def get(self, name: str, default: str = "") -> str:
        canonical = _canonical(name)
        if canonical in self.fields:
            return self.fields[canonical]
        wanted = _norm_key(name)
        for key, value in self.fields.items():
            if _norm_key(key) == wanted:
                return value
        return default

    def has(self, name: str) -> bool:
        return bool(self.get(name))


@dataclass
class ParseResult:
    events: list[Event] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    files: list[str] = field(default_factory=list)
    duplicates_excluded: int = 0


class InputError(Exception):
    """Fatal input problem (missing file, unreadable format, no events)."""


def _event_id_from(value: object) -> int | None:
    # Bounded loop for the same reason as _stringify: #text/Value wrappers
    # around an ID can nest arbitrarily deep in a hostile export.
    for _ in range(100):
        if isinstance(value, bool):
            return None
        if isinstance(value, int):
            return value
        if isinstance(value, float) and value.is_integer():
            return int(value)
        if isinstance(value, str):
            match = re.match(r"^\s*(\d+)(?:\.0+)?\s*$", value)
            if match:
                digits = match.group(1).lstrip("0") or "0"
                return int(digits) if len(digits) <= 18 else None
            return None
        if isinstance(value, dict):
            value = value.get("#text") or value.get("Value")
            continue
        return None
    return None


def _flatten_mapping(obj: dict) -> dict[str, str]:
    """Flatten one exporter object to named fields, tolerantly.

    Handles flat objects, {"Event": {...}} wrappers, System/EventData
    nesting, Data lists with Name attributes, and Get-WinEvent style
    objects. Positional Properties arrays are never mapped to named
    fields: without a schema there is no honest way to label them.
    """
    out: dict[str, str] = {}

    def add(name: str, value: object) -> None:
        canonical = _canonical(name)
        text = _clean_field(_stringify(value))
        if text != "" and canonical not in out:
            out[canonical] = text

    def walk(mapping: dict, depth: int) -> None:
        if depth > 4:
            return
        for key, value in mapping.items():
            if not isinstance(key, str):
                continue
            low = key.lower()
            if low == "event" and isinstance(value, dict):
                walk(value, depth + 1)
            elif low in {"system", "eventdata", "userdata", "debugdata"} and isinstance(
                value, dict
            ):
                walk(value, depth + 1)
            elif low == "data" and isinstance(value, list):
                for item in value:
                    if isinstance(item, dict):
                        attrs = item.get("#attributes") or {}
                        name = item.get("Name") or item.get("@Name") or attrs.get("Name")
                        if name:
                            add(str(name), item.get("#text", item.get("Value", "")))
                    elif item is not None:
                        add(f"Data{len(out)}", item)
            elif low == "data" and isinstance(value, dict):
                for name, item in value.items():
                    add(str(name), item)
            elif low == "properties" and isinstance(value, list):
                # Keep only what can be labelled honestly.
                vals = [_stringify(v) for v in value]
                out.setdefault("PropertyCount", str(len(vals)))
            elif (
                isinstance(value, dict)
                and depth < 2
                and not (set(value) <= {"Value", "#text", "#attributes"})
            ):
                walk(value, depth + 1)
            elif isinstance(value, list) and value and all(isinstance(v, dict) for v in value):
                continue
            else:
                add(key, value)

    walk(obj, 0)
    return out


def _make_event(fields: dict[str, str], source_file: str, order: int) -> Event:
    raw_id = fields.get("EventID", "")
    event_id = _event_id_from(raw_id)
    if event_id is None or event_id <= 0:
        raise ValueError("missing or invalid EventID")
    cleaned = {k: _clean_field(str(v)) for k, v in fields.items() if k != "EventID"}
    ts_raw = cleaned.get("Timestamp", "")
    return Event(
        event_id=event_id,
        timestamp_raw=ts_raw,
        timestamp=parse_timestamp(ts_raw),
        computer=cleaned.get("Computer", ""),
        channel=cleaned.get("Channel", ""),
        source_file=source_file,
        order=order,
        fields=cleaned,
    )


def _events_from_object(
    obj: object, source_file: str, result: ParseResult, depth: int = 0
) -> None:
    if depth > 100:
        result.errors.append(f"{source_file}: JSON nesting too deep (item excluded)")
        return
    if isinstance(obj, list):
        for item in obj:
            _events_from_object(item, source_file, result, depth + 1)
        return
    if isinstance(obj, dict):
        for key in ("events", "Events", "records", "Records"):
            if isinstance(obj.get(key), list):
                for item in obj[key]:
                    _events_from_object(item, source_file, result, depth + 1)
                return
        order = len(result.events) + len(result.errors)
        try:
            result.events.append(_make_event(_flatten_mapping(obj), source_file, order))
        except (RecursionError, ValueError) as exc:
            result.errors.append(f"{source_file}: {exc} (item excluded)")
        return
    result.errors.append(f"{source_file}: JSON item is not an object (item excluded)")


# The C JSON decoder accepts far deeper nesting on some platforms than on
# others, so depth is capped by scanning the text first. Brackets inside
# string literals do not count. The cap matches the depth guard in
# _events_from_object: real flat event exports nest only a few levels.
_JSON_MAX_DEPTH = 100
_JSON_TOKEN_RE = re.compile(r'"(?:\\.|[^"\\])*"|[\[{]|[\]}]')


def _json_depth_exceeds(text: str) -> bool:
    depth = 0
    for match in _JSON_TOKEN_RE.finditer(text):
        token = match.group(0)
        if token[0] == '"':
            continue
        if token in "[{":
            depth += 1
            if depth > _JSON_MAX_DEPTH:
                return True
        elif depth:
            depth -= 1
    return False


def _truncate_deep_json(text: str) -> str:
    # Replace any container nested past the cap with null, keeping the rest
    # of the text intact. A deep irrelevant field then drops out of its
    # event (see _stringify) instead of taking the whole event, or every
    # event in a JSON array, with it. Text within the cap is returned
    # unchanged, so ordinary exports parse exactly as before. Invalid JSON
    # stays invalid: the caller still sees its ValueError.
    if not _json_depth_exceeds(text):
        return text
    out: list[str] = []
    depth = 0
    skipping = 0
    in_string = False
    escaped = False
    for ch in text:
        if skipping:
            if in_string:
                if escaped:
                    escaped = False
                elif ch == "\\":
                    escaped = True
                elif ch == '"':
                    in_string = False
            elif ch == '"':
                in_string = True
            elif ch in "[{":
                skipping += 1
            elif ch in "]}":
                skipping -= 1
            continue
        if in_string:
            out.append(ch)
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == '"':
                in_string = False
        elif ch == '"':
            in_string = True
            out.append(ch)
        elif ch in "[{":
            if depth >= _JSON_MAX_DEPTH:
                out.append("null")
                skipping = 1
            else:
                depth += 1
                out.append(ch)
        elif ch in "]}":
            if depth:
                depth -= 1
            out.append(ch)
        else:
            out.append(ch)
    return "".join(out)


def _parse_json_text(text: str, source_file: str, result: ParseResult) -> None:
    stripped = text.strip()
    if not stripped:
        result.errors.append(f"{source_file}: empty file")
        return
    # Try the whole text first, truncated at the depth cap, so a deep field
    # in one array element keeps its siblings. A text that is not one JSON
    # value (JSONL) falls through to per-line handling, where the same
    # truncation applies per line, so good lines around a deep field stay.
    try:
        parsed = json.loads(_truncate_deep_json(stripped))
    except RecursionError:
        result.errors.append(f"{source_file}: JSON nesting too deep (item excluded)")
        return
    except ValueError:
        parsed = None
    else:
        _events_from_object(parsed, source_file, result)
        return
    events_before = len(result.events)
    errors_before = len(result.errors)
    for line_no, line in enumerate(stripped.splitlines(), 1):
        if not line.strip():
            continue
        try:
            item = json.loads(_truncate_deep_json(line))
        except RecursionError:
            result.errors.append(
                f"{source_file}:{line_no}: JSON nesting too deep (line excluded)"
            )
            continue
        except ValueError:
            result.errors.append(f"{source_file}:{line_no}: invalid JSON (line excluded)")
            continue
        _events_from_object(item, source_file, result)
    if len(result.events) != events_before or stripped[:1] not in "{[":
        return
    # Pretty-printed objects concatenated back to back (one ConvertTo-Json
    # per record) are neither one JSON value nor JSONL. Decode them in
    # sequence; only use this when per-line handling found no events, and
    # drop the per-line errors it produced.
    sequence_text = _truncate_deep_json(stripped)
    decoder = json.JSONDecoder()
    values: list[object] = []
    index = 0
    try:
        while index < len(sequence_text):
            while index < len(sequence_text) and sequence_text[index].isspace():
                index += 1
            if index >= len(sequence_text):
                break
            value, index = decoder.raw_decode(sequence_text, index)
            values.append(value)
    except (RecursionError, ValueError):
        return
    if not values:
        return
    del result.events[events_before:]
    del result.errors[errors_before:]
    for value in values:
        _events_from_object(value, source_file, result)


def _local(tag: str) -> str:
    return tag.rsplit("}", 1)[-1]


def _parse_xml_text(text: str, source_file: str, result: ParseResult) -> None:
    # A UTF-16 export declares encoding="UTF-16"; after decoding to str that
    # declaration is wrong for the bytes we hand the parser, so drop it.
    body = re.sub(r"^\s*<\?xml[^>]*\?>", "", text.lstrip("\ufeff"), count=1)
    if re.search(r"<!\s*ENTITY", body, re.IGNORECASE):
        # Real event XML carries no DOCTYPE entities; refuse them rather than
        # letting an internal entity expansion blow up on a hostile export.
        result.errors.append(f"{source_file}: invalid XML (entity declarations not allowed)")
        return
    try:
        root = ET.fromstring(body.encode("utf-8", errors="replace"))
    except (ET.ParseError, UnicodeError, ValueError, RecursionError) as exc:
        if "junk after document element" not in str(exc):
            result.errors.append(f"{source_file}: invalid XML ({exc})")
            return
        # Per-record dumps (<Event> after <Event>, no wrapper) are one
        # document too many. Retry under a synthetic root; the entity
        # refusal above has already run on the whole body.
        wrapped = re.sub(r"<\?xml[^>]*\?>", "", body)
        try:
            root = ET.fromstring(
                f"<Events>{wrapped}</Events>".encode("utf-8", errors="replace")
            )
        except (ET.ParseError, UnicodeError, ValueError, RecursionError):
            result.errors.append(f"{source_file}: invalid XML ({exc})")
            return
    event_elems = [el for el in root.iter() if _local(el.tag) == "Event"]
    if not event_elems:
        result.errors.append(f"{source_file}: no Event elements in XML")
        return
    for elem in event_elems:
        fields: dict[str, str] = {}

        def find_child(parent: ET.Element, name: str) -> ET.Element | None:
            for child in parent:
                if _local(child.tag) == name:
                    return child
            return None

        system = find_child(elem, "System")
        scope = system if system is not None else elem
        eid_el = find_child(system, "EventID") if system is not None else None
        if eid_el is None:
            eid_el = next((el for el in elem.iter() if _local(el.tag) == "EventID"), None)
        if eid_el is not None and eid_el.text:
            fields["EventID"] = eid_el.text.strip()
        rec_el = find_child(system, "EventRecordID") if system is not None else None
        if rec_el is None:
            rec_el = next(
                (el for el in elem.iter() if _local(el.tag) == "EventRecordID"), None
            )
        if rec_el is not None and rec_el.text and rec_el.text.strip():
            fields["EventRecordID"] = rec_el.text.strip()
        for child in scope.iter():
            name = _local(child.tag)
            if name == "TimeCreated":
                # Real Event XML carries the time in SystemTime, with no text.
                value = (child.get("SystemTime") or child.text or "").strip()
                if value:
                    fields["Timestamp"] = value
            elif name in {"Computer", "Channel"} and child.text:
                fields[_canonical(name)] = child.text.strip()
            elif name == "Provider" and child.get("Name"):
                fields["Provider"] = child.get("Name", "")
        for section_name in ("EventData", "UserData", "DebugData"):
            section = find_child(elem, section_name)
            if section is None:
                continue
            for child in section:
                if _local(child.tag) != "Data":
                    continue
                data_name = child.get("Name")
                if data_name and child.text is not None:
                    if _canonical(data_name) not in fields:
                        fields[_canonical(data_name)] = child.text.strip()
        order = len(result.events) + len(result.errors)
        try:
            result.events.append(_make_event(fields, source_file, order))
        except ValueError as exc:
            result.errors.append(f"{source_file}: {exc} (event excluded)")


def _parse_csv_text(text: str, source_file: str, result: ParseResult) -> None:
    lines = text.splitlines()
    if not lines:
        result.errors.append(f"{source_file}: empty file")
        return
    import io

    # PowerShell Export-Csv writes a "#TYPE ..." first line and hand-built
    # exports can start with blank lines; neither is the header row.
    start = 0
    while start < len(lines) and not lines[start].strip():
        start += 1
    if start < len(lines) and lines[start].lstrip().startswith("#TYPE"):
        start += 1
        while start < len(lines) and not lines[start].strip():
            start += 1
    body_lines = lines[start:]

    # Comma is the wevtutil/PowerShell Export-Csv delimiter. Some European
    # Excel re-exports use ';' (or a tab); pick the delimiter that best
    # describes the header line instead of failing every row.
    header = next((ln for ln in body_lines if ln.strip()), "")
    delimiter = ","
    counts = {d: header.count(d) for d in (",", ";", "\t")}
    best = max(counts, key=lambda d: counts[d])
    if counts[best] > counts[","]:
        delimiter = best
    reader = csv.DictReader(io.StringIO("\n".join(body_lines)), delimiter=delimiter)
    try:
        # Reading the header can itself raise csv.Error (an oversized
        # header field, a NUL byte), so it belongs inside the same guard
        # as the row loop below, not ahead of it.
        fieldnames = reader.fieldnames
    except csv.Error as exc:
        result.errors.append(f"{source_file}: invalid CSV ({exc})")
        return
    if not fieldnames:
        result.errors.append(f"{source_file}: CSV has no header row")
        return
    def _cell_text(cell: object) -> str:
        # DictReader puts surplus columns in a list under the None key, so
        # a cell value is not always a string.
        if isinstance(cell, list):
            return "".join(str(c or "") for c in cell)
        return str(cell or "")

    try:
        for row_no, row in enumerate(reader, 2):
            if not row or all(not _cell_text(v).strip() for v in row.values()):
                continue
            fields = {
                _canonical(str(k)): _clean_field(_cell_text(v))
                for k, v in row.items()
                if k is not None
            }
            order = len(result.events) + len(result.errors)
            try:
                result.events.append(_make_event(fields, source_file, order))
            except ValueError as exc:
                result.errors.append(f"{source_file}:{row_no}: {exc} (row excluded)")
    except csv.Error as exc:
        # One oversized or malformed field ends the file with one root error.
        result.errors.append(f"{source_file}: invalid CSV ({exc})")


def _parse_evtx_file(path: Path, result: ParseResult) -> None:
    try:
        from Evtx.Evtx import Evtx  # type: ignore[import-untyped]
    except Exception as exc:
        # A broken optional install is still an input error for the caller,
        # not a traceback: the message says how to fix or work around it.
        raise InputError(
            f"{path.name}: reading binary .evtx needs the optional python-evtx "
            'package. Install with: pip install "first15[evtx]" '
            "or export events to JSON/XML first."
        ) from exc
    try:
        with path.open("rb") as handle:
            for record in Evtx(handle).records():
                xml_text = record.xml()
                if isinstance(xml_text, bytes):
                    xml_text = xml_text.decode("utf-8", errors="replace")
                _parse_xml_text(xml_text, str(path), result)
    except InputError:
        raise
    except Exception as exc:  # corrupt evtx should be one clear error
        raise InputError(f"{path.name}: failed to read .evtx file ({exc})") from exc


def _expand_inputs(paths: list[str]) -> list[tuple[Path, bool]]:
    # Second element is True when the file was named explicitly (as opposed
    # to found by scanning a directory): explicit .evtx problems are fatal,
    # files found by a directory scan are best-effort.
    files: list[tuple[Path, bool]] = []
    for raw in paths:
        path = Path(raw)
        try:
            exists = path.exists()
        except (OSError, ValueError):
            exists = False
        if not exists:
            raise InputError(f"input not found: {raw}")
        try:
            is_dir = path.is_dir()
        except (OSError, ValueError):
            is_dir = False
        if is_dir:
            try:
                found = sorted(
                    p
                    for p in path.iterdir()
                    if p.is_file() and p.suffix.lower() in _SUPPORTED
                )
            except OSError as exc:
                raise InputError(f"cannot read directory: {raw}: {exc}") from exc
            if not found:
                raise InputError(f"no supported event files in directory: {raw}")
            files.extend((p, False) for p in found)
        else:
            files.append((path, True))
    return files


def expand_inputs(paths: list[str]) -> list[Path]:
    return [p for p, _explicit in _expand_inputs(paths)]


def _dedupe_events(result: ParseResult) -> None:
    # The same record exported twice (two collectors, overlapping files, the
    # same path named twice) must not double-count. EventRecordID is unique
    # per log on one host, so (record, computer, channel) identifies a
    # record; without a record ID there is no honest way to call two
    # similar events the same event, so they are kept. A copy that omits
    # Computer or Channel does not contradict the other copy, so missing
    # counts as matching on either side; present values from a duplicate
    # copy enrich the kept identity for later copies.
    seen: dict[str, list[list[str]]] = {}
    unique: list[Event] = []
    for ev in result.events:
        record = ev.get("EventRecordID").strip().lower()
        if record:
            computer = ev.computer.strip().lower()
            channel = ev.channel.strip().lower()
            match: list[str] | None = None
            for entry in seen.get(record, []):
                if (entry[0] or computer or entry[1] or channel) and (
                    not entry[0] or not computer or entry[0] == computer
                ) and (not entry[1] or not channel or entry[1] == channel):
                    match = entry
                    break
            if match is not None:
                result.duplicates_excluded += 1
                if computer and not match[0]:
                    match[0] = computer
                if channel and not match[1]:
                    match[1] = channel
                continue
            seen.setdefault(record, []).append([computer, channel])
        unique.append(ev)
    result.events = unique


def load_paths(paths: list[str]) -> ParseResult:
    result = ParseResult()
    for path, explicit in _expand_inputs(paths):
        result.files.append(str(path))
        if path.suffix.lower() == ".evtx":
            try:
                _parse_evtx_file(path, result)
            except InputError as exc:
                if explicit:
                    raise
                result.errors.append(f"{exc} (file skipped)")
            continue
        try:
            text = _decode_bytes(path.read_bytes())
        except OSError as exc:
            raise InputError(f"cannot read {path}: {exc}") from exc
        stripped = text.lstrip("\ufeff \t\r\n")
        if path.suffix.lower() == ".csv":
            _parse_csv_text(text, str(path), result)
        elif stripped.startswith("<"):
            _parse_xml_text(text, str(path), result)
        elif path.suffix.lower() in {".json", ".jsonl", ".ndjson"} or stripped[:1] in "[{":
            _parse_json_text(text, str(path), result)
        else:
            result.errors.append(f"{path}: unsupported format (skipped)")
    _dedupe_events(result)
    # Keep a stable order: timestamped events by time, others by input order.
    result.events.sort(key=lambda e: (e.timestamp is None, e.timestamp, e.order))
    return result
