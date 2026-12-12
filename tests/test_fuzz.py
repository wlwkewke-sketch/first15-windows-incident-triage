import contextlib
import importlib.util
import io
import json
import sys
import types
from datetime import UTC, datetime, timedelta, timezone

import pytest
from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st

from first15.brief import Config, analyze, render_human, render_markdown
from first15.cli import main
from first15.events import InputError, load_paths, parse_timestamp

SUFFIXES = st.sampled_from(
    [".json", ".jsonl", ".ndjson", ".xml", ".csv", ".evtx"]
)
TEXT_SUFFIXES = st.sampled_from([".json", ".jsonl", ".ndjson", ".xml", ".csv"])
JSON_SUFFIXES = st.sampled_from([".json", ".jsonl", ".ndjson"])


@pytest.fixture(scope="session")
def shared_tmp(tmp_path_factory):
    return tmp_path_factory.mktemp("first15-fuzz")


def _load_no_leak(path):
    try:
        return load_paths([str(path)])
    except InputError:
        return None


def _assert_events_sane(result):
    for ev in result.events:
        assert isinstance(ev.event_id, int) and not isinstance(ev.event_id, bool)
        assert ev.event_id > 0
        assert all(isinstance(k, str) and isinstance(v, str) for k, v in ev.fields.items())
        if ev.timestamp is not None:
            assert ev.timestamp.tzinfo is not None
            assert ev.timestamp.utcoffset() == timedelta(0)


def _assert_analysis_runs(result):
    analysis = analyze(
        result.events, Config(), result.files, result.errors, result.duplicates_excluded
    )
    json.dumps(analysis.to_dict())
    if result.events:
        assert render_human(analysis, "first15", "0.1.0")
        assert render_markdown(analysis, "first15", "0.1.0")
    return analysis


@settings(
    max_examples=150,
    deadline=None,
    derandomize=True,
    suppress_health_check=[HealthCheck.too_slow],
)
@given(data=st.binary(max_size=512), suffix=SUFFIXES)
def test_arbitrary_bytes_any_format(shared_tmp, data, suffix):
    path = shared_tmp / f"input{suffix}"
    path.write_bytes(data)
    try:
        result = load_paths([str(path)])
    except InputError as exc:
        if suffix == ".evtx" and importlib.util.find_spec("Evtx") is None:
            # The optional dependency is absent: the error must say so and
            # how to install it, not leak an import traceback.
            assert "python-evtx" in str(exc)
            assert "first15[evtx]" in str(exc)
        return
    _assert_events_sane(result)
    _assert_analysis_runs(result)


@settings(
    max_examples=150,
    deadline=None,
    derandomize=True,
    suppress_health_check=[HealthCheck.too_slow],
)
@given(text=st.text(max_size=512), suffix=TEXT_SUFFIXES)
def test_arbitrary_text_any_format(shared_tmp, text, suffix):
    path = shared_tmp / f"input{suffix}"
    path.write_text(text, encoding="utf-8")
    result = _load_no_leak(path)
    if result is None:
        return
    _assert_events_sane(result)
    _assert_analysis_runs(result)


@settings(
    max_examples=150,
    deadline=None,
    derandomize=True,
    suppress_health_check=[HealthCheck.too_slow],
)
@given(
    value=st.recursive(
        st.one_of(
            st.none(),
            st.booleans(),
            st.integers(min_value=-(10**18), max_value=10**18),
            st.floats(allow_nan=True, allow_infinity=True),
            st.text(max_size=30),
        ),
        lambda children: st.one_of(
            st.lists(children, max_size=5),
            st.dictionaries(st.text(max_size=20), children, max_size=5),
        ),
        max_leaves=20,
    )
)
def test_arbitrary_json_values(shared_tmp, value):
    path = shared_tmp / "input.json"
    path.write_text(json.dumps(value, ensure_ascii=False), encoding="utf-8")
    result = _load_no_leak(path)
    if result is None:
        return
    _assert_events_sane(result)
    _assert_analysis_runs(result)


@settings(
    max_examples=150,
    deadline=None,
    derandomize=True,
    suppress_health_check=[HealthCheck.too_slow],
)
@given(depth=st.integers(min_value=0, max_value=1500), suffix=JSON_SUFFIXES)
def test_deep_json_brackets(shared_tmp, depth, suffix):
    path = shared_tmp / f"input{suffix}"
    path.write_bytes(("[" * depth + "]" * depth).encode("ascii"))
    result = _load_no_leak(path)
    if result is None:
        return
    assert result.events == []


@settings(
    max_examples=150,
    deadline=None,
    derandomize=True,
    suppress_health_check=[HealthCheck.too_slow],
)
@given(raw=st.text(max_size=200))
def test_arbitrary_timestamps_are_utc_or_none(raw):
    parsed = parse_timestamp(raw)
    if parsed is not None:
        assert parsed.tzinfo is not None
        assert parsed.utcoffset() == timedelta(0)


@settings(
    max_examples=150,
    deadline=None,
    derandomize=True,
    suppress_health_check=[HealthCheck.too_slow],
)
@given(
    year=st.integers(min_value=1, max_value=9999),
    month=st.integers(min_value=1, max_value=12),
    day=st.integers(min_value=1, max_value=28),
    hour=st.integers(min_value=0, max_value=23),
    minute=st.integers(min_value=0, max_value=59),
    second=st.integers(min_value=0, max_value=59),
    offset_hours=st.integers(min_value=-12, max_value=14),
    offset_minutes=st.sampled_from([0, 15, 30, 45]),
)
def test_timestamp_offsets_convert_to_utc(
    year, month, day, hour, minute, second, offset_hours, offset_minutes
):
    offset = timedelta(hours=offset_hours, minutes=offset_minutes)
    moment = datetime(year, month, day, hour, minute, second, tzinfo=timezone(offset))
    try:
        expected = moment.astimezone(UTC)
    except OverflowError:
        expected = None
    assert parse_timestamp(moment.isoformat()) == expected


@settings(
    max_examples=150,
    deadline=None,
    derandomize=True,
    suppress_health_check=[HealthCheck.too_slow],
)
@given(
    username=st.text(alphabet="abcXYZ019._-", min_size=1, max_size=24),
    encoding=st.sampled_from(["utf-16", "utf-16-le", "utf-16-be", "utf-8-sig", "utf-32"]),
)
def test_export_encodings_preserve_username(shared_tmp, username, encoding):
    line = json.dumps(
        {
            "Timestamp": "2025-06-15T09:00:00Z",
            "EventID": 4624,
            "Channel": "Security",
            "Computer": "WS-TEST01",
            "TargetUserName": username,
            "Padding": "x" * 40,
        }
    )
    path = shared_tmp / "input.jsonl"
    path.write_bytes((line + "\n").encode(encoding))
    result = load_paths([str(path)])
    assert result.errors == []
    assert len(result.events) == 1
    assert result.events[0].get("TargetUserName") == username


_EVENT_ROW = st.builds(
    lambda eid, ts, user, host, channel, ip, logon_type, message, image, cmd: {
        "EventID": eid,
        "Timestamp": ts,
        "TargetUserName": user,
        "Computer": host,
        "Channel": channel,
        "IpAddress": ip,
        "LogonType": logon_type,
        "Message": message,
        "Image": image,
        "CommandLine": cmd,
    },
    eid=st.sampled_from([4624, 4625, 4720, 1, 3, 22, 7045, 0, -1, "4624", 4624.0]),
    ts=st.sampled_from(
        [
            "2025-06-15T09:00:00Z",
            "2025-06-15T09:00:00+02:00",
            "2025-06-15 09:00:00",
            "/Date(1750000000000)/",
            "",
            "not-a-date",
        ]
    ),
    user=st.text(alphabet="abcXYZ019._-", max_size=16),
    host=st.sampled_from(["WS1", "DC1", "ws1", "WS-TEST01", ""]),
    channel=st.sampled_from(
        ["Security", "System", "Microsoft-Windows-Sysmon/Operational", ""]
    ),
    ip=st.sampled_from(["203.0.113.10", "192.168.1.5", "-", "", "::1", "not-an-ip"]),
    logon_type=st.sampled_from(["2", "3", "10", "", "9" * 100]),
    message=st.text(max_size=20),
    image=st.sampled_from(
        [
            r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
            r"C:\Users\Public\tool.exe",
            "",
        ]
    ),
    cmd=st.sampled_from(["powershell.exe -enc AAAA", "cmd.exe /c whoami", ""]),
)


@settings(
    max_examples=150,
    deadline=None,
    derandomize=True,
    suppress_health_check=[HealthCheck.too_slow],
)
@given(rows=st.lists(_EVENT_ROW, max_size=6))
def test_structured_events_analyze_deterministically(shared_tmp, rows):
    path = shared_tmp / "input.jsonl"
    path.write_text("".join(json.dumps(r) + "\n" for r in rows), encoding="utf-8")
    result = load_paths([str(path)])
    _assert_events_sane(result)
    first = _assert_analysis_runs(result)
    second = analyze(
        result.events, Config(), result.files, result.errors, result.duplicates_excluded
    )
    assert [(f.severity, f.code, f.title) for f in first.findings] == [
        (f.severity, f.code, f.title) for f in second.findings
    ]
    assert first.to_dict() == second.to_dict()


@settings(
    max_examples=150,
    deadline=None,
    derandomize=True,
    suppress_health_check=[HealthCheck.too_slow],
)
@given(inner=st.text(max_size=120))
def test_xml_with_arbitrary_text_content(shared_tmp, inner):
    path = shared_tmp / "input.xml"
    content = (
        "<Events><Event><System><EventID>4624</EventID><Computer>"
        + inner
        + "</Computer></System></Event></Events>"
    )
    path.write_text(content, encoding="utf-8")
    result = _load_no_leak(path)
    if result is None:
        return
    _assert_events_sane(result)
    _assert_analysis_runs(result)


@settings(
    max_examples=150,
    deadline=None,
    derandomize=True,
    suppress_health_check=[HealthCheck.too_slow],
)
@given(body=st.text(alphabet="ab,;\n\" \t4624", max_size=256))
def test_csv_with_arbitrary_rows(shared_tmp, body):
    path = shared_tmp / "input.csv"
    path.write_text(
        "Timestamp,EventID,Channel,TargetUserName\n" + body, encoding="utf-8"
    )
    result = _load_no_leak(path)
    if result is None:
        return
    _assert_events_sane(result)
    _assert_analysis_runs(result)


@settings(
    max_examples=150,
    deadline=None,
    derandomize=True,
    suppress_health_check=[HealthCheck.too_slow],
)
@given(data=st.binary(max_size=512), suffix=TEXT_SUFFIXES)
def test_cli_on_garbage_file_has_no_traceback(shared_tmp, data, suffix):
    path = shared_tmp / f"input{suffix}"
    path.write_bytes(data)
    out = io.StringIO()
    err = io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        rc = main([str(path)])
    combined = out.getvalue() + err.getvalue()
    assert "Traceback" not in combined
    try:
        result = load_paths([str(path)])
    except InputError:
        assert rc == 2
        return
    if result.events:
        assert rc in (0, 1)
    else:
        assert rc == 2


def test_csv_oversized_header_field_is_error_not_crash(tmp_path, capsys):
    path = tmp_path / "huge-header.csv"
    path.write_text(
        "x" * 200000 + ",EventID\n2025-06-15T09:00:00Z,4624\n", encoding="utf-8"
    )
    result = load_paths([str(path)])
    assert result.events == []
    assert any("invalid CSV" in e for e in result.errors)
    assert main([str(path)]) == 2
    assert "Traceback" not in capsys.readouterr().err


def test_csv_blank_row_with_extra_columns_is_error_not_crash(tmp_path, capsys):
    path = tmp_path / "extra.csv"
    path.write_text("Timestamp,EventID\n,,extra\n", encoding="utf-8")
    result = load_paths([str(path)])
    assert result.events == []
    assert main([str(path)]) == 2
    assert "Traceback" not in capsys.readouterr().err


def _deep_nested(field: str = "a") -> str:
    opening = '{"' + field + '":'
    return opening * 5000 + "1" + "}" * 5000


def test_deep_json_field_dropped_event_kept(tmp_path):
    # The deep field sits before the fields the brief needs: dropping that
    # one field must keep the event, not discard it.
    text = (
        '{"X":'
        + _deep_nested()
        + ',"EventID":4624,"Timestamp":"2025-06-15T09:00:00Z",'
        + '"Channel":"Security","TargetUserName":"j.doe"}'
    )
    path = tmp_path / "deep.json"
    path.write_text(text, encoding="utf-8")
    result = load_paths([str(path)])
    assert result.errors == []
    assert len(result.events) == 1
    ev = result.events[0]
    assert ev.event_id == 4624
    assert ev.get("TargetUserName") == "j.doe"
    assert ev.timestamp is not None
    assert "X" not in ev.fields
    assert "a" not in ev.fields
    assert all(len(v) < 500 for v in ev.fields.values())


def test_deep_json_field_in_array_keeps_sibling_events(tmp_path):
    text = (
        '[{"X":'
        + _deep_nested()
        + ',"EventID":4624,"Timestamp":"2025-06-15T09:00:00Z",'
        + '"TargetUserName":"first"},'
        + '{"EventID":4625,"Timestamp":"2025-06-15T09:01:00Z",'
        + '"TargetUserName":"second"}]'
    )
    path = tmp_path / "deep-array.json"
    path.write_text(text, encoding="utf-8")
    result = load_paths([str(path)])
    assert [e.get("TargetUserName") for e in result.events] == ["first", "second"]


def test_deep_json_field_line_keeps_event_and_neighbours(tmp_path):
    good = '{"EventID":4624,"Timestamp":"2025-06-15T09:00:00Z","Channel":"Security"}'
    deep_line = (
        '{"X":'
        + _deep_nested()
        + ',"EventID":4624,"Timestamp":"2025-06-15T09:02:00Z",'
        + '"TargetUserName":"deepuser"}'
    )
    path = tmp_path / "mixed.jsonl"
    later = good.replace("09:00", "09:01")
    path.write_text(good + "\n" + deep_line + "\n" + later, encoding="utf-8")
    result = load_paths([str(path)])
    assert len(result.events) == 3
    assert "deepuser" in [e.get("TargetUserName") for e in result.events]


def test_deep_field_with_bracket_string_before_it_keeps_event(tmp_path):
    # Brackets inside a string literal are text, not nesting, wherever
    # they sit relative to the deep field.
    text = (
        '{"Note":'
        + json.dumps('[[{{ " }}]]')
        + ',"X":'
        + _deep_nested()
        + ',"EventID":4624,"Timestamp":"2025-06-15T09:00:00Z",'
        + '"TargetUserName":"j.doe"}'
    )
    path = tmp_path / "deep-string.json"
    path.write_text(text, encoding="utf-8")
    result = load_paths([str(path)])
    assert len(result.events) == 1
    assert result.events[0].get("Note") == '[[{{ " }}]]'
    assert result.events[0].get("TargetUserName") == "j.doe"


def test_deep_bracket_line_excluded_good_lines_survive(tmp_path):
    good = '{"EventID":4624,"Timestamp":"2025-06-15T09:00:00Z","Channel":"Security"}'
    path = tmp_path / "mixed.jsonl"
    path.write_text("[" * 5000 + "]" * 5000 + "\n" + good + "\n", encoding="utf-8")
    result = load_paths([str(path)])
    assert len(result.events) == 1
    assert result.errors


def test_cli_output_file_uses_lf_line_endings(tmp_path):
    source = tmp_path / "events.jsonl"
    source.write_text(
        '{"EventID":4624,"Timestamp":"2025-06-15T09:00:00Z","Channel":"Security"}\n',
        encoding="utf-8",
    )
    output = tmp_path / "brief.txt"
    assert main(["-o", str(output), str(source)]) == 0
    data = output.read_bytes()
    assert b"\r" not in data
    assert data.endswith(b"\n")


def test_utf16_xml_bytes_with_declaration_parsed(tmp_path):
    content = (
        '<?xml version="1.0" encoding="UTF-16"?>'
        "<Events><Event><System><EventID>4624</EventID>"
        '<TimeCreated SystemTime="2025-06-15T09:12:00.000Z"/>'
        "<Computer>WS-TEST01</Computer><Channel>Security</Channel>"
        "</System></Event></Events>"
    )
    path = tmp_path / "events.xml"
    path.write_bytes(content.encode("utf-16"))
    result = load_paths([str(path)])
    assert result.errors == []
    assert len(result.events) == 1
    assert result.events[0].computer == "WS-TEST01"


def test_timestamp_offset_beyond_datetime_range_is_none():
    assert parse_timestamp("9999-12-31T23:59:59-12:00") is None
    assert parse_timestamp("0001-01-01T00:00:00+14:00") is None


def test_naive_timestamp_is_treated_as_utc():
    parsed = parse_timestamp("2025-06-15T09:12:00")
    assert parsed == datetime(2025, 6, 15, 9, 12, 0, tzinfo=UTC)


def _evtx_dependency_missing() -> bool:
    return importlib.util.find_spec("Evtx") is None


@pytest.mark.skipif(not _evtx_dependency_missing(), reason="python-evtx is installed")
def test_evtx_without_dependency_cli_message_is_clear(tmp_path, capsys):
    path = tmp_path / "fake.evtx"
    path.write_bytes(b"not a real evtx")
    assert main([str(path)]) == 2
    captured = capsys.readouterr()
    assert "Traceback" not in captured.err
    assert "python-evtx" in captured.err
    assert 'pip install "first15[evtx]"' in captured.err
    assert "export events to JSON/XML first" in captured.err


@pytest.mark.skipif(not _evtx_dependency_missing(), reason="python-evtx is installed")
def test_evtx_without_dependency_directory_scan_skips_file(tmp_path):
    (tmp_path / "a.jsonl").write_text(
        '{"Timestamp": "2025-06-15T09:00:00Z", "EventID": 4624, "Channel": "Security"}\n',
        encoding="utf-8",
    )
    (tmp_path / "b.evtx").write_bytes(b"junk")
    result = load_paths([str(tmp_path)])
    assert len(result.events) == 1
    assert any("python-evtx" in e and "file skipped" in e for e in result.errors)


def _install_fake_evtx(monkeypatch, evtx_class):
    package = types.ModuleType("Evtx")
    submodule = types.ModuleType("Evtx.Evtx")
    submodule.Evtx = evtx_class
    package.Evtx = submodule
    monkeypatch.setitem(sys.modules, "Evtx", package)
    monkeypatch.setitem(sys.modules, "Evtx.Evtx", submodule)


def _event_xml(event_id, user, system_time):
    return (
        "<Event><System>"
        f"<EventID>{event_id}</EventID>"
        f'<TimeCreated SystemTime="{system_time}"/>'
        "<Computer>WS-TEST01</Computer><Channel>Security</Channel>"
        f"<Correlation/><EventRecordID>{event_id + 100}</EventRecordID>"
        "</System><EventData>"
        f'<Data Name="TargetUserName">{user}</Data>'
        "</EventData></Event>"
    )


def test_evtx_records_are_parsed_through_xml_parser(tmp_path, monkeypatch):
    # No binary .evtx fixture ships with the tests and the reader is an
    # optional extra, so a stand-in module yields records the way the real
    # one does; the parsing and error handling under test are the tool's.
    xml_one = _event_xml(4624, "a.lopez", "2025-06-15T09:12:00.000Z")
    xml_two = _event_xml(4625, "svc-web", "2025-06-15T09:13:00.000Z").encode("utf-8")

    class FakeRecord:
        def __init__(self, xml):
            self._xml = xml

        def xml(self):
            return self._xml

    class FakeEvtx:
        def __init__(self, handle):
            self._handle = handle

        def records(self):
            yield FakeRecord(xml_one)
            yield FakeRecord(xml_two)

    _install_fake_evtx(monkeypatch, FakeEvtx)
    path = tmp_path / "events.evtx"
    path.write_bytes(b"stand-in bytes")
    result = load_paths([str(path)])
    assert result.errors == []
    assert [e.event_id for e in result.events] == [4624, 4625]
    assert [e.get("TargetUserName") for e in result.events] == ["a.lopez", "svc-web"]
    assert result.events[0].computer == "WS-TEST01"


def test_evtx_read_failure_is_input_error_not_traceback(tmp_path, monkeypatch, capsys):
    class BrokenEvtx:
        def __init__(self, handle):
            self._handle = handle

        def records(self):
            raise RuntimeError("corrupt chunk")

    _install_fake_evtx(monkeypatch, BrokenEvtx)
    path = tmp_path / "broken.evtx"
    path.write_bytes(b"stand-in bytes")
    with pytest.raises(InputError, match="failed to read .evtx"):
        load_paths([str(path)])
    assert main([str(path)]) == 2
    captured = capsys.readouterr()
    assert "failed to read .evtx" in captured.err
    assert "Traceback" not in captured.err
