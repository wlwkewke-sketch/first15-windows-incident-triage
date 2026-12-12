import json
from pathlib import Path

import pytest

from first15.brief import Config, analyze, basename, is_private_ip, render_human, render_markdown
from first15.cli import main
from first15.events import InputError, load_paths, parse_timestamp

FIXTURES = Path(__file__).parent / "fixtures"


def load(name):
    result = load_paths([str(FIXTURES / name)])
    return result


def brief(name, **kw):
    result = load(name)
    return analyze(result.events, Config(**kw), result.files, result.errors)


def codes(analysis):
    return [f.code for f in analysis.findings]


def finding(analysis, code):
    matches = [f for f in analysis.findings if f.code == code]
    assert matches, f"expected {code} in {codes(analysis)}"
    return matches[0]


def test_story_burst_then_success_and_no_duplicate_burst():
    a = brief("story.jsonl")
    f = finding(a, "BURST_THEN_SUCCESS")
    assert f.severity == "HIGH"
    assert "12" in f.title
    assert "FAILURE_BURST" not in codes(a)


def test_story_logon_spray_not_fired_for_single_user_burst():
    a = brief("story.jsonl")
    assert "LOGON_SPRAY" not in codes(a)


def test_spray_fixture_fires_spray_not_burst():
    a = brief("spray.jsonl")
    assert "LOGON_SPRAY" in codes(a)
    assert "BURST_THEN_SUCCESS" not in codes(a)
    assert "FAILURE_BURST" not in codes(a)


def test_benign_fixture_has_no_findings():
    a = brief("benign.jsonl")
    assert a.findings == []
    assert a.score["total"] == 0
    assert a.process_pairs[0]["child"].lower().endswith("chrome.exe")


def test_rc4_service_ticket_flagged_but_aes_tgt_not():
    a = brief("story.jsonl")
    f = finding(a, "KERBEROS_RC4")
    assert f.severity == "HIGH"
    assert "0x17" in " ".join(f.evidence)
    # the 0x12 TGT for the same user must not add a second RC4 finding
    assert codes(a).count("KERBEROS_RC4") == 1


def test_privilege_logon_and_explicit_logon():
    a = brief("story.jsonl")
    assert finding(a, "PRIVILEGE_LOGON").severity == "MEDIUM"  # same user as the burst
    f = finding(a, "EXPLICIT_CREDENTIAL_LOGON")
    assert "svc-backup" in " ".join(f.evidence)


def test_account_created_and_admin_group_add():
    a = brief("story.jsonl")
    assert "ACCOUNT_CREATED" in codes(a)
    f = finding(a, "GROUP_ADDED")
    assert f.severity == "HIGH"
    assert "Administrators" in f.title


def test_non_admin_group_add_is_medium():
    ev = {
        "Timestamp": "2025-06-15T09:00:00Z",
        "EventID": 4732,
        "Channel": "Security",
        "Computer": "WS-TEST01",
        "MemberName": "j.doe",
        "TargetUserName": "Backup Operators",
    }
    from first15.events import _flatten_mapping, _make_event

    event = _make_event(_flatten_mapping(ev), "t", 0)
    a = analyze([event], Config(), ["t"], [])
    assert finding(a, "GROUP_ADDED").severity == "MEDIUM"


def test_log_cleared():
    a = brief("story.jsonl")
    f = finding(a, "LOG_CLEARED")
    assert f.severity == "HIGH"
    assert "a.lopez" in " ".join(f.evidence)


def test_service_7045_and_4697_merge_into_one_finding():
    a = brief("story.jsonl")
    matches = [f for f in a.findings if f.code == "SERVICE_CREATED"]
    assert len(matches) == 1
    joined = " ".join(matches[0].evidence)
    assert "[7045]" in joined and "[4697]" in joined
    assert matches[0].severity == "HIGH"


def test_scheduled_task_and_run_key():
    a = brief("story.jsonl")
    assert "SCHEDULED_TASK_CREATED" in codes(a)
    f = finding(a, "RUN_KEY_SET")
    assert "CurrentVersion\\Run" in f.title
    assert "powershell.exe" in " ".join(f.evidence).lower()


def test_office_spawned_powershell_and_decoded_command():
    a = brief("story.jsonl")
    assert "OFFICE_SPAWNED_SCRIPT" in codes(a)
    f = finding(a, "ENCODED_POWERSHELL")
    assert f.severity == "HIGH"
    assert "MARKER-DECODED-CONTENT" in " ".join(f.evidence)


def test_sysmon_network_file_dns_findings():
    a = brief("story.jsonl")
    assert "SUSPICIOUS_NETWORK_CONNECTION" in codes(a)
    assert "EXECUTABLE_FILE_CREATED" in codes(a)
    assert "DNS_LONG_LABEL" in codes(a)
    assert a.network_tops[0]["destination_ip"] == "203.0.113.10"
    assert a.dns_tops


def test_sysmon11_carries_no_parent_image_claim():
    result = load("story.jsonl")
    ev11 = [e for e in result.events if e.event_id == 11][0]
    assert ev11.get("ParentImage") == ""
    assert ev11.get("TargetFilename").endswith("update.exe")
    a = analyze(result.events, Config(), result.files, result.errors)
    f = finding(a, "EXECUTABLE_FILE_CREATED")
    joined = " ".join(f.evidence).lower()
    assert "parent" not in joined.replace("no parentimage", "")


def test_top_process_pairs_include_benign_and_office():
    a = brief("story.jsonl")
    pairs = {(basename(p["parent"]), basename(p["child"])) for p in a.process_pairs}
    assert ("explorer.exe", "chrome.exe") in pairs
    assert ("winword.exe", "powershell.exe") in pairs


def test_office_match_is_exact_basename_not_substring():
    a = brief("benign.jsonl")
    assert "OFFICE_SPAWNED_SCRIPT" not in codes(a)
    assert basename(r"C:\tools\mywinword.exe") == "mywinword.exe"
    assert basename(r"C:\tools\mywinword.exe") not in {"winword.exe"}


def test_xml_parser_extracts_named_fields():
    result = load("story.xml")
    assert result.errors == []
    assert len(result.events) == 3
    ev = [e for e in result.events if e.event_id == 4624][0]
    assert ev.get("TargetUserName") == "a.lopez"
    assert ev.get("LogonType") == "3"
    assert ev.get("IpAddress") == "203.0.113.10"
    assert ev.computer == "WS-TEST01"
    # TimeCreated carries SystemTime as an attribute and no text node.
    assert ev.timestamp is not None
    assert ev.timestamp_raw.startswith("2025-06-15T09:12:00")
    a = analyze(result.events, Config(), result.files, result.errors)
    assert "LOG_CLEARED" in codes(a)
    assert "ENCODED_POWERSHELL" in codes(a)


def test_json_array_and_csv_inputs():
    arr = load("array.json")
    assert len(arr.events) == 7
    csv_result = load("logons.csv")
    assert len(csv_result.events) == 3
    assert all(e.event_id == 4625 for e in csv_result.events)
    a = analyze(csv_result.events, Config(), csv_result.files, csv_result.errors)
    assert a.logon_summary[0]["failure"] == 3


def test_malformed_items_excluded_not_counted_as_events():
    result = load("malformed.jsonl")
    assert len(result.events) == 2
    assert len(result.errors) == 2
    a = analyze(result.events, Config(), result.files, result.errors)
    assert a.summary["events_parsed"] == 2
    assert a.summary["parse_errors"] == 2
    assert any("malformed" in c for c in a.caveats)


def test_nested_getwinevent_shape_parsed_without_invented_fields():
    result = load("nested.jsonl")
    assert len(result.events) == 1
    ev = result.events[0]
    assert ev.event_id == 4624
    assert ev.computer == "WS-TEST01"
    # positional Properties must not be labelled as TargetUserName
    assert ev.get("TargetUserName") == ""
    assert ev.get("Message")


def test_timestamps_and_private_ip_helper():
    assert parse_timestamp("2025-06-15T09:12:00Z") is not None
    assert parse_timestamp("/Date(1750000000000)/") is not None
    assert parse_timestamp("not a date") is None
    assert is_private_ip("192.168.1.50") is True
    assert is_private_ip("10.0.0.5") is True
    assert is_private_ip("203.0.113.10") is False


def test_cli_human_json_markdown_and_exit_codes(capsys):
    assert main([str(FIXTURES / "story.jsonl")]) == 1
    out = capsys.readouterr().out
    assert "BURST_THEN_SUCCESS" in out
    assert "Score:" in out

    assert main(["--json", str(FIXTURES / "benign.jsonl")]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["tool"] == "first15"
    assert payload["findings"] == []
    assert payload["summary"]["events_parsed"] == 7

    assert main(["--format", "markdown", str(FIXTURES / "story.jsonl")]) == 1
    out = capsys.readouterr().out
    assert "## Persistence" in out
    assert "| Points |" in out


def test_cli_missing_file_and_empty_input_return_2(capsys):
    assert main([str(FIXTURES / "does-not-exist.jsonl")]) == 2
    assert "error" in capsys.readouterr().err


def test_evtx_without_optional_dependency_is_clear_error(tmp_path):
    try:
        import Evtx  # noqa: F401
    except ImportError:
        fake = tmp_path / "fake.evtx"
        fake.write_bytes(b"not a real evtx")
        with pytest.raises(InputError, match="python-evtx"):
            load_paths([str(fake)])
    else:
        pytest.skip("python-evtx is installed")


def test_render_human_is_readable():
    a = brief("story.jsonl")
    text = render_human(a, "first15", "0.1.0")
    assert "incident brief" in text
    assert "CAVEATS" in text
    md = render_markdown(a, "first15", "0.1.0")
    assert "# first15 incident brief" in md


def test_score_is_itemised_never_bare():
    a = brief("story.jsonl")
    assert a.score["total"] == sum(item["points"] for item in a.score["breakdown"])
    assert a.score["total"] > 0
    for item in a.score["breakdown"]:
        assert item["reason"]
        assert item["points"] > 0


def test_readme_fixture_matches_documented_example():
    a = brief("readme.jsonl")
    assert a.summary["events_parsed"] == 13
    assert set(codes(a)) == {
        "BURST_THEN_SUCCESS",
        "ENCODED_POWERSHELL",
        "OFFICE_SPAWNED_SCRIPT",
        "SERVICE_CREATED",
    }
    assert a.score["total"] == 40


def _ev(data, order=0):
    from first15.events import _flatten_mapping, _make_event

    return _make_event(_flatten_mapping(data), "test", order)


def _analyze_events(events):
    return analyze(events, Config(), ["test"], [])


def test_ipv4_mapped_and_ipv6_addresses_classified():
    assert is_private_ip("::ffff:10.0.0.1") is True
    assert is_private_ip("::ffff:203.0.113.10") is False
    assert is_private_ip("::1") is True
    assert is_private_ip("2606:4700:4700::1111") is False


def test_rc4_exporter_spellings_flagged_aes_not():
    base = {
        "Timestamp": "2025-06-15T09:00:00Z",
        "EventID": 4769,
        "Channel": "Security",
        "Computer": "WS-TEST01",
        "TargetUserName": "svc-web",
        "ServiceName": "HTTP/ws-01.testlab.local",
        "IpAddress": "192.168.1.50",
    }
    for spelling in ("RC4-HMAC", "rc4_hmac_nt", 23, "0x17"):
        a = _analyze_events([_ev({**base, "TicketEncryptionType": spelling})])
        assert "KERBEROS_RC4" in codes(a), spelling
    for spelling in ("0x12", "aes256-cts-hmac-sha1-96"):
        a = _analyze_events([_ev({**base, "TicketEncryptionType": spelling})])
        assert "KERBEROS_RC4" not in codes(a), spelling


def test_short_encoded_powershell_flagged_and_decoded():
    import base64

    token = base64.b64encode("whoami".encode("utf-16-le")).decode()
    ev = _ev(
        {
            "Timestamp": "2025-06-15T09:00:00Z",
            "EventID": 1,
            "Channel": "Microsoft-Windows-Sysmon/Operational",
            "Computer": "WS-TEST01",
            "Image": r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
            "CommandLine": f"powershell.exe -enc {token}",
            "ParentImage": r"C:\Windows\explorer.exe",
        }
    )
    a = _analyze_events([ev])
    f = finding(a, "ENCODED_POWERSHELL")
    assert "whoami" in " ".join(f.evidence).lower()
    plain = _ev(
        {
            "Timestamp": "2025-06-15T09:01:00Z",
            "EventID": 1,
            "Channel": "Microsoft-Windows-Sysmon/Operational",
            "Computer": "WS-TEST01",
            "Image": r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
            "CommandLine": "powershell.exe -ExecutionPolicy Bypass -File C:\\scripts\\check.ps1",
            "ParentImage": r"C:\Windows\explorer.exe",
        }
    )
    assert "ENCODED_POWERSHELL" not in codes(_analyze_events([plain]))


def test_encoded_same_payload_sysmon_and_4688_merge():
    import base64

    token = base64.b64encode("Get-Date".encode("utf-16-le")).decode()
    sysmon = _ev(
        {
            "Timestamp": "2025-06-15T09:00:00Z",
            "EventID": 1,
            "Channel": "Microsoft-Windows-Sysmon/Operational",
            "Computer": "WS-TEST01",
            "Image": r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
            "CommandLine": f"powershell.exe -enc {token}",
            "ParentImage": r"C:\Windows\explorer.exe",
        },
        0,
    )
    security = _ev(
        {
            "Timestamp": "2025-06-15T09:00:00Z",
            "EventID": 4688,
            "Channel": "Security",
            "Computer": "WS-TEST01",
            "NewProcessName": r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
            "CommandLine": f'"powershell.exe" -EncodedCommand {token} -nop',
            "ParentProcessName": r"C:\Windows\explorer.exe",
        },
        1,
    )
    a = _analyze_events([sysmon, security])
    assert codes(a).count("ENCODED_POWERSHELL") == 1


def test_empty_account_logons_do_not_correlate(tmp_path):
    path = tmp_path / "empty.jsonl"
    lines = [
        json.dumps(
            {
                "Timestamp": f"2025-06-15T09:{i:02d}:00Z",
                "EventID": 4625,
                "Channel": "Security",
                "IpAddress": "203.0.113.10",
            }
        )
        for i in range(12)
    ]
    lines.append(
        json.dumps(
            {
                "Timestamp": "2025-06-15T09:13:00Z",
                "EventID": 4624,
                "Channel": "Security",
                "IpAddress": "203.0.113.10",
            }
        )
    )
    path.write_text("\n".join(lines), encoding="utf-8")
    result = load_paths([str(path)])
    analysis = analyze(result.events, Config(), result.files, result.errors)
    assert "BURST_THEN_SUCCESS" not in codes(analysis)
    assert "FAILURE_BURST" not in codes(analysis)


def test_deep_json_and_huge_csv_are_errors_not_tracebacks(tmp_path):
    deep = tmp_path / "deep.json"
    deep.write_text("[" * 3000 + "]" * 3000, encoding="utf-8")
    result = load_paths([str(deep)])
    assert result.events == []
    assert result.errors

    huge = tmp_path / "huge.csv"
    huge.write_text(
        "Timestamp,EventID,Channel,Message\n"
        "2025-06-15T09:00:00Z,4624,Security," + "x" * 200000 + "\n",
        encoding="utf-8",
    )
    result = load_paths([str(huge)])
    assert result.events == []
    assert any("invalid CSV" in e for e in result.errors)


def test_utf16le_bom_jsonl_parsed(tmp_path):
    path = tmp_path / "u16.jsonl"
    line = (
        '{"Timestamp": "2025-06-15T09:00:00Z", "EventID": 4624, '
        '"Channel": "Security", "TargetUserName": "j.doe"}\n'
    )
    path.write_bytes(line.encode("utf-16"))
    result = load_paths([str(path)])
    assert len(result.events) == 1
    assert result.events[0].get("TargetUserName") == "j.doe"


def test_newline_in_username_cannot_forge_evidence_line():
    ev = _ev(
        {
            "Timestamp": "2025-06-15T09:00:00Z",
            "EventID": 4720,
            "Channel": "Security",
            "TargetUserName": "evil\n[CRITICAL] FAKE",
            "SubjectUserName": "a.lopez",
        }
    )
    f = finding(_analyze_events([ev]), "ACCOUNT_CREATED")
    assert all("\n" not in line for line in f.evidence)
    assert "FAKE" in " ".join(f.evidence)


def test_invalid_event_ids_excluded(tmp_path):
    path = tmp_path / "ids.jsonl"
    rows = [
        {"Timestamp": "2025-06-15T09:00:00Z", "EventID": 4624, "Channel": "Security"},
        {"Timestamp": "2025-06-15T09:01:00Z", "EventID": 4624.0, "Channel": "Security"},
        {"Timestamp": "2025-06-15T09:02:00Z", "EventID": 0, "Channel": "Security"},
        {"Timestamp": "2025-06-15T09:03:00Z", "EventID": "4624junk", "Channel": "Security"},
        {"Timestamp": "2025-06-15T09:04:00Z", "EventID": "4624.5", "Channel": "Security"},
    ]
    path.write_text("\n".join(json.dumps(r) for r in rows), encoding="utf-8")
    result = load_paths([str(path)])
    assert len(result.events) == 2
    assert len(result.errors) == 3


def test_directory_scan_ignores_txt_notes(tmp_path):
    (tmp_path / "a.jsonl").write_text(
        '{"Timestamp": "2025-06-15T09:00:00Z", "EventID": 4624, "Channel": "Security"}\n',
        encoding="utf-8",
    )
    (tmp_path / "notes.txt").write_text("analyst notes\nnot events\n", encoding="utf-8")
    result = load_paths([str(tmp_path)])
    assert len(result.events) == 1
    assert result.errors == []


def test_xml_utf16_declaration_parsed(tmp_path):
    path = tmp_path / "decl.xml"
    path.write_text(
        '<?xml version="1.0" encoding="UTF-16"?>'
        '<Events><Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">'
        "<System><EventID>4624</EventID>"
        '<TimeCreated SystemTime="2025-06-15T09:12:00.000Z"/>'
        "<Computer>WS-TEST01</Computer><Channel>Security</Channel></System>"
        "</Event></Events>",
        encoding="utf-8",
    )
    result = load_paths([str(path)])
    assert len(result.events) == 1
    assert result.errors == []


def test_wmi_runonceex_and_downloads_process():
    wmi = _ev(
        {
            "Timestamp": "2025-06-15T09:00:00Z",
            "EventID": 20,
            "Channel": "Microsoft-Windows-Sysmon/Operational",
            "Computer": "WS-TEST01",
            "Name": "UpdateCheck",
            "Type": "CommandLineEventConsumer",
            "Destination": r"C:\Users\Public\update.exe",
        }
    )
    run = _ev(
        {
            "Timestamp": "2025-06-15T09:01:00Z",
            "EventID": 13,
            "Channel": "Microsoft-Windows-Sysmon/Operational",
            "Computer": "WS-TEST01",
            "Image": r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
            "TargetObject": r"HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnceEx",
            "Details": r"C:\Program Files\Vendor\setup.exe",
            "EventType": "SetValue",
        },
        1,
    )
    dropper = _ev(
        {
            "Timestamp": "2025-06-15T09:02:00Z",
            "EventID": 1,
            "Channel": "Microsoft-Windows-Sysmon/Operational",
            "Computer": "WS-TEST01",
            "Image": r"C:\Users\a.lopez\Downloads\dropper.exe",
            "CommandLine": r'"C:\Users\a.lopez\Downloads\dropper.exe"',
            "ParentImage": r"C:\Windows\explorer.exe",
        },
        2,
    )
    a = _analyze_events([wmi, run, dropper])
    assert "WMI_PERSISTENCE" in codes(a)
    assert "UpdateCheck" in " ".join(finding(a, "WMI_PERSISTENCE").evidence)
    assert "RUN_KEY_SET" in codes(a)
    assert "PROCESS_FROM_WRITABLE_PATH" in codes(a)


def test_security_channel_id1_is_not_a_sysmon_spawn():
    ev = _ev(
        {
            "Timestamp": "2025-06-15T09:00:00Z",
            "EventID": 1,
            "Channel": "Security",
            "Computer": "WS-TEST01",
            "Image": r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
            "CommandLine": "powershell.exe -nop",
            "ParentImage": r"C:\Program Files\Microsoft Office\root\Office16\WINWORD.EXE",
        }
    )
    a = _analyze_events([ev])
    assert "OFFICE_SPAWNED_SCRIPT" not in codes(a)
    assert a.process_pairs == []


def test_quoted_service_interpreter_path_is_high():
    ev = _ev(
        {
            "Timestamp": "2025-06-15T09:00:00Z",
            "EventID": 7045,
            "Channel": "System",
            "Computer": "WS-TEST01",
            "ServiceName": "HelperSvc",
            "ServiceFileName": '"C:\\Windows\\System32\\powershell.exe" -nop -w hidden',
            "ServiceType": "user",
            "StartType": "auto",
        }
    )
    assert basename(ev.get("ServiceFileName")) == "powershell.exe"
    f = finding(_analyze_events([ev]), "SERVICE_CREATED")
    assert f.severity == "HIGH"


def test_caveats_key_off_event_ids_when_channel_missing():
    logon = _ev(
        {
            "Timestamp": "2025-06-15T09:00:00Z",
            "EventID": 4624,
            "TargetUserName": "j.doe",
            "LogonType": "2",
        }
    )
    proc = _ev(
        {
            "Timestamp": "2025-06-15T09:01:00Z",
            "EventID": 1,
            "Image": r"C:\Program Files\Google\Chrome\Application\chrome.exe",
            "ParentImage": r"C:\Windows\explorer.exe",
        },
        1,
    )
    a = _analyze_events([logon, proc])
    assert not any(c.startswith("No Security-channel") for c in a.caveats)
    assert not any(c.startswith("No Sysmon events") for c in a.caveats)


def test_unicode_username_survives_json_output(tmp_path, capsys):
    path = tmp_path / "unicode.jsonl"
    path.write_text(
        json.dumps(
            {
                "Timestamp": "2025-06-15T09:00:00Z",
                "EventID": 4624,
                "Channel": "Security",
                "TargetUserName": "user-\u017c",
                "LogonType": "2",
                "IpAddress": "127.0.0.1",
            },
            ensure_ascii=False,
        )
        + "\n",
        encoding="utf-8",
    )
    assert main(["--json", str(path)]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["logon_summary"][0]["user"] == "user-\u017c"


# ---- second review regressions ------------------------------------------


def _svc7045(path, minute=0, host="WS1"):
    return _ev(
        {
            "Timestamp": f"2025-06-15T09:{minute:02d}:00Z",
            "EventID": 7045,
            "Channel": "System",
            "Computer": host,
            "ServiceName": "UpdateSvc",
            "ImagePath": path,
            "ServiceType": "user",
            "StartType": "auto",
        },
        minute,
    )


def test_7045_real_imagepath_writable_and_interpreter_are_high():
    # Real 7045 records the binary in ImagePath, not ServiceFileName.
    f = finding(_analyze_events([_svc7045(r"C:\Users\Public\update.exe")]), "SERVICE_CREATED")
    assert f.severity == "HIGH"
    assert r"C:\Users\Public\update.exe" in " ".join(f.evidence)
    assert "(path not in export)" not in " ".join(f.evidence)

    plain = _analyze_events([_svc7045(r"C:\Windows\System32\powershell.exe -nop")])
    assert finding(plain, "SERVICE_CREATED").severity == "HIGH"

    env = _analyze_events([_svc7045(r"%PUBLIC%\update.exe")])
    assert finding(env, "SERVICE_CREATED").severity == "HIGH"

    vendor = _analyze_events([_svc7045(r"C:\Program Files\Vendor\svc.exe")])
    assert finding(vendor, "SERVICE_CREATED").severity == "MEDIUM"


def test_service_merge_uses_binary_not_spelling_and_never_crosses_hosts():
    quoted = _svc7045(r'"C:\Users\Public\update.exe" -x', 0)
    bare = _ev(
        {
            "Timestamp": "2025-06-15T09:01:00Z",
            "EventID": 4697,
            "Channel": "Security",
            "Computer": "WS1",
            "ServiceName": "UpdateSvc",
            "ServiceFileName": r"C:\Users\Public\update.exe",
        },
        1,
    )
    a = _analyze_events([quoted, bare])
    matches = [f for f in a.findings if f.code == "SERVICE_CREATED"]
    assert len(matches) == 1
    joined = "\n".join(matches[0].evidence)
    assert r'"C:\Users\Public\update.exe" -x' in joined
    assert "[4697]" in joined

    other_host = _svc7045(r"C:\Users\Public\update.exe", 1, host="WS2")
    a = _analyze_events([_svc7045(r"C:\Users\Public\update.exe", 0), other_host])
    assert codes(a).count("SERVICE_CREATED") == 2

    a = _analyze_events(
        [_svc7045(r"C:\Program Files\Good\a.exe", 0), _svc7045(r"C:\Users\Public\b.exe", 1)]
    )
    assert codes(a).count("SERVICE_CREATED") == 2


def test_xml_eventrecordid_extracted_and_duplicate_exports_deduplicated(tmp_path):
    result = load("story.xml")
    assert [e.get("EventRecordID") for e in result.events] == ["501", "503", "502"]

    row = {
        "Timestamp": "2025-06-15T09:00:00Z",
        "EventID": 4720,
        "Channel": "Security",
        "Computer": "WS1",
        "TargetUserName": "svc_temp",
        "EventRecordID": "1001",
    }
    first = tmp_path / "a.jsonl"
    second = tmp_path / "b.jsonl"
    first.write_text(json.dumps(row) + "\n", encoding="utf-8")
    second.write_text(json.dumps(row) + "\n", encoding="utf-8")
    dup = load_paths([str(first), str(second)])
    assert len(dup.events) == 1
    assert dup.duplicates_excluded == 1
    a = analyze(dup.events, Config(), dup.files, dup.errors, dup.duplicates_excluded)
    assert a.summary["duplicate_events_excluded"] == 1
    assert codes(a).count("ACCOUNT_CREATED") == 1
    assert any("duplicate record" in c for c in a.caveats)

    distinct = tmp_path / "c.jsonl"
    distinct.write_text(
        json.dumps({**row, "EventRecordID": "1002"}) + "\n"
        + json.dumps({**row, "EventRecordID": "1003", "Computer": "WS2"}) + "\n",
        encoding="utf-8",
    )
    kept = load_paths([str(first), str(distinct)])
    assert len(kept.events) == 3
    assert kept.duplicates_excluded == 0


def test_system_log_cleared_104_and_merged_with_1102():
    only104 = _analyze_events(
        [
            _ev(
                {
                    "Timestamp": "2025-06-15T09:00:00Z",
                    "EventID": 104,
                    "Channel": "System",
                    "Computer": "WS1",
                    "SubjectUserName": "a.lopez",
                }
            )
        ]
    )
    f = finding(only104, "LOG_CLEARED")
    assert f.severity == "HIGH"
    assert "System" in f.title
    assert "[104]" in " ".join(f.evidence)

    both = _analyze_events(
        [
            _ev(
                {
                    "Timestamp": "2025-06-15T09:00:00Z",
                    "EventID": 1102,
                    "Channel": "Security",
                    "Computer": "WS1",
                    "SubjectUserName": "a.lopez",
                },
                0,
            ),
            _ev(
                {
                    "Timestamp": "2025-06-15T09:01:00Z",
                    "EventID": 104,
                    "Channel": "System",
                    "Computer": "WS1",
                    "SubjectUserName": "a.lopez",
                },
                1,
            ),
        ]
    )
    matches = [x for x in both.findings if x.code == "LOG_CLEARED"]
    assert len(matches) == 1
    assert len(matches[0].evidence) == 2


def test_4771_preauth_burst_then_tgt_and_alone():
    evs = []
    for i in range(12):
        evs.append(
            _ev(
                {
                    "Timestamp": f"2025-06-15T09:{i:02d}:00Z",
                    "EventID": 4771,
                    "Channel": "Security",
                    "Computer": "DC1",
                    "TargetUserName": "a.lopez",
                    "IpAddress": "203.0.113.10",
                    "ServiceName": "krbtgt/TESTLAB",
                    "FailureCode": "0x18",
                },
                i,
            )
        )
    a = _analyze_events(evs)
    f = finding(a, "KERBEROS_PREAUTH_FAILURE_BURST")
    assert f.severity == "MEDIUM"
    assert "0x18" in " ".join(f.evidence)
    assert "KERBEROS_PREAUTH_BURST_THEN_TGT" not in codes(a)

    evs.append(
        _ev(
            {
                "Timestamp": "2025-06-15T09:13:00Z",
                "EventID": 4768,
                "Channel": "Security",
                "Computer": "DC1",
                "TargetUserName": "a.lopez",
                "IpAddress": "203.0.113.10",
                "ServiceName": "krbtgt/TESTLAB",
                "TicketEncryptionType": "0x12",
            },
            12,
        )
    )
    a = _analyze_events(evs)
    f = finding(a, "KERBEROS_PREAUTH_BURST_THEN_TGT")
    assert f.severity == "HIGH"
    assert "KERBEROS_PREAUTH_FAILURE_BURST" not in codes(a)

    spread = [
        _ev(
            {
                "Timestamp": f"2025-{i + 1:02d}-15T09:00:00Z",
                "EventID": 4771,
                "Channel": "Security",
                "Computer": "DC1",
                "TargetUserName": "a.lopez",
                "IpAddress": "203.0.113.10",
            },
            i,
        )
        for i in range(12)
    ]
    assert "KERBEROS_PREAUTH_FAILURE_BURST" not in codes(_analyze_events(spread))


def test_sysmon10_lsass_access_narrow_rules():
    base = {
        "Timestamp": "2025-06-15T09:00:00Z",
        "EventID": 10,
        "Channel": "Microsoft-Windows-Sysmon/Operational",
        "Computer": "WS1",
        "TargetImage": r"C:\Windows\System32\lsass.exe",
        "GrantedAccess": "0x1410",
    }
    cmd = _analyze_events(
        [_ev({**base, "SourceImage": r"C:\Windows\System32\cmd.exe"})]
    )
    assert finding(cmd, "PROCESS_ACCESS_LSASS").severity == "MEDIUM"

    popup = _analyze_events(
        [_ev({**base, "SourceImage": r"C:\Users\Public\tool.exe"})]
    )
    assert finding(popup, "PROCESS_ACCESS_LSASS").severity == "HIGH"

    system = _analyze_events(
        [_ev({**base, "SourceImage": r"C:\Windows\System32\wininit.exe"})]
    )
    assert "PROCESS_ACCESS_LSASS" not in codes(system)

    query_only = _analyze_events(
        [
            _ev(
                {
                    **base,
                    "SourceImage": r"C:\Windows\System32\cmd.exe",
                    "GrantedAccess": "0x0400",
                }
            )
        ]
    )
    assert "PROCESS_ACCESS_LSASS" not in codes(query_only)

    security_id10 = _analyze_events(
        [
            _ev(
                {
                    **base,
                    "Channel": "Security",
                    "SourceImage": r"C:\Windows\System32\cmd.exe",
                }
            )
        ]
    )
    assert "PROCESS_ACCESS_LSASS" not in codes(security_id10)


def test_sysmon8_remote_thread_narrow_rules():
    base = {
        "Timestamp": "2025-06-15T09:00:00Z",
        "EventID": 8,
        "Channel": "Microsoft-Windows-Sysmon/Operational",
        "Computer": "WS1",
        "TargetImage": r"C:\Windows\System32\explorer.exe",
        "StartAddress": "0x0000021a0000",
    }
    bad = _analyze_events([_ev({**base, "SourceImage": r"C:\Users\Public\x.exe"})])
    assert finding(bad, "REMOTE_THREAD_CREATED").severity == "HIGH"

    system = _analyze_events(
        [_ev({**base, "SourceImage": r"C:\Windows\System32\wininit.exe"})]
    )
    assert "REMOTE_THREAD_CREATED" not in codes(system)

    debugger = _analyze_events(
        [
            _ev(
                {
                    **base,
                    "SourceImage": r"C:\Program Files\Debuggers\windbg.exe",
                    "TargetImage": r"C:\Program Files\Google\Chrome\Application\chrome.exe",
                }
            )
        ]
    )
    assert "REMOTE_THREAD_CREATED" not in codes(debugger)


def test_sysmon7_unsigned_dll_from_writable_path_only():
    base = {
        "Timestamp": "2025-06-15T09:00:00Z",
        "EventID": 7,
        "Channel": "Microsoft-Windows-Sysmon/Operational",
        "Computer": "WS1",
        "Image": r"C:\Program Files\Vendor\app.exe",
        "ImageLoaded": r"C:\Users\Public\evil.dll",
        "Signed": "false",
    }
    assert "UNSIGNED_DLL_LOADED" in codes(_analyze_events([_ev(base)]))
    assert "UNSIGNED_DLL_LOADED" not in codes(
        _analyze_events([_ev({**base, "Signed": "true"})])
    )
    assert "UNSIGNED_DLL_LOADED" not in codes(
        _analyze_events(
            [_ev({**base, "ImageLoaded": r"C:\Program Files\Vendor\evil.dll"})]
        )
    )


def test_sysmon12_run_key_created_unless_sysmon13_tells_story():
    created = _ev(
        {
            "Timestamp": "2025-06-15T09:00:00Z",
            "EventID": 12,
            "Channel": "Microsoft-Windows-Sysmon/Operational",
            "Computer": "WS1",
            "Image": r"C:\Users\Public\x.exe",
            "TargetObject": r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
            "EventType": "CreateKey",
        }
    )
    a = _analyze_events([created])
    assert finding(a, "RUN_KEY_CREATED").severity == "HIGH"

    setvalue = _ev(
        {
            "Timestamp": "2025-06-15T09:01:00Z",
            "EventID": 13,
            "Channel": "Microsoft-Windows-Sysmon/Operational",
            "Computer": "WS1",
            "Image": r"C:\Users\Public\x.exe",
            "TargetObject": r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
            "Details": r"C:\Users\Public\x.exe",
            "EventType": "SetValue",
        },
        1,
    )
    a = _analyze_events([created, setvalue])
    assert "RUN_KEY_CREATED" not in codes(a)
    assert "RUN_KEY_SET" in codes(a)


def test_burst_requires_real_source_and_same_host_but_burst_alone_still_fires():
    for source_field in ({}, {"IpAddress": "-"}):
        evs = [
            _ev(
                {
                    **source_field,
                    "Timestamp": f"2025-06-15T09:{i:02d}:00Z",
                    "EventID": 4625,
                    "Channel": "Security",
                    "Computer": "WS1",
                    "TargetUserName": "a.lopez",
                    "LogonType": "3",
                },
                i,
            )
            for i in range(10)
        ]
        evs.append(
            _ev(
                {
                    **source_field,
                    "Timestamp": "2025-06-15T09:10:00Z",
                    "EventID": 4624,
                    "Channel": "Security",
                    "Computer": "WS1",
                    "TargetUserName": "a.lopez",
                    "LogonType": "3",
                },
                10,
            )
        )
        a = _analyze_events(evs)
        assert "BURST_THEN_SUCCESS" not in codes(a)
        assert "FAILURE_BURST" in codes(a)

    cross_host = [
        _ev(
            {
                "Timestamp": f"2025-06-15T09:{i:02d}:00Z",
                "EventID": 4625,
                "Channel": "Security",
                "Computer": "DC1",
                "TargetUserName": "a.lopez",
                "IpAddress": "203.0.113.10",
            },
            i,
        )
        for i in range(10)
    ]
    cross_host.append(
        _ev(
            {
                "Timestamp": "2025-06-15T09:10:00Z",
                "EventID": 4624,
                "Channel": "Security",
                "Computer": "WS-OTHER",
                "TargetUserName": "a.lopez",
                "IpAddress": "203.0.113.10",
            },
            10,
        )
    )
    a = _analyze_events(cross_host)
    assert "BURST_THEN_SUCCESS" not in codes(a)
    assert "FAILURE_BURST" in codes(a)


def test_failures_spread_over_months_are_not_a_burst_or_spray():
    monthly = [
        _ev(
            {
                "Timestamp": f"2025-{i + 1:02d}-15T09:00:00Z",
                "EventID": 4625,
                "Channel": "Security",
                "Computer": "WS1",
                "TargetUserName": "a.lopez",
                "IpAddress": "203.0.113.10",
            },
            i,
        )
        for i in range(10)
    ]
    assert codes(_analyze_events(monthly)) == []

    spray = [
        _ev(
            {
                "Timestamp": f"2025-{i + 1:02d}-15T09:00:00Z",
                "EventID": 4625,
                "Channel": "Security",
                "Computer": "WS1",
                "TargetUserName": f"user{i}",
                "IpAddress": "203.0.113.10",
            },
            i,
        )
        for i in range(12)
    ]
    assert "LOGON_SPRAY" not in codes(_analyze_events(spray))


def test_standalone_4672_and_same_account_4648_are_info_not_findings():
    priv = _analyze_events(
        [
            _ev(
                {
                    "Timestamp": "2025-06-15T09:00:00Z",
                    "EventID": 4672,
                    "Channel": "Security",
                    "Computer": "WS1",
                    "SubjectUserName": "admin1",
                    "PrivilegeList": "SeDebugPrivilege",
                }
            )
        ]
    )
    f = finding(priv, "PRIVILEGE_LOGON")
    assert f.severity == "INFO" and f.points == 0

    same = _analyze_events(
        [
            _ev(
                {
                    "Timestamp": "2025-06-15T09:00:00Z",
                    "EventID": 4648,
                    "Channel": "Security",
                    "Computer": "WS1",
                    "SubjectUserName": "svc1",
                    "TargetUserName": "svc1",
                }
            )
        ]
    )
    assert finding(same, "EXPLICIT_CREDENTIAL_LOGON").severity == "INFO"

    different = _analyze_events(
        [
            _ev(
                {
                    "Timestamp": "2025-06-15T09:00:00Z",
                    "EventID": 4648,
                    "Channel": "Security",
                    "Computer": "WS1",
                    "SubjectUserName": "admin1",
                    "TargetUserName": "svc-backup",
                }
            )
        ]
    )
    assert finding(different, "EXPLICIT_CREDENTIAL_LOGON").severity == "MEDIUM"


def test_4688_without_commandline_gets_audit_policy_caveat():
    a = _analyze_events(
        [
            _ev(
                {
                    "Timestamp": "2025-06-15T09:00:00Z",
                    "EventID": 4688,
                    "Channel": "Security",
                    "Computer": "WS1",
                    "NewProcessName": r"C:\Windows\System32\cmd.exe",
                    "ParentProcessName": r"C:\Windows\explorer.exe",
                }
            )
        ]
    )
    assert any("Include command line" in c for c in a.caveats)


def test_domain_prefixed_admin_group_is_high_and_task_xml_enc_is_high():
    a = _analyze_events(
        [
            _ev(
                {
                    "Timestamp": "2025-06-15T09:00:00Z",
                    "EventID": 4756,
                    "Channel": "Security",
                    "Computer": "DC1",
                    "MemberName": "mallory",
                    "TargetUserName": r"TESTLAB\Domain Admins",
                }
            )
        ]
    )
    assert finding(a, "GROUP_ADDED").severity == "HIGH"
    # TaskContent is XML: the "-enc" there is glued to ">", not whitespace.
    assert finding(brief("story.jsonl"), "SCHEDULED_TASK_CREATED").severity == "HIGH"


def test_semicolon_csv_and_cgnat_classification(tmp_path):
    path = tmp_path / "semi.csv"
    path.write_text(
        "Timestamp;EventID;Channel;TargetUserName\n"
        "2025-06-15T09:00:00Z;4624;Security;j.doe\n",
        encoding="utf-8",
    )
    result = load_paths([str(path)])
    assert len(result.events) == 1
    assert result.events[0].get("TargetUserName") == "j.doe"
    assert is_private_ip("100.64.0.1") is True
    assert is_private_ip("224.0.0.1") is True


def test_xml_entity_declarations_rejected_without_traceback(tmp_path):
    path = tmp_path / "xxe.xml"
    path.write_text(
        '<?xml version="1.0"?>'
        '<!DOCTYPE Events [<!ENTITY x "boom">]>'
        "<Events><Event><System><EventID>4624</EventID>"
        "<Computer>&x;</Computer></System></Event></Events>",
        encoding="utf-8",
    )
    result = load_paths([str(path)])
    assert result.events == []
    assert any("entity" in e for e in result.errors)


def test_directory_scan_skips_unreadable_evtx_but_explicit_evtx_errors(tmp_path):
    (tmp_path / "a.jsonl").write_text(
        '{"Timestamp": "2025-06-15T09:00:00Z", "EventID": 4624, "Channel": "Security"}\n',
        encoding="utf-8",
    )
    (tmp_path / "b.evtx").write_bytes(b"junk")
    result = load_paths([str(tmp_path)])
    assert len(result.events) == 1
    assert any("evtx" in e.lower() for e in result.errors)


def test_no_authorized_use_banner_for_offline_tool(capsys):
    assert main([str(FIXTURES / "benign.jsonl")]) == 0
    captured = capsys.readouterr()
    assert "Authorized use only" not in captured.err
    assert captured.err == ""


def _gap_event(timestamp, record_id, order, host="WS1", channel="Security"):
    data = {
        "Timestamp": timestamp,
        "EventID": 9999,
        "Channel": channel,
        "Computer": host,
    }
    if record_id is not None:
        data["EventRecordID"] = record_id
    return _ev(data, order)


def _success4624(timestamp, host, user="a.lopez", ip="192.168.1.50", logon_type="3", order=0):
    data = {
        "Timestamp": timestamp,
        "EventID": 4624,
        "Channel": "Security",
        "Computer": host,
        "TargetUserName": user,
        "IpAddress": ip,
    }
    if logon_type is not None:
        data["LogonType"] = logon_type
    return _ev(data, order)


def test_record_hole_in_dense_export_is_scored():
    stamps = [
        "2025-06-15T09:00:00Z", "2025-06-15T09:01:00Z", "2025-06-15T09:02:00Z",
        "2025-06-15T09:03:00Z", "2025-06-15T09:04:00Z", "2025-06-15T09:05:00Z",
        "2025-06-15T09:06:00Z", "2025-06-15T09:07:00Z",
    ]
    records = [100, 101, 102, 103, 104, 107, 108, 109]
    events = [_gap_event(ts, rid, i) for i, (ts, rid) in enumerate(zip(stamps, records))]
    a = _analyze_events(events)
    f = finding(a, "EVENT_RECORD_GAP")
    assert f.severity == "MEDIUM"
    assert f.section == "Hardening & tampering"
    assert "WS1" in f.title and "2 record(s)" in f.title
    joined = " ".join(f.evidence)
    assert "105-106 absent" in joined
    assert "record coverage: 8 of 10" in joined
    assert "EVENT_LOG_TIME_GAP" not in codes(a)
    assert "EVENT_RECORD_GAP" in render_human(a, "first15", "0.1.0")


def test_record_hole_in_sparse_filtered_export_is_caveated_not_scored():
    stamps = [
        "2025-06-15T09:00:00Z", "2025-06-15T09:01:00Z",
        "2025-06-15T09:02:00Z", "2025-06-15T09:03:00Z",
    ]
    events = [
        _gap_event(ts, rid, i) for i, (ts, rid) in enumerate(zip(stamps, [100, 150, 200, 250]))
    ]
    a = _analyze_events(events)
    assert "EVENT_RECORD_GAP" not in codes(a)
    assert any("coverage is sparse" in c for c in a.caveats)


def test_missing_record_ids_counted_in_summary_and_caveat():
    events = [
        _gap_event("2025-06-15T09:00:00Z", None, 0),
        _gap_event("2025-06-15T09:01:00Z", None, 1),
        _gap_event("2025-06-15T09:02:00Z", 500, 2),
    ]
    a = _analyze_events(events)
    assert a.summary["events_without_record_id"] == 2
    assert any("carry no EventRecordID" in c for c in a.caveats)


def test_time_gap_after_dense_activity_is_low_finding():
    events = []
    for minute in range(10):
        events.append(_gap_event(f"2025-06-15T09:{minute:02d}:00Z", None, minute))
    events.append(_gap_event("2025-06-15T11:00:00Z", None, 10))
    events.append(_gap_event("2025-06-15T11:01:00Z", None, 11))
    a = _analyze_events(events)
    f = finding(a, "EVENT_LOG_TIME_GAP")
    assert f.severity == "LOW"
    assert "WS1" in f.title
    joined = " ".join(f.evidence)
    assert "1h 51m" in joined
    assert "typical spacing" in joined and "1m" in joined


def test_sparse_monthly_series_has_no_time_gap_finding():
    events = [
        _gap_event(f"2025-{month:02d}-15T09:00:00Z", None, month - 1)
        for month in range(1, 7)
    ]
    a = _analyze_events(events)
    assert "EVENT_LOG_TIME_GAP" not in codes(a)


def test_gap_minutes_zero_disables_both_gap_checks():
    stamps = [
        "2025-06-15T09:00:00Z", "2025-06-15T09:01:00Z", "2025-06-15T11:05:00Z",
        "2025-06-15T11:06:00Z",
    ]
    events = [
        _gap_event(ts, rid, i) for i, (ts, rid) in enumerate(zip(stamps, [100, 101, 105, 106]))
    ]
    a = analyze(events, Config(gap_minutes=0), ["test"], [])
    assert "EVENT_RECORD_GAP" not in codes(a)
    assert "EVENT_LOG_TIME_GAP" not in codes(a)


def test_lateral_account_and_source_across_three_hosts():
    events = [
        _success4624("2025-06-15T09:00:00Z", "WS1", order=0),
        _success4624("2025-06-15T09:10:00Z", "WS2", order=1),
        _success4624("2025-06-15T09:20:00Z", "WS3", order=2),
    ]
    a = _analyze_events(events)
    f = finding(a, "ACCOUNT_MULTI_HOST_LOGON")
    assert f.severity == "MEDIUM"
    assert "3 hosts" in f.title
    joined = " ".join(f.evidence)
    for host in ("WS1", "WS2", "WS3"):
        assert host in joined
    assert "SOURCE_MULTI_HOST_LOGON" in codes(a)


def test_lateral_not_fired_for_two_hosts_or_outside_window():
    two = [
        _success4624("2025-06-15T09:00:00Z", "WS1", order=0),
        _success4624("2025-06-15T09:10:00Z", "WS2", order=1),
    ]
    a = _analyze_events(two)
    assert "ACCOUNT_MULTI_HOST_LOGON" not in codes(a)
    assert "SOURCE_MULTI_HOST_LOGON" not in codes(a)

    spread = [
        _success4624("2025-06-15T09:00:00Z", "WS1", order=0),
        _success4624("2025-06-17T09:00:00Z", "WS2", order=1),
        _success4624("2025-06-19T09:00:00Z", "WS3", order=2),
    ]
    a = _analyze_events(spread)
    assert "ACCOUNT_MULTI_HOST_LOGON" not in codes(a)
    assert "SOURCE_MULTI_HOST_LOGON" not in codes(a)


def test_lateral_ignores_interactive_logons_and_missing_hosts():
    interactive = [
        _success4624(f"2025-06-15T09:{minute:02d}:00Z", host, logon_type="2", order=i)
        for i, (minute, host) in enumerate([(0, "WS1"), (10, "WS2"), (20, "WS3")])
    ]
    a = _analyze_events(interactive)
    assert "ACCOUNT_MULTI_HOST_LOGON" not in codes(a)

    no_host = [
        _success4624(f"2025-06-15T09:{minute:02d}:00Z", "", order=i)
        for i, minute in enumerate([0, 10, 20])
    ]
    a = _analyze_events(no_host)
    assert "ACCOUNT_MULTI_HOST_LOGON" not in codes(a)


def test_lateral_untyped_logons_and_source_across_accounts():
    untyped = [
        _success4624(f"2025-06-15T09:{minute:02d}:00Z", host, logon_type=None, order=i)
        for i, (minute, host) in enumerate([(0, "WS1"), (10, "WS2"), (20, "WS3")])
    ]
    a = _analyze_events(untyped)
    assert "ACCOUNT_MULTI_HOST_LOGON" in codes(a)

    accounts = [
        _success4624(f"2025-06-15T09:{minute:02d}:00Z", "WS1", user=user, order=i)
        for i, (minute, user) in enumerate([(0, "a.lopez"), (5, "b.chen"), (9, "c.doe")])
    ]
    a = _analyze_events(accounts)
    assert "SOURCE_MULTI_HOST_LOGON" in codes(a)
    assert "ACCOUNT_MULTI_HOST_LOGON" not in codes(a)


def test_cli_gap_finding_json_and_gap_minutes_zero(tmp_path, capsys):
    path = tmp_path / "gap.jsonl"
    rows = [
        (100, "2025-06-15T09:00:00Z"), (101, "2025-06-15T09:01:00Z"),
        (102, "2025-06-15T09:02:00Z"), (105, "2025-06-15T09:03:00Z"),
        (106, "2025-06-15T09:04:00Z"),
    ]
    path.write_text(
        "".join(
            json.dumps(
                {
                    "Timestamp": ts, "EventID": 9999, "Channel": "Security",
                    "Computer": "WS1", "EventRecordID": rid,
                }
            )
            + "\n"
            for rid, ts in rows
        ),
        encoding="utf-8",
    )
    assert main(["--json", "--gap-minutes", "30", str(path)]) == 1
    payload = json.loads(capsys.readouterr().out)
    assert payload["tool"] == "first15"
    assert "EVENT_RECORD_GAP" in [f["code"] for f in payload["findings"]]
    assert main(["--json", "--gap-minutes", "0", str(path)]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["findings"] == []


def test_cli_non_finite_or_huge_window_and_gap_are_usage_errors(capsys):
    target = str(FIXTURES / "benign.jsonl")
    for argv in (
        ["--window-hours", "nan", target],
        ["--window-hours", "inf", target],
        ["--window-hours", "1e20", target],
        ["--gap-minutes", "nan", target],
        ["--gap-minutes", "inf", target],
        ["--gap-minutes", "1e20", target],
    ):
        with pytest.raises(SystemExit) as excinfo:
            main(argv)
        assert excinfo.value.code == 2
        assert "Traceback" not in capsys.readouterr().err


def test_huge_digit_record_id_and_logon_type_do_not_crash(tmp_path, capsys):
    huge = "9" * 5000
    path = tmp_path / "huge.csv"
    path.write_text(
        "Timestamp,EventID,Channel,Computer,TargetUserName,LogonType,IpAddress,EventRecordID\n"
        f"2025-06-15T10:00:00Z,4625,Security,WS1,victim,{huge},203.0.113.9,{huge}\n",
        encoding="utf-8",
    )
    assert main(["--json", str(path)]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["summary"]["events_parsed"] == 1
    assert payload["summary"]["events_without_record_id"] == 1


def test_source_network_address_spellings_feed_source_correlation(tmp_path):
    for variant in ("SourceNetworkAddress", "Source Network Address"):
        rows = []
        for i in range(10):
            rows.append(
                {
                    "Timestamp": f"2025-06-15T09:{i:02d}:00Z",
                    "EventID": 4625,
                    "Channel": "Security",
                    "Computer": "WS1",
                    "TargetUserName": "a.lopez",
                    "LogonType": "3",
                    variant: "203.0.113.10",
                }
            )
        rows.append(
            {
                "Timestamp": "2025-06-15T09:10:00Z",
                "EventID": 4624,
                "Channel": "Security",
                "Computer": "WS1",
                "TargetUserName": "a.lopez",
                "LogonType": "3",
                variant: "203.0.113.10",
            }
        )
        path = tmp_path / "srcnet.jsonl"
        path.write_text("\n".join(json.dumps(r) for r in rows), encoding="utf-8")
        result = load_paths([str(path)])
        assert all(e.get("IpAddress") == "203.0.113.10" for e in result.events), variant
        a = analyze(result.events, Config(), result.files, result.errors)
        f = finding(a, "BURST_THEN_SUCCESS")
        assert f.severity == "HIGH"
        assert "203.0.113.10" in " ".join(f.evidence)

    xml = tmp_path / "srcnet.xml"
    xml.write_text(
        "<Events><Event><System><EventID>4625</EventID>"
        '<TimeCreated SystemTime="2025-06-15T09:00:00Z"/>'
        "<Computer>WS1</Computer><Channel>Security</Channel></System>"
        '<EventData><Data Name="TargetUserName">a.lopez</Data>'
        '<Data Name="SourceNetworkAddress">203.0.113.10</Data></EventData>'
        "</Event></Events>",
        encoding="utf-8",
    )
    result = load_paths([str(xml)])
    assert len(result.events) == 1
    assert result.events[0].get("IpAddress") == "203.0.113.10"


def test_4625_evidence_shows_status_substatus_and_counting_unchanged():
    evs = [
        _ev(
            {
                "Timestamp": f"2025-06-15T09:{i:02d}:00Z",
                "EventID": 4625,
                "Channel": "Security",
                "Computer": "WS1",
                "TargetUserName": "a.lopez",
                "LogonType": "3",
                "IpAddress": "203.0.113.10",
                "Status": "0xc000006d",
                "SubStatus": "0xc0000234",
            },
            i,
        )
        for i in range(10)
    ]
    evs.append(
        _ev(
            {
                "Timestamp": "2025-06-15T09:10:00Z",
                "EventID": 4624,
                "Channel": "Security",
                "Computer": "WS1",
                "TargetUserName": "a.lopez",
                "LogonType": "3",
                "IpAddress": "203.0.113.10",
            },
            10,
        )
    )
    # Locked-out substatus still counts toward the burst: display only.
    a = _analyze_events(evs)
    f = finding(a, "BURST_THEN_SUCCESS")
    joined = " ".join(f.evidence)
    assert "Status=0xc000006d" in joined
    assert "SubStatus=0xc0000234" in joined

    a = _analyze_events(evs[:-1])
    f = finding(a, "FAILURE_BURST")
    joined = " ".join(f.evidence)
    assert "Status=0xc000006d" in joined
    assert "SubStatus=0xc0000234" in joined

    spray = [
        _ev(
            {
                "Timestamp": f"2025-06-15T09:{i:02d}:00Z",
                "EventID": 4625,
                "Channel": "Security",
                "Computer": "WS1",
                "TargetUserName": f"user{i}",
                "IpAddress": "203.0.113.10",
                "Status": "0xc000006d",
                "SubStatus": "0xc000006a",
            },
            i,
        )
        for i in range(12)
    ]
    a = _analyze_events(spray)
    f = finding(a, "LOGON_SPRAY")
    joined = " ".join(f.evidence)
    assert "Status=0xc000006d" in joined
    assert "SubStatus=0xc000006a" in joined


def test_concatenated_xml_documents_without_root_parse(tmp_path):
    def doc(record, user):
        return (
            '<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">'
            f"<System><EventID>4720</EventID><EventRecordID>{record}</EventRecordID>"
            '<TimeCreated SystemTime="2025-06-15T09:00:00Z"/>'
            "<Computer>WS1</Computer><Channel>Security</Channel></System>"
            f'<EventData><Data Name="TargetUserName">{user}</Data></EventData></Event>'
        )

    path = tmp_path / "concat.xml"
    path.write_text(doc(1001, "svc_one") + doc(1002, "svc_two"), encoding="utf-8")
    result = load_paths([str(path)])
    assert result.errors == []
    assert len(result.events) == 2
    assert {e.get("TargetUserName") for e in result.events} == {"svc_one", "svc_two"}

    evil = tmp_path / "concat_evil.xml"
    evil.write_text(
        '<!DOCTYPE Events [<!ENTITY x "boom">]>' + doc(1001, "svc_one") + doc(1002, "svc_two"),
        encoding="utf-8",
    )
    result = load_paths([str(evil)])
    assert result.events == []
    assert any("entity" in e for e in result.errors)


def test_concatenated_pretty_printed_json_objects_parse(tmp_path):
    rows = [
        {
            "Timestamp": "2025-06-15T09:00:00Z",
            "EventID": 4720,
            "Channel": "Security",
            "Computer": "WS1",
            "TargetUserName": "svc_one",
        },
        {
            "Timestamp": "2025-06-15T09:01:00Z",
            "EventID": 4720,
            "Channel": "Security",
            "Computer": "WS1",
            "TargetUserName": "svc_two",
        },
    ]
    path = tmp_path / "pretty.json"
    path.write_text(
        "\n".join(json.dumps(r, indent=2) for r in rows) + "\n", encoding="utf-8"
    )
    result = load_paths([str(path)])
    assert result.errors == []
    assert len(result.events) == 2


def test_csv_type_preamble_and_leading_blank_line(tmp_path):
    header = "Timestamp,EventID,Channel,Computer,TargetUserName\n"
    row = "2025-06-15T09:00:00Z,4720,Security,WS1,svc_one\n"
    for name, text in (
        ("type.csv", "#TYPE System.Diagnostics.EventLogRecord\n" + header + row),
        ("blank_type.csv", "\n#TYPE System.Diagnostics.EventLogRecord\n" + header + row),
        ("blank.csv", "\n\n" + header + row),
    ):
        path = tmp_path / name
        path.write_text(text, encoding="utf-8")
        result = load_paths([str(path)])
        assert len(result.events) == 1, name
        assert result.events[0].get("TargetUserName") == "svc_one", name


def test_en_us_ampm_timestamps_parse_and_month_spread_is_not_a_burst():
    parsed = parse_timestamp("1/15/2025 9:00:00 AM")
    assert parsed is not None and parsed.isoformat() == "2025-01-15T09:00:00+00:00"
    parsed = parse_timestamp("1/15/2025 9:00:00 PM")
    assert parsed is not None and parsed.hour == 21
    parsed = parse_timestamp("1/15/2025 9:00:00.123456 AM")
    assert parsed is not None and parsed.microsecond == 123456

    monthly = [
        _ev(
            {
                "Timestamp": f"{i + 1}/15/2025 9:00:00 AM",
                "EventID": 4625,
                "Channel": "Security",
                "Computer": "WS1",
                "TargetUserName": "a.lopez",
                "IpAddress": "203.0.113.10",
            },
            i,
        )
        for i in range(10)
    ]
    assert codes(_analyze_events(monthly)) == []


def test_duplicate_with_missing_channel_or_computer_excluded(tmp_path):
    base = {
        "Timestamp": "2025-06-15T09:00:00Z",
        "EventID": 4720,
        "Channel": "Security",
        "Computer": "WS1",
        "TargetUserName": "svc_temp",
        "EventRecordID": "1001",
    }
    full = tmp_path / "full.jsonl"
    no_channel = tmp_path / "no_channel.jsonl"
    no_computer = tmp_path / "no_computer.jsonl"
    full.write_text(json.dumps(base) + "\n", encoding="utf-8")
    no_channel.write_text(
        json.dumps({k: v for k, v in base.items() if k != "Channel"}) + "\n",
        encoding="utf-8",
    )
    no_computer.write_text(
        json.dumps({k: v for k, v in base.items() if k != "Computer"}) + "\n",
        encoding="utf-8",
    )
    result = load_paths([str(full), str(no_channel), str(no_computer)])
    assert len(result.events) == 1
    assert result.duplicates_excluded == 2
    a = analyze(result.events, Config(), result.files, result.errors)
    assert codes(a).count("ACCOUNT_CREATED") == 1

    other_host = tmp_path / "other.jsonl"
    other_host.write_text(
        json.dumps({**base, "Computer": "WS2"}) + "\n", encoding="utf-8"
    )
    result = load_paths([str(full), str(other_host)])
    assert len(result.events) == 2
    assert result.duplicates_excluded == 0

    # Colour learned from a later copy must stick: after a (WS1, no channel)
    # copy and a (no computer, Security) copy of record 1001, a WS2 copy of
    # the same record contradicts the merged identity and is kept.
    first = tmp_path / "first.jsonl"
    second = tmp_path / "second.jsonl"
    ws2 = tmp_path / "ws2.jsonl"
    first.write_text(
        json.dumps({k: v for k, v in base.items() if k != "Channel"}) + "\n",
        encoding="utf-8",
    )
    second.write_text(
        json.dumps({k: v for k, v in base.items() if k != "Computer"}) + "\n",
        encoding="utf-8",
    )
    ws2.write_text(
        json.dumps(
            {k: v for k, v in {**base, "Computer": "WS2"}.items() if k != "Channel"}
        )
        + "\n",
        encoding="utf-8",
    )
    result = load_paths([str(first), str(second), str(ws2)])
    assert len(result.events) == 2
    assert result.duplicates_excluded == 1
