"""Tests for robin_triage. All onion addresses here are public or synthetic."""
import base64
import csv
import hashlib
import json
from pathlib import Path

import pytest

import robin_triage as rt

# A well-known public onion service (DuckDuckGo), used to anchor the checksum test.
REAL_V3 = "duckduckgogg42xjoc72x3sjasowoarfbgcmvfimaftt6twagswzczad"


def make_v3(seed: bytes) -> str:
    """Build a synthetic but valid v3 onion host from a seed (test helper only)."""
    pubkey = hashlib.sha256(seed).digest()
    version = b"\x03"
    checksum = hashlib.sha3_256(b".onion checksum" + pubkey + version).digest()[:2]
    return base64.b32encode(pubkey + checksum + version).decode().lower()


A = make_v3(b"site-a")
B = make_v3(b"site-b")
C = make_v3(b"site-c")


# --- onion address checks -------------------------------------------------

def test_real_v3_address_passes_checksum():
    assert rt.check_onion(REAL_V3) == "valid"


def test_synthetic_v3_address_passes_checksum():
    assert rt.check_onion(A) == "valid"


def test_one_changed_character_fails_checksum():
    broken = ("b" if A[10] != "b" else "c").join([A[:10], A[11:]])
    assert rt.check_onion(broken) == "bad checksum"


def test_repeated_segment_is_wrong_length():
    garbled = A[:20] + A[14:20] + A[20:]  # the kind of slip an AI summary makes
    assert rt.check_onion(garbled) == "wrong length"


def test_old_v2_address_is_flagged():
    assert rt.check_onion("expyuzz4wqqyqhjn") == "retired v2"


# --- finding and defanging addresses -----------------------------------------

def test_find_hosts_in_text_lowercases_and_dedupes():
    text = f"see http://{A}.onion/x and HTTP://{A.upper()}.ONION and {B}.onion"
    assert rt.find_onion_hosts(text) == [A, B]


def test_defang_url():
    assert rt.defang(f"http://{A}.onion/offer/1") == f"hxxp://{A}[.]onion/offer/1"


def test_defang_is_idempotent():
    once = rt.defang(f"http://{A}.onion")
    assert rt.defang(once) == once


def test_find_hosts_reads_defanged_text():
    assert rt.find_onion_hosts(f"{A}[.]onion") == [A]


# --- full run over saved investigations --------------------------------------

def write_run(folder: Path, name: str, query: str, links, summary: str):
    record = {
        "timestamp": name,
        "query": query,
        "refined_query": query + " refined",
        "model": "test-model",
        "sources": [{"title": f"title {i}", "link": link} for i, link in enumerate(links)],
        "summary": summary,
        "results_count": 10,
        "scraped_count": len(links),
    }
    (folder / f"investigation_{name}.json").write_text(json.dumps(record), encoding="utf-8")


@pytest.fixture
def runs(tmp_path):
    folder = tmp_path / "investigations"
    folder.mkdir()
    garbled = A[:20] + A[14:20] + A[20:]
    write_run(folder, "20261130_180000", "first query",
              [f"http://{A}.onion/offer/1", f"http://{B}.onion"],
              f"Found http://{A}.onion/offer/1 and http://{B}.onion")
    write_run(folder, "20261130_181000", "second query",
              [f"http://{A}.onion/offer/1", f"http://{C}.onion"],
              f"Artifacts: http://{garbled}.onion and http://{C}.onion")
    return folder


def test_load_runs_sorted_oldest_first(runs):
    loaded = rt.load_runs(runs)
    assert [r["query"] for r in loaded] == ["first query", "second query"]


def test_triage_counts_new_sources_per_run(runs):
    result = rt.triage(rt.load_runs(runs))
    assert [row["new_hosts"] for row in result["runs"]] == [2, 1]
    assert [row["source_hosts"] for row in result["runs"]] == [2, 2]


def test_triage_tracks_repeat_sources(runs):
    result = rt.triage(rt.load_runs(runs))
    by_host = {s["host"]: s for s in result["sources"]}
    assert by_host[A]["runs_seen"] == 2
    assert by_host[B]["runs_seen"] == 1


def test_triage_flags_garbled_address_in_summary(runs):
    result = rt.triage(rt.load_runs(runs))
    flags = result["flags"]
    assert len(flags) == 1
    assert flags[0]["run"] == "second query"
    assert flags[0]["problem"] == "wrong length"


def test_triage_marks_hand_checked_sources(runs, tmp_path):
    log = tmp_path / "collection-log.csv"
    with log.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.writer(handle)
        writer.writerow(["Date", "Source address (defanged)", "Notes"])
        writer.writerow(["2026-12-01", f"{B}[.]onion", "checked"])
    result = rt.triage(rt.load_runs(runs), rt.load_checked_hosts(log))
    by_host = {s["host"]: s for s in result["sources"]}
    assert by_host[B]["checked_by_hand"] is True
    assert by_host[A]["checked_by_hand"] is False


def test_outputs_never_contain_live_onion_links(runs, tmp_path):
    out = tmp_path / "out"
    rt.main([str(runs), "--out", str(out)])
    for path in out.iterdir():
        text = path.read_text(encoding="utf-8")
        assert ".onion" not in text.replace("[.]onion", ""), path.name
        assert "http://" not in text, path.name


def test_main_writes_report_and_csv(runs, tmp_path):
    out = tmp_path / "out"
    rt.main([str(runs), "--out", str(out)])
    assert (out / "report.md").exists()
    rows = list(csv.DictReader((out / "sources.csv").open(encoding="utf-8")))
    assert len(rows) == 3
