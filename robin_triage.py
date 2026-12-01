#!/usr/bin/env python3
"""Triage saved Robin dark web OSINT investigations.

Robin (github.com/apurvsinghgautam/robin) saves each investigation as JSON.
This script reads those files and answers the questions an analyst should ask
before trusting AI-assisted collection:

* Are the onion addresses real? Every v3 address carries a checksum, so a
  garbled address (a common slip in AI-written summaries) can be caught
  without visiting it.
* Is the summary consistent with the sources? Addresses the summary mentions
  but the run never collected are flagged.
* Is collection still finding anything new? New sources per run show when
  the searchable space is saturated.
* Which sources has a person actually checked? Optional cross-check against a
  manual collection log.

Every output is defanged (hxxp://, [.]onion) so nothing is clickable.
Standard library only.
"""
from __future__ import annotations

import argparse
import base64
import csv
import hashlib
import json
import re
import sys
from datetime import datetime
from pathlib import Path
from typing import Iterable
from urllib.parse import urlsplit

UNVETTED = "named in summary, not a collected source (unvetted lead)"
V3_LENGTH = 56
V2_LENGTH = 16
BASE32_CHARS = set("abcdefghijklmnopqrstuvwxyz234567")

# Matches live (".onion") and defanged ("[.]onion") forms. Digits 0, 1, 8, 9
# are allowed here on purpose so malformed hosts are caught, not skipped.
_HOST_RE = re.compile(r"([a-z0-9]+)(?:\.|\[\.\])onion\b", re.IGNORECASE)
_LIVE_ONION_RE = re.compile(r"\.onion\b", re.IGNORECASE)
_SCHEME_RE = re.compile(r"\bhttp(s?)://", re.IGNORECASE)


# --- onion addresses ----------------------------------------------------------

def check_onion(host: str) -> str:
    """Return 'valid', or what is wrong with a hidden-service host name.

    v3 addresses are base32(pubkey[32] | checksum[2] | version[1]) where
    checksum = SHA3-256(".onion checksum" | pubkey | version)[:2].
    """
    host = host.lower()
    if not set(host) <= BASE32_CHARS:
        return "bad characters"
    if len(host) == V2_LENGTH:
        return "retired v2"
    if len(host) != V3_LENGTH:
        return "wrong length"
    raw = base64.b32decode(host.upper())
    pubkey, checksum, version = raw[:32], raw[32:34], raw[34:]
    if version != b"\x03":
        return "bad version"
    expected = hashlib.sha3_256(b".onion checksum" + pubkey + version).digest()[:2]
    return "valid" if checksum == expected else "bad checksum"


def find_onion_hosts(text: str) -> list[str]:
    """Onion host names in text (live or defanged), lowercased, in first-seen order."""
    seen: dict[str, None] = {}
    for match in _HOST_RE.finditer(text or ""):
        seen.setdefault(match.group(1).lower(), None)
    return list(seen)


def defang(text: str) -> str:
    """Make URLs unclickable: http -> hxxp, .onion -> [.]onion. Safe to repeat."""
    text = _SCHEME_RE.sub(lambda m: f"hxxp{m.group(1)}://", text or "")
    return _LIVE_ONION_RE.sub("[.]onion", text)


def host_of(url: str) -> str:
    hosts = find_onion_hosts(url)
    if hosts:
        return hosts[0]
    return (urlsplit(url).hostname or url).lower()


# --- loading -------------------------------------------------------------------

def load_runs(folder: Path) -> list[dict]:
    """Robin investigation files in a folder, oldest first. Unreadable files are skipped."""
    runs = []
    for path in sorted(Path(folder).glob("investigation_*.json")):
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            print(f"skipping {path.name}: {exc}", file=sys.stderr)
            continue
        if isinstance(data, dict):
            data["_file"] = path.name
            runs.append(data)
    return runs


def load_checked_hosts(log_path: Path) -> set[str]:
    """Onion hosts that appear anywhere in a manual collection log (CSV or text)."""
    return set(find_onion_hosts(Path(log_path).read_text(encoding="utf-8")))


# --- analysis ------------------------------------------------------------------

def triage(runs: Iterable[dict], checked_hosts: set[str] | None = None) -> dict:
    checked_hosts = checked_hosts or set()
    run_rows, flags = [], []
    sources: dict[str, dict] = {}

    for index, run in enumerate(runs, start=1):
        query = run.get("query", "")
        links = [s.get("link", "") for s in run.get("sources", []) if isinstance(s, dict)]
        titles = {host_of(s.get("link", "")): s.get("title", "")
                  for s in run.get("sources", []) if isinstance(s, dict)}
        first_link: dict[str, str] = {}
        for link in links:
            if link:
                first_link.setdefault(host_of(link), link)
        run_hosts = list(first_link)

        new = 0
        for host, link in first_link.items():
            if host not in sources:
                new += 1
                sources[host] = {
                    "host": host,
                    "example_url": link,
                    "address_check": check_onion(host),
                    "runs_seen": 0,
                    "first_seen_run": index,
                    "queries": [],
                    "title": titles.get(host, ""),
                    "checked_by_hand": host in checked_hosts,
                }
        for host in run_hosts:
            sources[host]["runs_seen"] += 1
            sources[host]["queries"].append(query)
            if sources[host]["address_check"] != "valid":
                flags.append({"run": query, "run_number": index, "host": host,
                              "where": "source list", "problem": sources[host]["address_check"]})

        for host in find_onion_hosts(run.get("summary", "")):
            status = check_onion(host)
            if status != "valid":
                flags.append({"run": query, "run_number": index, "host": host,
                              "where": "summary", "problem": status})
            elif host not in run_hosts:
                flags.append({"run": query, "run_number": index, "host": host,
                              "where": "summary", "problem": UNVETTED})

        run_rows.append({
            "number": index,
            "file": run.get("_file", ""),
            "timestamp": run.get("timestamp", ""),
            "query": query,
            "refined_query": run.get("refined_query", ""),
            "model": run.get("model", ""),
            "results_count": run.get("results_count", ""),
            "scraped_count": run.get("scraped_count", ""),
            "source_hosts": len(run_hosts),
            "new_hosts": new,
        })

    return {"runs": run_rows, "sources": list(sources.values()), "flags": flags}


# --- output --------------------------------------------------------------------

def _cell(value) -> str:
    return defang(str(value)).replace("|", "/").replace("\n", " ")


def write_outputs(result: dict, out_dir: Path, hide_titles: bool = False) -> None:
    out_dir.mkdir(parents=True, exist_ok=True)
    sources = sorted(result["sources"], key=lambda s: (-s["runs_seen"], s["first_seen_run"]))

    with (out_dir / "sources.csv").open("w", newline="", encoding="utf-8") as handle:
        writer = csv.writer(handle)
        writer.writerow(["host_defanged", "example_url_defanged", "address_check", "runs_seen",
                         "first_seen_run", "queries", "checked_by_hand", "title"])
        for s in sources:
            writer.writerow([defang(s["host"] + ".onion"), defang(s["example_url"]),
                             s["address_check"], s["runs_seen"], s["first_seen_run"],
                             " | ".join(s["queries"]), "yes" if s["checked_by_hand"] else "no",
                             "" if hide_titles else defang(s["title"])])

    runs, flags = result["runs"], result["flags"]
    checked = sum(1 for s in sources if s["checked_by_hand"])
    lines = [
        "# Robin triage report",
        "",
        f"Generated {datetime.now():%Y-%m-%d %H:%M}. {len(runs)} runs, {len(sources)} unique sources, "
        f"{len(flags)} summary/address problems, {checked} of {len(sources)} sources checked by hand.",
        "",
        "## Runs, oldest first",
        "",
        "| # | Query | Model | Results | Pages read | Sources | New sources |",
        "| --- | --- | --- | --- | --- | --- | --- |",
    ]
    lines += [f"| {r['number']} | {_cell(r['query'])} | {_cell(r['model'])} | {r['results_count']} | "
              f"{r['scraped_count']} | {r['source_hosts']} | {r['new_hosts']} |" for r in runs]
    if runs and runs[-1]["new_hosts"] == 0:
        lines += ["", "The last run found no new sources: the searchable space looks saturated."]

    broken = [f for f in flags if f["problem"] != UNVETTED]
    unvetted = len(flags) - len(broken)
    lines += ["", "## Address and summary checks", "",
              f"{len(broken)} malformed addresses; {unvetted} addresses named in summaries that the run "
              "never collected (usually copied from a link directory: treat as unvetted leads).", ""]
    if flags:
        lines += ["| Run | Where | Address (defanged) | Problem |", "| --- | --- | --- | --- |"]
        lines += [f"| {f['run_number']}. {_cell(f['run'])} | {f['where']} | "
                  f"{_cell(f['host'] + '.onion')} | {f['problem']} |" for f in flags]
    else:
        lines.append("No problems found.")

    lines += ["", "## Sources", "",
              "| Source (defanged) | Address check | Runs seen | Checked by hand |"
              + ("" if hide_titles else " Title |"),
              "| --- | --- | --- | --- |" + ("" if hide_titles else " --- |")]
    for s in sources:
        row = (f"| {_cell(s['host'] + '.onion')} | {s['address_check']} | {s['runs_seen']} | "
               f"{'yes' if s['checked_by_hand'] else 'no'} |")
        if not hide_titles:
            row += f" {_cell(s['title'])} |"
        lines.append(row)

    (out_dir / "report.md").write_text("\n".join(lines) + "\n", encoding="utf-8")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("investigations", type=Path, help="folder holding Robin's investigation_*.json files")
    parser.add_argument("--out", type=Path, default=Path("triage-output"), help="output folder")
    parser.add_argument("--log", type=Path, help="manual collection log (CSV) to mark hand-checked sources")
    parser.add_argument("--hide-titles", action="store_true", help="leave page titles out of the outputs")
    args = parser.parse_args(argv)

    runs = load_runs(args.investigations)
    if not runs:
        print(f"No investigation_*.json files in {args.investigations}", file=sys.stderr)
        return 1
    checked = load_checked_hosts(args.log) if args.log else set()
    result = triage(runs, checked)
    write_outputs(result, args.out, args.hide_titles)
    print(f"{len(result['runs'])} runs, {len(result['sources'])} sources, "
          f"{len(result['flags'])} problems -> {args.out / 'report.md'}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
