"""Write synthetic Robin investigations for the demo. No real sites: every
address is generated from a made-up seed and points nowhere."""
import base64
import hashlib
import json
from pathlib import Path

HERE = Path(__file__).parent / "investigations"


def fake_onion(seed: str) -> str:
    pubkey = hashlib.sha256(seed.encode()).digest()
    version = b"\x03"
    checksum = hashlib.sha3_256(b".onion checksum" + pubkey + version).digest()[:2]
    return base64.b32encode(pubkey + checksum + version).decode().lower()


SHOP, STORE, SEARCH, DIRECTORY, FORUM = (fake_onion(s) for s in
                                         ("shop", "store", "search", "directory", "forum"))
GARBLED = SEARCH[:22] + SEARCH[16:22] + SEARCH[22:]  # an AI copy slip: a repeated chunk


def run(stamp, query, sources, summary):
    return stamp, {
        "timestamp": stamp, "query": query, "refined_query": query + " (refined)",
        "model": "example-model", "results_count": 50, "scraped_count": len(sources),
        "sources": [{"title": title, "link": f"http://{host}.onion{path}"} for title, host, path in sources],
        "summary": summary,
    }


RUNS = [
    run("20260101_100000", "stealer logs price",
        [("Example database shop", STORE, "/"), ("Example log search service", SEARCH, "/"),
         ("Example market listing", SHOP, "/offer/1")],
        f"A log search service at http://{SEARCH}.onion offers subscriptions."),
    run("20260101_101500", "logs cloud subscription",
        [("Example log search service", SEARCH, "/pricing"), ("Example database shop", STORE, "/")],
        f"Pricing page at http://{GARBLED}.onion/pricing lists weekly and monthly plans."),
    run("20260101_103000", "corporate access for sale",
        [("Example market listing", SHOP, "/offer/2"), ("Example link directory", DIRECTORY, "/")],
        f"The directory links to a forum at http://{FORUM}.onion."),
]

if __name__ == "__main__":
    HERE.mkdir(parents=True, exist_ok=True)
    for stamp, record in RUNS:
        (HERE / f"investigation_{stamp}.json").write_text(json.dumps(record, indent=2), encoding="utf-8")
    (Path(__file__).parent / "collection-log.csv").write_text(
        "Date,Source address (defanged),Notes\n"
        f"2026-01-01,{SEARCH}[.]onion,pricing page checked by hand\n", encoding="utf-8")
    print(f"wrote {len(RUNS)} synthetic investigations to {HERE}")
