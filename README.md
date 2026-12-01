# robin-triage

A small, offline check on AI-assisted dark web collection.

[Robin](https://github.com/apurvsinghgautam/robin) uses an LLM to search the dark web and summarize what it finds. It's a fast way to get leads, but in my own use its summaries garbled an onion address and repeated addresses it never collected. `robin-triage` reads Robin's saved investigations and catches those problems before anything reaches a report.

It doesn't visit any site, call any API, or use the network. It only reads the JSON files Robin already saved.

## What it checks

| Question | How |
|---|---|
| Is this onion address real? | v3 onion addresses carry a built-in checksum (SHA3-256 over the public key). A changed or repeated character fails the check, so a garbled address is caught without visiting it. Old 16-character v2 addresses are flagged as retired. |
| Does the summary match the sources? | Every address the AI summary mentions is compared with the sources the run actually collected. Extra ones are flagged as unvetted leads. |
| Is collection still finding anything? | It counts new sources per run. When new sources drop to zero, the searchable space is saturated and it's time to change approach. |
| Has a person checked it? | Optionally, it reads a manual collection log and marks which sources were verified by hand. |

**Every output is defanged** (`hxxp://`, `[.]onion`), so nothing in a report is clickable. There's a test that enforces this.

## Use

Python 3.9+, standard library only.

```bash
python robin_triage.py path/to/robin/investigations --out triage-output
python robin_triage.py path/to/robin/investigations --log collection-log.csv --out triage-output
python robin_triage.py path/to/robin/investigations --hide-titles   # leave page titles out
```

It writes two files:
- `report.md`: runs, address and summary problems, and sources.
- `sources.csv`: one row per source.

## Try it on synthetic data

```bash
python examples/make_examples.py
python robin_triage.py examples/investigations --log examples/collection-log.csv --out examples/output
```

The example addresses are generated from made-up seeds and point nowhere. Example result ([full report](examples/output/report.md)):

| Run | Where | Problem |
|---|---|---|
| 2. logs cloud subscription | summary | wrong length (a repeated chunk, the kind of slip an AI summary makes) |
| 3. corporate access for sale | summary | named in summary, not a collected source (unvetted lead) |

## Tests

```bash
python -m pytest -q
```

There are 16 tests. They cover:
- the checksum, anchored on a real public onion address
- garbled and v2 addresses
- defanging
- saturation counts
- the collection-log cross-check
- that no live link ever reaches an output

## Safe-handling notes

- **Real investigations stay local.** Robin's saved files can contain page titles naming victims, and live addresses. `.gitignore` keeps `investigations/`, `triage-output/` and collection logs out of the repository.
- **Read-only by design.** It has no network access, runs no shell commands and executes nothing from the data. Scraped text is treated as data only.
- **A tool for leads, not facts.** A "valid" address only means the address is well-formed. It says nothing about whether the site is up, real or honest. Confirm everything on the page itself.

## Limits

- It checks addresses, not claims. A price or name the AI got wrong in its summary still needs a person to compare it with the page.
- It reads Robin's JSON format as of v3.1 (`query`, `sources[].link`, `summary`). Other tools would need a small loader.

## License

MIT. Robin is a separate project by Apurv Singh Gautam, also MIT-licensed.
