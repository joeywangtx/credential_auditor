# Credential Auditor

[![CI](https://github.com/joeywangtx/credential_auditor/actions/workflows/ci.yml/badge.svg)](https://github.com/joeywangtx/credential_auditor/actions/workflows/ci.yml)
[![Python](https://img.shields.io/badge/python-3.10%20%7C%203.12%20%7C%203.13-blue)](https://www.python.org/)
[![License: MIT](https://img.shields.io/badge/license-MIT-green)](LICENSE)

A read-only tool that checks **your own machine** for three kinds of credential risk and lists what it finds by severity:

1. **Browser extensions with too many permissions.** It reads the manifests of installed Chrome/Edge/Brave and Firefox extensions straight from disk (no browser APIs, no network). It flags permissions, site access (including content scripts that run on every page), and permission *combinations* that are often abused to steal session cookies, clipboard contents or browsing history. Extension IDs are also checked against a small built-in blocklist with sources, and `credaudit update-blocklist` can pull in a much larger community list (see [Extension blocklist](#extension-blocklist)).
2. **Plaintext credentials in config files.** It looks in the usual dev-tool config files (`.aws/credentials`, `.npmrc`, `.netrc`, `.git-credentials`, `.docker/config.json`, `~/.ssh/id_*`, `.env` files, etc.) for AWS/GitHub/Slack/Google keys, private keys without a passphrase, JWTs, and password/token assignments, including JSON keys like `"api_key": "..."`. Matches are shown redacted (`abcd…ef (32 chars)`), never in full.
3. **Risky browser settings.** It reads Chromium's `Preferences` file and Firefox's `prefs.js` for things like Safe Browsing turned off, saved passwords turned on, or breach alerts turned off.

**It only reads, and by default it never touches the network.** It doesn't change any browser settings. The one exception is `credaudit update-blocklist`, a separate command you have to run yourself to download a public list of extension IDs. A normal `credaudit` scan makes no network calls.

## Why

Extensions and saved dev credentials are easy to forget about. One extension with the wrong permissions can read your session cookies on every site, and keys left in `.env` or `.aws/credentials` are a common cause of real breaches. I wanted a quick way to check for both without doing it by hand.

## Results

I scored the extension, secrets and settings checks against a hand-labeled set of test files (`data/benchmark/`, 74 cases, Chromium and Firefox). Everything runs on these fixtures, and the extension check only uses the built-in blocklist, so the numbers are the same on any machine and nothing on the host is read.

| Category | Cases | Precision | Recall | F1 |
|---|--:|--:|--:|--:|
| secrets | 57 | 0.909 | 1.000 | 0.952 |
| extensions | 10 | 1.000 | 1.000 | 1.000 |
| settings | 7 | 1.000 | 1.000 | 1.000 |
| **overall** | **74** | **0.941** | **1.000** | **0.970** |

Recall is 100%: no labeled case was missed. The two false positives are `.env.example` / `.template` files with placeholder values that look like credentials. They're a known problem, written up in [`docs/benchmark.md`](docs/benchmark.md) along with the formats it doesn't detect yet.

The secrets checks are scored by scanning each test file directly. That measures the patterns, not which files a real scan would open; `docs/benchmark.md` lists the test files that only get scanned because of where they sit. `tests/test_benchmark.py` fails CI if recall drops, if a new false positive shows up, or if a secret matches the wrong pattern. Reproduce with `python scripts/run_benchmark.py`.

Longer writeup with a glossary: [`DETAIL.md`](DETAIL.md).

## Install

```bash
cd credential_auditor
pip install -e .
```

## Usage

```bash
# Full audit (extensions + settings + default config paths), console report
credaudit

# Only scan for plaintext secrets, and also crawl an extra project directory
credaudit --skip extensions --skip settings --scan-dir /path/to/project

# Machine-readable output, only HIGH/CRITICAL findings, written to a file
credaudit --json --min-severity HIGH --out report.json

# Check extension IDs against the built-in blocklist plus a custom list
credaudit --blocklist my-blocklist.json

# Download and cache the external malicious-extension list (one network call)
credaudit update-blocklist
```

The exit code is `1` if there's any `HIGH` or `CRITICAL` finding and `0` otherwise, so you can use it in CI or a scheduled task.

## Extension blocklist

The built-in list (`credaudit/blocklist.py`) is short, and each entry links to its source. It's enough to show the check works, not enough to rely on. Run:

```bash
credaudit update-blocklist
```

to download [The Privacy Commons Institute's chrome-mal-ids list](https://github.com/The-Privacy-Commons-Institute/chrome-mal-ids) (CC BY 4.0), a maintained database of several thousand extension IDs removed from the Chrome/Edge stores, and save it to `~/.cache/credaudit/blocklist_feed.json`. Every scan after that uses the saved copy; it only downloads again when you rerun `update-blocklist`. A `--blocklist <file>` JSON file, if given, is added on top of both.

## How it works

| Module | What it does |
|---|---|
| `credaudit/browsers.py` | Finds Chrome/Edge/Brave/Firefox profiles on Windows/macOS/Linux; the browser doesn't need to be open |
| `credaudit/extensions.py` | Reads each extension's `manifest.json` (Chromium) or unzips Firefox `.xpi` files, and checks permissions, host permissions and content-script matches against a list of risky permissions and combinations |
| `credaudit/blocklist.py` / `feed.py` | Check extension IDs against the built-in list plus the downloaded list, if there is one |
| `credaudit/secrets_scan.py` | Scans known credential files and, if asked, any folder (`--scan-dir`) with regexes for common secret formats; skips binary files and very large files |
| `credaudit/settings.py` | Checks browser settings files for security-related options |
| `credaudit/report.py` | Prints findings sorted by severity, as text or JSON |

Architecture notes: [`DESIGN.md`](DESIGN.md).

## Development

```bash
pip install -e ".[dev]"
pytest
```

45 tests across extensions, feed, secrets scan, settings and the benchmark. They build fake profiles, manifests and config files in a temp folder and never touch your real browser data. CI (`.github/workflows/ci.yml`) runs the tests and the benchmark on Linux, macOS and Windows with Python 3.10, 3.12 and 3.13.

## Integration with host_intrusion_detector

My [`host_intrusion_detector`](https://github.com/joeywangtx/host_intrusion_detector) project can run this tool as a regular check. `hids audit-credentials` runs `credaudit --json` (once `pip install -e .` here has put it on PATH) and reports the findings with HIDS risk scores, so one command covers both suspicious processes and credential risks. See `hids/credaudit_bridge.py`.

## Possible extensions

- Safari extensions (macOS `.appex` bundles).
- Check OS keychain / Credential Manager entries for weak or reused passwords.
- Rerun `update-blocklist` on a schedule instead of by hand.

## License

MIT, see [LICENSE](LICENSE). The optional list downloaded by `credaudit update-blocklist` is The Privacy Commons Institute's chrome-mal-ids database, licensed CC BY 4.0 and credited in each finding it produces.
