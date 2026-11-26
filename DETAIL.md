# Credential Auditor

A read-only tool that checks **your own machine** for three kinds of credential
risk and lists what it finds by severity:

1. **Browser extensions with too many permissions.** It reads the manifests of
   installed Chrome/Edge/Brave and Firefox extensions straight from disk (no
   browser APIs, no network). It flags permissions, site access (including
   content scripts that run on every page), and permission *combinations* that
   are often abused to steal session cookies, clipboard contents or browsing
   history (e.g. `cookies` + `webRequest`). Extension IDs are also checked
   against a built-in blocklist taken from published security research on
   malicious extensions (`credaudit/blocklist.py`; sources are linked in the
   module docstring). For much wider coverage, `credaudit update-blocklist`
   downloads and saves
   [The Privacy Commons Institute's chrome-mal-ids list](https://github.com/The-Privacy-Commons-Institute/chrome-mal-ids)
   (CC BY 4.0), a community-maintained database of several thousand removed
   extension IDs (see [Extension blocklist](#extension-blocklist) below). You can
   also pass your own `--blocklist` JSON file.
2. **Plaintext credentials in config files.** It looks in the usual dev-tool
   config files (`.aws/credentials`, `.npmrc`, `.netrc`, `.git-credentials`,
   `.docker/config.json`, `~/.ssh/id_*`, `.env` files, etc.) for
   AWS/GitHub/Slack/Google keys, private keys without a passphrase (keys with
   one are skipped), JWTs, and password/token assignments, including JSON keys
   like `"api_key": "..."`. Matches are **redacted** in the report
   (`abcd…ef (32 chars)`), never shown in full.
3. **Risky browser settings.** It reads Chromium's `Preferences` file and
   Firefox's `prefs.js` for things like Safe Browsing turned off, the browser's
   password manager or saved logins turned on, and breach alerts turned off.

New to these terms? See the [Glossary](#glossary).

## Why I built it

Extensions and saved dev credentials are easy to forget about. One extension
with the wrong permissions can read your session cookies on every site, and keys
left in `.env` or `.aws/credentials` are a common cause of real breaches. I
wanted a quick way to check for both without doing it by hand.

**It only reads, and by default it never touches the network.** It doesn't
change any browser settings and only reads files already on disk. The one
exception is `credaudit update-blocklist`, a separate command you have to run
yourself to download a public list of extension IDs (see
[Extension blocklist](#extension-blocklist)). A normal `credaudit` scan makes no
network calls.

## Glossary

### Browser extensions

- **Browser extension**: A small add-on program that runs inside the browser (Chrome, Edge, Brave, Firefox) and can read or change web pages, tabs, and network traffic, within whatever permissions it was granted at install time. Because it runs inside the browser, a malicious one can see everything a user does while signed in to their accounts.
- **Chromium**: The open-source browser engine that Chrome, Edge, and Brave are all built on. They share the same extension format and the same `Preferences` file layout, so one scanner covers all three.
- **Manifest (`manifest.json`)**: The file every extension ships with that declares its name, version, and the permissions it wants. This tool reads it straight from disk instead of asking the browser, so it works with the browser closed.
- **`.xpi`**: Firefox's extension package format. It is a ZIP archive with a manifest inside, so the tool opens it and reads the manifest from there.
- **Extension ID**: The unique 32-character identifier the store assigns each Chromium extension (e.g. `obifanppcpchlehkjipahhphbcbjekfa`). It is also the folder name on disk, which is how the blocklist check matches installed extensions.
- **Permission / host permission**: A permission grants access to a browser API (e.g. `cookies`, `tabs`, `history`). A host permission grants access to particular websites, written as URL patterns. `<all_urls>`, `http://*/*`, and `https://*/*` mean every site, including banking and email.
- **Content script**: Code an extension injects into web pages, declared in the manifest's `content_scripts` with the URL patterns it runs on. A content script matching `<all_urls>` can read and change every page, even if the `permissions` list looks harmless, so it counts as a high-risk grant.
- **Optional permission**: A permission listed under `optional_permissions` that is only granted if the user approves a prompt at runtime. These aren't counted, because the manifest can't show whether the user approved them.
- **High-risk permission**: One of the permissions listed in `HIGH_RISK_PERMISSIONS` in `credaudit/extensions.py`, each with a one-line reason it can be abused. An extension that requests one or two is rated Medium, and one that requests three or more is rated High.
- **Dangerous permission combination**: Two permissions that are each plausible alone but together allow theft. `cookies` + `webRequest`, for example, lets an extension read session cookies and send them out with network requests. Every combination in `DANGEROUS_COMBOS` is rated Critical.
- **Manifest V2 / V3 (MV2 / MV3)**: Versions of the Chromium extension format. MV3 removed persistent background pages and tightened defaults like the content security policy, and MV2 is being phased out in Chromium. A Chromium MV2 extension is a weak signal, rated Low. Firefox still supports MV2, so it isn't flagged there.
- **Blocklist**: A list of extension IDs known to be malicious or removed from the store for abuse. A match is rated Critical, because it means the extension itself is known bad, not just risky.
- **Threat-intel feed**: An externally maintained, regularly updated list of known-bad indicators. Here that is The Privacy Commons Institute's chrome-mal-ids list of removed extension IDs, fetched only by `credaudit update-blocklist`.
- **C2 (command-and-control) server**: The attacker's server that malware reports to, sending stolen data and receiving instructions. Several built-in blocklist entries share one C2 domain.
- **MITM (man-in-the-middle) proxy**: Software that sits between the browser and websites, reading or changing traffic as it passes through. The `proxy` permission can be abused this way.

### Credentials and secrets

- **Plaintext credential / secret**: A password, API key, token, or private key stored as readable text in a file instead of in an encrypted store. Anything that can read the file, including malware and backups, gets the secret.
- **API key / access token**: A string that identifies and authenticates a program to a service (AWS, GitHub, Slack, Google). Anyone holding it can act as its owner, often with no further login, so a leaked key works like a leaked password.
- **AWS access key ID / secret access key**: The two halves of an AWS credential. The key ID (starts with `AKIA`) names the key, and the 40-character secret signs requests. Both are rated Critical.
- **Private key block**: The text of an SSH or TLS private key, starting with `-----BEGIN ... PRIVATE KEY-----`. Whoever has an unencrypted one can log in to servers or impersonate a site, so it is rated Critical. A passphrase-protected key is not a plaintext credential and isn't flagged. The tool recognizes the encrypted PEM and PKCS#8 headers, and for OpenSSH keys it reads the cipher name inside the key body (`none` means unencrypted).
- **JWT (JSON Web Token)**: A signed token, three Base64 sections starting with `eyJ`, that websites and APIs use as a login session. A stolen JWT is valid until it expires. It is rated Medium because many JWTs in config files are short-lived or test values.
- **Connection string with credentials**: A URL that embeds a username and password, such as `postgres://user:pass@host/db`.
- **Session cookie / session hijacking**: After login, a site gives the browser a cookie that proves the user is signed in. An attacker who copies that cookie can use the account without the password or a second factor. This is the main reason the `cookies` permission is flagged.
- **Infostealer**: Malware built to collect saved browser passwords, cookies, and crypto wallets from a machine and send them to the attacker. Browser-saved passwords are a primary target, because they decrypt automatically for any program running as the signed-in user.
- **Redaction**: Masking a matched secret in the report so only enough is shown to locate it, e.g. `abcd…ef (32 chars)`. The report itself never becomes a new copy of the secret.
- **Credential rotation**: Revoking a secret and issuing a new one. Deleting a leaked key from a file is not enough, because anyone who already copied it can still use it.

### Browser settings

- **`Preferences` / `prefs.js`**: The files where Chromium (JSON) and Firefox (JavaScript `user_pref(...)` lines) store a profile's settings. The settings check reads them directly. Firefox's `prefs.js` only records settings the user has changed, so a setting that's missing is treated as Firefox's default.
- **Browser profile**: A separate set of settings, extensions, history, and saved logins within one browser. One machine can have several per browser, and each is scanned.
- **Safe Browsing**: The browser's built-in check of visited pages against a list of known phishing and malware sites. Turning it off is rated Medium.
- **Built-in password manager**: The browser's own saved-logins feature. In Chromium, saved passwords are encrypted at rest but decrypt automatically for any program running as the user, so it is rated Medium.
- **Primary Password (Firefox)**: Formerly "master password". It encrypts Firefox's saved logins with a password only the user knows, so other programs cannot decrypt them silently. The tool can't tell from `prefs.js` whether one is set, so it flags saved logins being enabled (Medium) and recommends setting a Primary Password.
- **Breach / leak detection**: A browser feature that warns when a saved password appears in a known data breach. Turning it off is rated Low.

### Findings and evaluation

- **Finding**: One reported issue: its category (e.g. `extension_blocklisted`, `plaintext_secret`, `risky_setting`), severity, title, detail, location, and recommended fix.
- **Severity**: How urgent a finding is (Low / Medium / High / Critical). Any High or Critical finding makes the tool exit with code `1`, so CI jobs or scheduled checks can fail on it.
- **Attack surface**: All the places an attacker could get in or get data out. Here that means installed extensions, local credential files, and browser settings.
- **True positive (TP) / false positive (FP) / false negative (FN) / true negative (TN)**: A TP is a real issue correctly flagged. An FP is a harmless item wrongly flagged. An FN is a real issue missed. A TN is a harmless item correctly left alone.
- **Precision / recall / F1**: Precision = TP / (TP + FP), meaning "when it flags something, how often is it right?" Recall = TP / (TP + FN), meaning "of the real issues, how many did it catch?" F1 is their harmonic mean, which is high only if both are.
- **Hard negative**: A benchmark case built to look like a secret but not be one, such as a placeholder (`CHANGEME`), a templated value (`${DB_PASSWORD}`), a shell variable (`$DB_PASS`), a passphrase-protected key, or a git commit hash. These test whether the scanner checks the format or just fires on anything that looks secret-like.
- **Labeled corpus / benchmark**: The answer key in `data/benchmark/`: files where every case is marked in advance as an issue or not, so the scanners' accuracy is measured instead of claimed.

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

# Fetch and cache the external malicious-extension-ID feed (opt-in, one network call)
credaudit update-blocklist
```

The exit code is `1` if there's any `HIGH` or `CRITICAL` finding and `0`
otherwise, so you can use it in CI or a scheduled task.

## Extension blocklist

`credaudit/blocklist.py` has a short built-in list, and each entry links to its
source in the module docstring. That's enough to show the check works, but about
10 hand-picked IDs won't catch much in practice. Run:

```bash
credaudit update-blocklist
```

to download [The Privacy Commons Institute's chrome-mal-ids list](https://github.com/The-Privacy-Commons-Institute/chrome-mal-ids)
(CC BY 4.0) and save it to `~/.cache/credaudit/blocklist_feed.json`. It's a
maintained database of several thousand extension IDs removed from the
Chrome/Edge stores for malware, spyware, adware, search hijacking and similar
reasons. Every `credaudit` scan after that adds the saved list to the blocklist
check; it only downloads again when you rerun `update-blocklist`. A
`--blocklist <file>` JSON file, if given, is added on top of both.

## Design notes

- `credaudit/browsers.py` finds Chrome/Edge/Brave/Firefox profiles on
  Windows/macOS/Linux; the browsers don't need to be open.
- `credaudit/extensions.py` reads each extension's `manifest.json` (Chromium) or
  unzips Firefox `.xpi` files, and checks `permissions`/`host_permissions` and
  content-script matches against a list of risky permissions and a few risky
  *combinations*. Both browsers use the same permission-check function.
- `credaudit/blocklist.py` / `credaudit/feed.py` check extension IDs against the
  small built-in list plus the downloaded list, if there is one (see
  [Extension blocklist](#extension-blocklist)).
- `credaudit/secrets_scan.py` scans known credential files and, if asked, any
  folder (`--scan-dir`, which picks up `.env*`, config files, shell scripts, and
  known credential file names like `.npmrc` and `id_ed25519`) with regexes for
  common secret formats. It skips binary files and very large files, which keeps
  it fast and avoids false positives on things like images.
- `credaudit/settings.py` checks browser settings files for security-related
  options.
- `credaudit/report.py` prints findings sorted by severity, as text or JSON.

## Tests

```bash
pip install -e ".[dev]"
pytest
```

45 tests across extensions, feed, secrets scan, settings and the benchmark. They
build fake profiles, manifests and config files in a temp folder and never touch
your real browser data. CI (`.github/workflows/ci.yml`) runs them on Linux, macOS
and Windows with Python 3.10, 3.12 and 3.13.

## Detection benchmark

`data/benchmark/` is a set of test files I labeled by hand:

- config and credential files with fake secrets in real formats, plus lookalikes
  that shouldn't be flagged (placeholders, templated connection strings, shell
  variables, a passphrase-protected SSH key, git hashes)
- fake Chromium extension manifests and Firefox `.xpi` files (risky permission
  combinations, content scripts, Manifest V2, a blocklisted ID)
- browser settings files (each insecure option, a secure version of each, and an
  untouched Firefox profile)

`python scripts/run_benchmark.py` scores the scanners against them and prints
the counts:

```
category     cases   TP   FP   FN   TN  precision   recall     F1
secrets         57   20    2    0   35      0.909    1.000  0.952
extensions      10    7    0    0    3      1.000    1.000  1.000
settings         7    5    0    0    2      1.000    1.000  1.000
overall         74   32    2    0   40      0.941    1.000  0.970
```

The full writeup, with the two known false positives and the formats it doesn't
detect yet, is in [docs/benchmark.md](docs/benchmark.md) (regenerate it with
`--markdown`). The secrets checks are scored by scanning each test file
directly. That measures the patterns, not which files a real scan would open;
the writeup lists the test files that only get scanned because of where they
sit. `tests/test_benchmark.py` fails CI if anything is missed, if a new false
positive shows up, or if a secret matches the wrong pattern.

## Integration with host_intrusion_detector

My [`host_intrusion_detector`](https://github.com/joeywangtx/host_intrusion_detector)
project can run this tool as a regular check. `hids audit-credentials` runs
`credaudit --json` (once `pip install -e .` here has put it on PATH) and reports
the findings with HIDS risk scores, so one command covers both suspicious
processes and credential risks. See `hids/credaudit_bridge.py`.

## Possible extensions

- Safari extensions (macOS `.appex` bundles).
- Check OS keychain / Credential Manager entries for weak or reused passwords.
- Rerun `update-blocklist` on a schedule (e.g. a scheduled task) instead of by
  hand.

## License

MIT, see [LICENSE](LICENSE). The optional list downloaded by
`credaudit update-blocklist` is The Privacy Commons Institute's chrome-mal-ids
database, licensed CC BY 4.0 and credited in each finding it produces.
