# Credential Auditor

A local, read-only browser/credential hygiene auditor. It scans **your own machine**
for three classes of credential-related risk and produces a severity-ranked report:

1. **Over-permissioned browser extensions** - parses installed Chrome/Edge/Brave and
   Firefox extension manifests directly (no browser APIs or network calls) and flags
   permissions, site access (including content scripts injected into every page), or
   permission *combinations* that are commonly abused to steal session cookies,
   clipboard secrets, or browsing history (e.g. `cookies` + `webRequest`).
   Extension IDs are also checked against a built-in blocklist of extension IDs from
   real, cited security research reports on malicious/removed extensions
   (`credaudit/blocklist.py`, sources linked in the module docstring). For much broader
   coverage, `credaudit update-blocklist` fetches and caches
   [The Privacy Commons Institute's chrome-mal-ids feed](https://github.com/The-Privacy-Commons-Institute/chrome-mal-ids)
   (CC BY 4.0), an actively maintained, community-curated database of several thousand
   removed extension IDs -- see [Extension blocklist](#extension-blocklist) below. A
   custom `--blocklist` JSON file can also be supplied.
2. **Plaintext credentials in local config files** - walks common dev-tool config
   locations (`.aws/credentials`, `.npmrc`, `.netrc`, `.git-credentials`,
   `.docker/config.json`, `~/.ssh/id_*`, `.env` files, etc.) and pattern-matches for
   AWS/GitHub/Slack/Google keys, unencrypted private keys (passphrase-protected ones are
   skipped), JWTs, and generic password/token assignments, including JSON-style
   `"api_key": "..."` keys. Matched values are **redacted** in the report
   (`abcd…ef (32 chars)`), never printed in full.
3. **Risky browser settings** - reads Chromium's `Preferences` JSON and Firefox's
   `prefs.js` to flag things like Safe Browsing being disabled, the browser's built-in
   password manager or saved logins being on, and breach-alert detection being turned
   off.

New to these terms? See the [Glossary](#glossary).

## Why this project

Browser extensions and locally saved dev credentials are a real, underrated attack
surface - a single over-permissioned extension can silently exfiltrate session
cookies from every site you visit, and secrets accidentally left in `.env` or
`.aws/credentials` are a common source of real-world breaches. This tool automates
the kind of manual audit a security-conscious engineer would otherwise do by hand.

**Everything here is read-only and, by default, fully offline.** The tool never
modifies browser state and only reads files already present on the local disk. The
one exception is `credaudit update-blocklist`, an explicit, opt-in command that
downloads a public extension-ID feed (see [Extension blocklist](#extension-blocklist));
a normal `credaudit` scan makes no network calls.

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

Exit code is `1` if any `HIGH` or `CRITICAL` finding is present, `0` otherwise - handy
for CI or a scheduled check.

## Extension blocklist

`credaudit/blocklist.py` ships with a small, individually-cited built-in list (see
the module docstring for sources). That's enough to demonstrate the mechanism, but
real-world coverage needs more than ~10 hand-picked IDs. Run:

```bash
credaudit update-blocklist
```

to fetch [The Privacy Commons Institute's chrome-mal-ids feed](https://github.com/The-Privacy-Commons-Institute/chrome-mal-ids)
(CC BY 4.0) - an actively maintained, community-curated database of several thousand
extension IDs removed from the Chrome/Edge stores for malware, spyware, adware,
search hijacking, and similar violations - and cache it to
`~/.cache/credaudit/blocklist_feed.json`. Every subsequent `credaudit` scan
transparently merges the cached feed into the blocklist check; no further network
access happens unless `update-blocklist` is run again. A `--blocklist <file>` JSON
file, if supplied, is layered on top of both.

## Design notes

- `credaudit/browsers.py` locates installed Chrome/Edge/Brave/Firefox profiles across
  Windows/macOS/Linux without depending on the browsers being open.
- `credaudit/extensions.py` reads each extension's `manifest.json` (Chromium) or
  unpacks Firefox `.xpi` archives, checking `permissions`/`host_permissions` and
  content-script matches against a curated high-risk list plus a small set of
  dangerous *combinations*. Both browsers share one permission-check function.
- `credaudit/blocklist.py` / `credaudit/feed.py` check extension IDs against a small
  cited built-in list plus an optionally cached external feed (see
  [Extension blocklist](#extension-blocklist)).
- `credaudit/secrets_scan.py` scans known credential-file locations and, optionally,
  arbitrary directories (`--scan-dir`, which picks up `.env*`, config-format files,
  shell scripts, and known credential filenames like `.npmrc` and `id_ed25519`) with
  regexes for common secret formats. It skips binary files and caps file size to stay
  fast and avoid false positives on assets.
- `credaudit/settings.py` inspects browser preference files for security-related
  toggles.
- `credaudit/report.py` renders findings sorted by severity, either as a console
  report or JSON.

## Tests

```bash
pip install -e ".[dev]"
pytest
```

45 tests across extensions, feed, secrets-scan, settings, and the detection
benchmark. Tests use temporary, synthetic profile/manifest/config fixtures - they never touch
your real browser data. CI (`.github/workflows/ci.yml`) runs the suite on Linux,
macOS, and Windows against Python 3.10, 3.12, and 3.13.

## Detection benchmark

`data/benchmark/` is a hand-labeled corpus - realistic credential/config files
with planted fake-but-real-format secrets and hard negatives (placeholders,
templated DSNs, shell variables, an encrypted SSH key, git SHAs), synthetic
Chromium extension manifests and Firefox `.xpi` archives (permission combos,
content scripts, Manifest V2, a blocklisted ID), and browser preference files
(each insecure toggle, a secure twin, and an untouched Firefox profile).
`python scripts/run_benchmark.py` scores the scanners against it and prints a
confusion matrix:

```
category     cases   TP   FP   FN   TN  precision   recall     F1
secrets         57   20    2    0   35      0.909    1.000  0.952
extensions      10    7    0    0    3      1.000    1.000  1.000
settings         7    5    0    0    2      1.000    1.000  1.000
overall         74   32    2    0   40      0.941    1.000  0.970
```

Full write-up, including the two tracked false positives and the known
uncovered formats, is in [docs/benchmark.md](docs/benchmark.md) (regenerate
with `--markdown`). Secrets are scored by scanning each fixture directly, so the
numbers measure the patterns, not which files a real scan picks up; the
write-up lists the fixtures that rely on a known path. `tests/test_benchmark.py`
gates CI on recall (nothing missed), untracked precision (no new false
positive), and each secret matching its expected pattern.

## Integration with host_intrusion_detector

The companion [`host_intrusion_detector`](https://github.com/joeywangtx/host_intrusion_detector) project can run
this tool as a periodic check: `hids audit-credentials` shells out to `credaudit --json`
(after `pip install -e .` here puts it on PATH) and reports findings in HIDS's own
risk-score format, so a single command covers both process-level and
credential-hygiene attack surfaces. See `hids/credaudit_bridge.py`.

## Possible extensions

- Add Safari extension support (macOS `.appex` bundles).
- Check OS keychain / Credential Manager entries for weak or reused secrets.
- Periodically re-run `update-blocklist` (e.g. via a scheduled task) instead of
  requiring a manual refresh.

## License

MIT - see [LICENSE](LICENSE). The optional external feed fetched by
`credaudit update-blocklist` is The Privacy Commons Institute's chrome-mal-ids
database, licensed CC BY 4.0 and attributed in each finding it produces.
