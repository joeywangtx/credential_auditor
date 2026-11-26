# Architecture Review: Credential Auditor

*For people reading, extending or reviewing the code. It covers the design
decisions and the order I built things in. For what it does and how to
run it, see [README.md](README.md).*

---

## 1. Design goals, in priority order

1. **Read-only and offline by default.** The tool inspects a machine; it must
   never modify browser state, and a plain `credaudit` run must make zero
   network calls. The one network path (`update-blocklist`) is a separate
   subcommand a user has to type.
2. **Generalize, don't just blocklist.** A fixed list of bad extension IDs ages
   out immediately. The permission-based checks must catch an *unknown*
   over-permissioned extension. The ID blocklist is a secondary signal.
3. **Never print a secret in full.** Matched credential values are redacted at
   the point of detection, before they enter a `Finding`.
4. **One finding format, sorted by severity.** Every check (extensions,
   secrets, settings) returns the same `Finding` dataclass, so reporting,
   filtering and the exit code each have one code path.
5. **No runtime dependencies.** `pyproject.toml` has `dependencies = []`. It
   uses only the standard library (`json`, `re`, `zipfile`, `urllib`,
   `pathlib`, `platform`), so it installs easily on a locked-down machine and
   the whole thing is small enough to read through.

---

## 2. Module map and data flow

```
                       cli.py
        (argparse; defaults to the `scan` subcommand)
                          │
        ┌─────────────────┼──────────────────────────┐
        ▼                 ▼                          ▼
  browsers.py        secrets_scan.py            (feed.py, only via
  find_all_profiles()  scan_local_configs()      `update-blocklist`)
        │                 │                          │
        ▼                 │                          ▼
  extensions.py           │                    ~/.cache/credaudit/
  scan_extensions()       │                     blocklist_feed.json
        │                 │                          │
        ▼                 │                          │
  blocklist.py ◄──────────┼──────────────────────────┘
  load_blocklist()        │   (built-in dict + cached feed + --blocklist file)
        │                 │
  settings.py             │
  scan_settings()         │
        │                 │
        └────────┬────────┘
                 ▼
          list[Finding]   (findings.py: dataclass + Severity enum)
                 ▼
        severity filter (--min-severity)
                 ▼
          report.py  →  to_console() / to_json()
                 ▼
        exit code 1 if any HIGH/CRITICAL else 0
```

`findings.py` depends on nothing. `browsers.py` depends on nothing. Everything
else depends on those two and, where needed, on `blocklist.py`/`feed.py`.
No scanner imports another scanner.

---

## 3. `Finding` and `Severity` ([`credaudit/findings.py`](credaudit/findings.py))

```python
class Severity(str, Enum):
    LOW / MEDIUM / HIGH / CRITICAL
    @property
    def rank(self) -> int: ...   # 0..3, the single source of truth for ordering

@dataclass
class Finding:
    category: str          # machine slug: "extension_permission", "plaintext_secret", ...
    severity: Severity
    title: str             # human summary
    detail: str            # specifics (redacted where needed)
    location: str          # "chrome:Default:<ext_id>" or an absolute file path
    recommendation: str    # what to do about it
    metadata: dict         # structured extras for JSON consumers
```

Decisions:

- **`Severity` subclasses `str`** so `json.dumps` needs no custom encoder and
  `Severity["HIGH"]` works for the `--min-severity` argument.
- **`rank` is a property, not stored.** Sorting (`report.py`), filtering
  (`cli.py`), and the exit-code check all call `.rank`. One definition.
- **`location` is a convention, not a type.** Extensions use
  `browser:profile:ext_id`; secrets and settings use a path. The report prints
  it verbatim; nothing parses it back, so the loose format is fine.
- **`metadata` exists for the JSON path.** The console report ignores it; a SIEM
  or the `hids` bridge can read `extension_id`, `permissions`, `line`, etc.

---

## 4. Browser discovery ([`credaudit/browsers.py`](credaudit/browsers.py))

`BrowserProfile(browser, profile_name, profile_dir, extensions_dir)`.

The job is: find Chrome/Edge/Brave/Firefox profile directories on
Windows/macOS/Linux **without the browser running and without any browser API**.

- `_chromium_roots()` returns per-OS `(name, user_data_dir)` pairs, filtered to
  those that actually exist. The three Chromium browsers share a directory
  layout, so one function handles all three by path.
- Chromium profiles are `Default` and `Profile N` subdirectories; each has an
  `Extensions/` folder (may be absent → `extensions_dir=None`).
- Firefox is separate (`_firefox_root` / `find_firefox_profiles`) because its
  layout and extension packaging differ entirely.
- `extensions_dir` is set to `None` rather than a non-existent path so callers
  do one `is None` check instead of `try`-ing an `iterdir()`.

Everything downstream takes `list[BrowserProfile]`, which also makes testing
easy: tests build synthetic profile trees in `tmp_path` and never touch real browser
data.

---

## 5. Extension scanning ([`credaudit/extensions.py`](credaudit/extensions.py))

Up to four independent checks per extension, each producing its own `Finding`:
blocklist match, high-risk permissions, dangerous combinations, and (Chromium
only) Manifest V2.

### 5.1 Manifest loading (the tricky part)

- **Version directory selection** (`_version_sort_key`): Chromium stores
  `Extensions/<id>/<version>_<n>/`. A string sort puts `9.0_0` above `10.0_0`,
  so the key parses the dotted version to an int tuple, with a
  `(1, ...)` vs `(0, name)` prefix so any parseable version beats an
  unparseable directory name. The scanner walks candidates newest-first and
  takes the first that has a readable `manifest.json`.
- **`utf-8-sig`** everywhere, because Chrome ships manifests with a BOM.
- **`__MSG_name__` i18n placeholders** (`_resolve_i18n_message`): an extension's
  display name is often a locale key. Resolve it against `_locales/`, trying
  `default_locale`, then `en`/`en_US`, then any present locale, matching keys
  case-insensitively (as Chrome does). Falls back to `id (raw placeholder)`.
  Firefox `.xpi` files skip this step and show the ID instead. The strings are
  inside the zip, and a display name didn't seem worth the extra code.

### 5.2 The permission model

Two data structures drive it:

```python
HIGH_RISK_PERMISSIONS = { "<all_urls>": "...", "cookies": "...", "webRequest": "...", ... }
DANGEROUS_COMBOS = [ ({"cookies", "webRequest"}, "can exfiltrate session tokens"), ... ]
```

- A single high-risk permission → `Finding`. Severity is **`HIGH` if ≥ 3**
  flagged permissions, else `MEDIUM`, as a rough measure of how much the
  extension asks for.
- A `DANGEROUS_COMBOS` set that is a subset of the extension's permissions →
  always **`CRITICAL`**. The combos are pairs that are each individually
  plausible but together enable a specific attack (read cookies + observe
  network = lift session tokens).
- `permissions` and `host_permissions` are unioned before checking, for both
  browsers, because MV3 (Chromium and Firefox) split host access into its own key.
- **Content-script `matches`** count toward the high-risk-permission finding (a
  script injected into `<all_urls>` reads every page) but **not** toward
  `DANGEROUS_COMBOS`: content scripts grant page access, not the host scope the
  `cookies`/`webRequest` APIs need, so counting them would manufacture
  `CRITICAL` combos.
- **`optional_permissions` / `optional_host_permissions` are ignored.** They are
  only granted if the user approves a runtime prompt, and the manifest can't
  say whether they did.
- Manifest V2 → a `LOW` finding, Chromium only (persistent background pages,
  looser CSP; being phased out). Firefox has no announced MV2 end-of-life.

Manifest *loading* differs per browser (dir tree vs. zip, `_locales` resolution
vs. not), but once a manifest dict is in hand both paths call the same
`_permission_findings()` and `_blocklist_finding()`. They used to be duplicated
on the theory that the inputs differed; in practice the copy drifted (the
Firefox copy ignored `host_permissions`, so an MV3 `.xpi` with `cookies` +
`<all_urls>` came out `MEDIUM` instead of `CRITICAL`), so they now share one
implementation.

For `.xpi` files the manifest must be at the archive root: a bundled
`lib/.../manifest.json` is not the extension's manifest.

### 5.3 Blocklist check

`ext_id in blocklist` → `CRITICAL`. The blocklist is built by
`load_blocklist()` (next section).

---

## 6. The blocklist, in three layers ([`blocklist.py`](credaudit/blocklist.py) + [`feed.py`](credaudit/feed.py))

```
load_blocklist(extra_path) =
    BUILTIN_BLOCKLIST                     # ~10 hand-picked, each cited to a named report
    |> .update(load_cached_feed())       # thousands, from a community list, only if downloaded
    |> .update(user --blocklist file)    # optional per-run override
```

Each layer can override IDs from the previous one. All three merge into one
`dict[ext_id, reason_string]`.

Design decisions:

- **The built-in list is tiny and individually sourced.** Every entry's comment
  cites a specific security-research report (Socket.dev's 108-extension C2
  cluster, The Hacker News' "Phantom Shuttle"). It's there to show the check
  works with real IDs, not to cover everything.
- **Wider coverage is something you choose.** `credaudit update-blocklist`
  downloads The Privacy Commons Institute's `chrome-mal-ids` list (CC BY 4.0)
  once and saves it to `~/.cache/credaudit/blocklist_feed.json`. Every later
  scan reads that saved copy **offline** and adds it in. A scan never
  downloads anything.
- **`_describe_feed_entry` tolerates schema drift.** The feed's per-entry shape
  has changed over time; the parser accepts several spellings of the threat
  field (`threat_types`/`threat_type`/`category`, list or string) and falls back
  to `notes`, then to a bare "removed from the store" label.
- **Attribution is carried into the finding.** Feed-sourced reasons end with the
  CC BY 4.0 attribution string, so the license travels with the data.
- `feed.py` is the *only* module that imports `urllib.request`, and the one call
  site is marked `# noqa: S310` to document that the lint suppression is a
  deliberate opt-in fetch.

---

## 7. Secret scanning ([`credaudit/secrets_scan.py`](credaudit/secrets_scan.py))

### 7.1 What gets scanned

- A fixed list of `CANDIDATE_RELATIVE_PATHS` under `$HOME`: `.aws/credentials`,
  `.npmrc`, `.netrc`, `.git-credentials`, `.docker/config.json`, `~/.ssh/id_*`,
  the gcloud application-default-credentials JSON, `.env`, shell histories,
  VS Code / Postman settings, etc. These are the files that empirically hold
  plaintext secrets. (gcloud's `credentials.db` is SQLite, which the binary
  skip would drop, so the plaintext ADC JSON is listed instead.)
- Optionally, `--scan-dir` roots walked with `os.walk`, pruning
  `.git`/`node_modules`/`__pycache__`/`.venv`/`venv`. A file is scanned if it is
  `.env*`, has a config-style suffix (`SCAN_DIR_SUFFIXES`: `.ini`, `.cfg`,
  `.conf`, `.json`, `.yml`, `.yaml`, `.toml`, `.properties`, `.sh`, `.pem`,
  `.key`), or is a known credential filename (`SCAN_DIR_FILENAMES`: `.npmrc`,
  `.netrc`, `.pgpass`, `credentials`, `id_rsa`, `id_ed25519`, ...). Prose
  (`.md`, `.txt`) is deliberately not walked.

### 7.2 Guards that keep it fast and quiet

- `SKIP_EXTENSIONS`: binary and asset file types are skipped.
- `MAX_FILE_SIZE = 5 MB`: anything larger is skipped (so it doesn't scan a big
  bundled `.json` data file).
- `read_text(errors="ignore")`: a bad byte never crashes the scan.
- Per-file dedupe on `(pattern_name, lineno)` so one line matching a pattern
  twice yields one finding.

### 7.3 The patterns

`PATTERNS` is a `list[SecretPattern(name, regex, severity)]`. Specific,
high-confidence formats first (`AKIA…`, `ghp_…`, Slack `xox…`, Google `AIza…`,
PEM headers, JWT), then the generic assignment patterns
(`password = ...`, `api_key: ...`, `scheme://user:pass@host`). The generic
assignment patterns allow an optional closing quote after the key name, so
JSON-style `"api_key": "..."` matches as well as INI/YAML/`.env` forms. They
also carry inline negative lookaheads for template/placeholder markers
(`{{`, `$`, `%`, `CHANGEME`, `xxxx`, `<`), so `password = ${DB_PASS}` and the
shell form `PGPASSWORD=$DB_PASS` don't fire.

**Encrypted private keys are skipped.** A PEM header match only counts if the
key is unencrypted: `_private_key_is_encrypted` checks for the
`Proc-Type: 4,ENCRYPTED` / `BEGIN ENCRYPTED PRIVATE KEY` markers and, for the
OpenSSH format, decodes the body and reads the length-prefixed cipher name after
the `openssh-key-v1\0` magic (`none` = unencrypted). Anything it can't parse is
treated as unencrypted and still flagged.

### 7.4 Redaction ([`_redact`](credaudit/secrets_scan.py))

Runs *before* the value is put in a `Finding`:
`value[:4] + "…" + value[-2:] + " (N chars)"`, or all-asterisks if ≤ 8 chars.
The full secret never enters the object graph, so it can't leak via `--json` or
a stack trace.

---

## 8. Settings scanning ([`credaudit/settings.py`](credaudit/settings.py))

- **Chromium:** `_get(prefs, "a.b.c", default)` walks the `Preferences` JSON by
  dotted path. Each check compares against the *secure* expected value and only
  flags the insecure state: password manager on, Safe Browsing off, leak
  detection off, credit-card autofill on, geolocation defaulted to allow.
- **Firefox:** `prefs.js` isn't JSON; it's `user_pref("key", value);` lines.
  A single regex (`_FIREFOX_BOOL_RE`) pulls the boolean prefs into a dict, then
  the same style of check applies (saved logins on, breach alerts off, Safe
  Browsing off). Whether a Primary Password is set lives in `key4.db`, not
  `prefs.js`, so the saved-logins finding can only recommend setting one.
- The default in each `_get`/`.get` call encodes the browser's own default, so a
  pref that simply isn't present is treated correctly. This matters most for
  Firefox, whose `prefs.js` omits every pref left at its default: an untouched
  profile has no `signon.rememberSignons` line at all, and saved logins are on
  by default.

---

## 9. Reporting and exit code ([`credaudit/report.py`](credaudit/report.py), [`cli.py`](credaudit/cli.py))

- `_SEVERITY_ORDER = sorted(Severity, key=lambda s: -s.rank)` is built from
  `rank`, so adding a severity level doesn't need a second edit.
- `to_json` emits `{generated_at, summary, findings[]}` with a UTC timestamp;
  `to_console` groups by severity, highest first.
- **Exit code**: `1` if any finding at or above `HIGH` survives the
  `--min-severity` filter, else `0`. This is the CI / scheduled-check contract,
  and it's computed *after* filtering so `--min-severity CRITICAL` narrows both
  the report and the failure condition consistently.
- **`cli.main` injects a default subcommand:** if `argv[0]` isn't a known
  command, it prepends `scan`, so `credaudit --skip extensions` keeps working
  alongside `credaudit scan --skip extensions`.

---

## 10. Testing strategy

`pytest`, stdlib only, CI on Linux/macOS/Windows × Python 3.10, 3.12, and 3.13.

| File | Approach |
|---|---|
| `test_extensions.py` | synthetic `Extensions/<id>/<ver>/manifest.json` trees and Firefox `.xpi` zips in `tmp_path`; asserts permission/combo/blocklist/MV2 findings, MV3 `host_permissions` on Firefox, content scripts, ignored optional permissions, root-only `.xpi` manifests, and version-dir selection |
| `test_secrets_scan.py` | temp files with planted fake secrets; asserts detection (incl. JSON-quoted keys), redaction (full value absent from output), binary skips, placeholder/`$VAR` negatives, encrypted-vs-unencrypted private keys, and `--scan-dir` file selection |
| `test_settings.py` | synthetic `Preferences` JSON and `prefs.js`; asserts insecure toggles flag, secure ones don't, and an untouched Firefox profile is judged by Firefox's defaults |
| `test_feed.py` | feed parsing / cache round-trip / rejecting a malformed response without clobbering the cache, and `update-blocklist` exiting 2 with a message (not a traceback) on fetch, parse or write errors; `urllib` mocked, no network |
| `test_benchmark.py` | gates on the labeled benchmark (next section) |

Every test works the same way: build a fake home/profile folder, point the
scanner at it, and check the `Finding`s. Nothing reads a real browser profile
or config on the test machine.

### 10.1 Detection benchmark ([`credaudit/benchmark.py`](credaudit/benchmark.py), [`data/benchmark/`](data/benchmark/))

The unit tests prove each check *can* fire; the benchmark measures how well the
detectors do on a fixed, realistic corpus. `data/benchmark/labels.json` is
ground truth; `credaudit/benchmark.py` runs the scanners against the fixtures
and scores per category.

- **Secrets are scored per line.** Positives are planted fake-but-real-format
  secrets in realistic files; negatives are placeholder/template/prose lines
  and high-entropy non-secrets. A finding on any unlabeled line also counts as
  a false positive, so the corpus can't hide one. Each positive's expected
  `pattern` and `severity` are checked too; a mismatch is a note that fails CI.
- **File selection isn't scored.** Secrets fixtures are fed to `_scan_file`
  directly, so the benchmark measures patterns, not which files a real scan
  reaches. `scan_dir_coverage()` lists the positive-bearing fixtures that
  `--scan-dir` wouldn't pick up by name, so that dependency is visible rather
  than hidden in a 100% recall number.
- **`known_false_positive`** in `labels.json` marks a negative the current
  regexes are expected to mis-flag (a `user:password@localhost` DSN in a
  committed `.env.example`, and a templated `${...}:${...}@host` DSN). It still
  counts against reported precision, but `Score.untracked_fp` excludes it so
  the CI gate is "no *new* false positive" rather than "perfect".
- **`known_gaps`** are formats with no pattern yet (Stripe `sk_live_`,
  password-only `redis://` URLs, keyless high-entropy blobs). Reported, not
  scored - and `report_gaps` flags any that start being detected so they get
  promoted to positives.
- **Extensions/settings are scored per case** (detect / don't), with a
  secondary check that the finding's category and severity match the label.
- The extension pass runs with `use_cached_feed=False` so a feed cached on the
  runner (`credaudit update-blocklist`) can't change the score.

`scripts/run_benchmark.py` prints the scorecard (and `--markdown` regenerates
`docs/benchmark.md`); `tests/test_benchmark.py` turns the floors into CI
assertions.

---

## 11. Extension points

- **New secret format:** append a `SecretPattern` to `PATTERNS`.
- **New config location:** add to `CANDIDATE_RELATIVE_PATHS`.
- **New risky setting:** add one `_get`/`values.get` check in `settings.py`.
- **New high-risk permission or combo:** add to `HIGH_RISK_PERMISSIONS` /
  `DANGEROUS_COMBOS`.
- **Safari support:** a new `browsers.py` discovery function + an
  `extensions.py` path for `.appex` bundles. The `Finding` format stays the
  same.
- **Consumers:** anything that wants structured output reads `--json`; that's
  how `host_intrusion_detector`'s `hids audit-credentials` integrates
  (subprocess + parse `findings[]`, see `hids/credaudit_bridge.py`).

---

## 12. Known limitations

- Regex secret detection has no entropy check. A random-looking 40-char value
  not assigned to a known-key name is missed, and a long non-secret assigned to
  `api_key` is a false positive.
- The permission model is heuristic; a legitimately broad extension (a real
  password manager) will flag as `HIGH`. The recommendation text says "review,"
  not "remove," for that reason.
- `update-blocklist` only runs when you run it. There's no expiry or auto-update.
- The Firefox saved-logins check can't tell whether a Primary Password is set
  (that lives in `key4.db`), so it flags saved logins whenever they're on.
- Chromium `Preferences` can be locked while the browser is open on some
  platforms; the scanner reads what it can and moves on.
