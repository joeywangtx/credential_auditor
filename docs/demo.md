# Credential Auditor: 10-minute live demo

A run sheet for showing `credaudit` live on a Windows laptop. It covers the
three checks and the benchmark that scores them:

| Part | What it finds | Speed |
|---|---|---|
| Extensions | Chrome/Edge/Brave and Firefox extensions with dangerous permissions, or a known-malicious ID | Instant |
| Secrets | Keys, tokens, passwords and private keys left in plaintext config files | Instant |
| Settings | Browser settings that make credential theft easier | Instant |
| The benchmark | Precision, recall and F1 on 74 labeled cases | Under 1 s |

The demo doesn't scan your real profile. Showing your own keys and
extensions on a projector is exactly the kind of leak this tool is about.
Instead, the setup builds a **fake laptop** in `%TEMP%\ca-demo`: a home
folder with browser profiles and config files copied from the labeled test
data, all with fake secrets. `credaudit` is pointed at it by swapping three
environment variables for the length of one command. Nothing else changes:
it's the same command a user would run.

Every command and output below was run on this laptop. Paths in the output
are shortened to `…\ca-demo\...`; the `fix:` lines under each finding are
left out here to save space, but you'll see them on screen.

## Timeline

| Time | Scene | The point it makes |
|---|---|---|
| 0:00–1:00 | Opening | Forgotten extensions and saved keys cause real breaches. This checks for both, read-only and offline. |
| 1:00–3:30 | 1. Extensions | It reads permission *combinations*, not just single permissions, and checks IDs against a blocklist. |
| 3:30–6:00 | 2. Secrets | Keys in the usual config files are found and shown redacted. One miss and one false alarm, on purpose. |
| 6:00–7:00 | 3. Browser settings | Safe Browsing off, saved passwords on: the settings that help infostealers. |
| 7:00–9:00 | 4. Automation and the benchmark | JSON output and an exit code for CI. 100% recall on 74 labeled cases. |
| 9:00–10:00 | Wrap-up | The measured numbers and the honest limits. |

## Before the audience arrives (about 5 minutes)

You need one **PowerShell** window. Make the font big enough for the back row.

**1. Prepare the window.** Paste this block from the project folder. It works
in both Windows PowerShell 5.1 and PowerShell 7. It builds the fake laptop in
`%TEMP%\ca-demo\home` (the repo and your real profile are untouched) and
defines `Audit`, which runs `credaudit` with the fake laptop as its home
folder and puts your real environment back afterwards:

```powershell
cd C:\Work\Internship\credential_auditor
.venv\Scripts\Activate.ps1

$fx = "$PWD\data\benchmark"
$d  = "$env:TEMP\ca-demo"
$h  = "$d\home"
if (Test-Path $d) { Remove-Item -Recurse -Force $d }
function Copy-Fixture([string]$From, [string]$To) {
    New-Item -ItemType Directory -Force (Split-Path $To) | Out-Null
    Copy-Item -Recurse -Force $From $To
}
$chrome = "$h\AppData\Local\Google\Chrome\User Data\Default"
$ff     = "$h\AppData\Roaming\Mozilla\Firefox\Profiles\p1.default"
foreach ($e in 'combo_session_theft','blocklisted_id','single_high_risk','clean_theme') {
    Get-ChildItem "$fx\extensions\$e\Default\Extensions" | ForEach-Object { Copy-Fixture $_.FullName "$chrome\Extensions\$($_.Name)" }
}
Copy-Fixture "$fx\settings\chromium_insecure\Default\Preferences" "$chrome\Preferences"
Copy-Fixture "$fx\extensions\firefox_mv3_combo\p1.default\extensions" "$ff\extensions"
Copy-Fixture "$fx\settings\firefox_insecure\p1.default\prefs.js" "$ff\prefs.js"
Copy-Fixture "$fx\secrets\aws_credentials"      "$h\.aws\credentials"
Copy-Fixture "$fx\secrets\git_credentials"      "$h\.git-credentials"
Copy-Fixture "$fx\secrets\id_ed25519"           "$h\.ssh\id_ed25519"
Copy-Fixture "$fx\secrets\database.env"         "$h\projects\shop-api\.env"
Copy-Fixture "$fx\secrets\env.example"          "$h\projects\shop-api\.env.example"
Copy-Fixture "$fx\secrets\app_settings.json"    "$h\projects\shop-api\config\app_settings.json"
Copy-Fixture "$fx\secrets\deploy.sh"            "$h\projects\shop-api\deploy.sh"

function Audit {
    $saved = $env:USERPROFILE, $env:LOCALAPPDATA, $env:APPDATA
    $env:USERPROFILE = $h; $env:LOCALAPPDATA = "$h\AppData\Local"; $env:APPDATA = "$h\AppData\Roaming"
    try { python -m credaudit.cli @args }
    finally { $env:USERPROFILE, $env:LOCALAPPDATA, $env:APPDATA = $saved }
}
```

What's on the fake laptop:

| Where | What |
|---|---|
| Chrome profile | 4 extensions: a "session sync" with cookie + network access, one on the blocklist, one that only reads tabs, and a harmless theme. Preferences with Safe Browsing off. |
| Firefox profile | 1 extension (`.xpi`) with site-wide cookie access, and `prefs.js` with phishing protection off |
| Home folder | `.aws\credentials`, `.git-credentials`, an unencrypted `.ssh\id_ed25519` |
| `projects\shop-api` | `.env`, `.env.example`, `config\app_settings.json`, `deploy.sh` |

**2. Check it**, then clear the window (`cls`):

```powershell
Audit | Select-Object -First 4
```

The last line should read
`Findings: 21  (CRITICAL=8 HIGH=3 MEDIUM=6 LOW=4)`.

## The demo

### Opening (0:00–1:00)

Demo notes:
- Two things on a developer's machine are easy to forget: browser extensions
  installed years ago, and keys saved in config files. One extension with
  the wrong permissions can read your session cookies on every site.
  Leaked keys in `.env` and `.aws\credentials` are a common cause of real
  breaches.
- `credaudit` checks both, plus the browser settings that make theft easier.
  It only reads files: no browser APIs, no changes, and no network calls.
- I'm running it on a fake laptop built from my test data, not my own: the
  output would put my real keys on the screen.

### Scene 1: extensions (1:00–3:30)

```powershell
Audit --skip secrets --skip settings
```
```
Findings: 7  (CRITICAL=4 HIGH=1 MEDIUM=2 LOW=0)

--- CRITICAL (4) ---
[extension_permission_combo] Extension 'Session Sync Pro' has a dangerous permission combination
  location: chrome:Default:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
  detail:   Permissions ['cookies', 'webRequest'] together: Combined cookie + network access can exfiltrate session tokens.

[extension_permission_combo] Extension 'Session Sync Pro' has a dangerous permission combination
  location: chrome:Default:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
  detail:   Permissions ['<all_urls>', 'cookies'] together: Site-wide cookie access can silently steal session cookies from any domain.

[extension_blocklisted] Extension 'Telegram Multi-account' matches a known-malicious extension ID
  location: chrome:Default:obifanppcpchlehkjipahhphbcbjekfa
  detail:   'Telegram Multi-account' -- steals active Telegram Web session, transmitted to attacker C2 every 15s (Socket.dev, 2026)

[extension_permission_combo] Extension 'Session Sync' has a dangerous permission combination
  location: firefox:p1.default:sessionsync@example.com
  detail:   Permissions ['<all_urls>', 'cookies'] together: Site-wide cookie access can silently steal session cookies from any domain.

--- HIGH (1) ---
[extension_permission] Extension 'Session Sync Pro' requests 4 high-risk permission(s)
  ...

--- MEDIUM (2) ---
[extension_permission] Extension 'Reading List' requests 1 high-risk permission(s)
  location: chrome:Default:cccccccccccccccccccccccccccccccc
  detail:   'tabs': Can read the URL and title of every open tab.
...
```

Demo notes:
- It reads each extension's `manifest.json` straight from disk, and unzips
  Firefox `.xpi` files. The browser doesn't need to be open.
- **Combinations matter more than single permissions.** Cookies alone or
  network access alone is common. Together, an extension can read your
  session cookies and send them anywhere. That's Critical; one risky
  permission on its own ("Reading List" can see tab titles) is Medium.
- **The blocklist hit is a real extension ID**, removed from the store after
  it was caught stealing Telegram sessions. Each built-in entry cites its
  source. `credaudit update-blocklist` downloads a community list of
  several thousand more removed IDs; it's the only network call the tool
  makes, and only when you run it.
- The fourth Chrome extension, a theme, isn't listed. No permissions, no
  finding.

### Scene 2: secrets (3:30–6:00)

First the usual places dev tools leave credentials, plus a project folder
(`--scan-dir`). High and Critical only, to keep it on one screen:

```powershell
Audit --skip extensions --skip settings --scan-dir "$h\projects\shop-api" --min-severity HIGH
```
```
Findings: 12  (CRITICAL=5 HIGH=7 MEDIUM=0 LOW=0)

--- CRITICAL (5) ---
[plaintext_secret] Possible AWS Access Key ID stored in plaintext
  location: …\ca-demo\home\.aws\credentials
  detail:   Line 3: AKIA…LE (20 chars)

[plaintext_secret] Possible AWS Secret Access Key (assignment) stored in plaintext
  location: …\ca-demo\home\.aws\credentials
  detail:   Line 4: aws_…EY (64 chars)

[plaintext_secret] Possible GitHub Token stored in plaintext
  location: …\ca-demo\home\.git-credentials
  detail:   Line 1: ghp_…ab (40 chars)

[plaintext_secret] Possible Generic private key block stored in plaintext
  location: …\ca-demo\home\.ssh\id_ed25519
  detail:   Line 1: ----…-- (35 chars)

[plaintext_secret] Possible GitHub Token stored in plaintext
  location: …\ca-demo\home\projects\shop-api\deploy.sh
  detail:   Line 2: ghp_…r8 (40 chars)

--- HIGH (7) ---
[plaintext_secret] Possible Connection string with credentials stored in plaintext
  location: …\ca-demo\home\.git-credentials
  detail:   Line 1: http…om (68 chars)
...
[plaintext_secret] Possible Connection string with credentials stored in plaintext
  location: …\ca-demo\home\projects\shop-api\.env
  detail:   Line 2: post…pp (63 chars)
...
[plaintext_secret] Possible Connection string with credentials stored in plaintext
  location: …\ca-demo\home\projects\shop-api\.env.example
  detail:   Line 5: post…ev (45 chars)

[plaintext_secret] Possible Generic API key/token assignment stored in plaintext
  location: …\ca-demo\home\projects\shop-api\config\app_settings.json
  detail:   Line 3: clie…0" (51 chars)

[plaintext_secret] Possible Password-like assignment stored in plaintext
  location: …\ca-demo\home\projects\shop-api\config\app_settings.json
  detail:   Line 6: pass…3" (28 chars)
```

Demo notes:
- **Matches are never printed in full**: first four characters, last two,
  and the length. The report is safe to paste into a ticket.
- The SSH key is flagged because it has no passphrase. The tool decodes the
  key's header to check; a passphrase-protected key isn't flagged.
- Each finding says to move the credential to a secrets manager **and rotate
  it**, because a key that sat in a synced or backed-up file may already
  be out.

Now the two results that aren't right, both on purpose:

```powershell
Get-Content "$h\projects\shop-api\deploy.sh"
```
```
#!/bin/bash
export GITHUB_TOKEN=ghp_A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8
aws s3 sync ./dist s3://prod-assets --acl public-read
curl -H "Authorization: Bearer sk_live_51Hxxk2eZvKYlo2C0AbCdEfGhIjKl" https://api.stripe.com/v1/charges
echo done
```

Demo notes:
- **A miss:** line 4 has a live Stripe key, and it isn't in the report. There's
  no Stripe pattern yet. It's listed as a known gap in the benchmark, along
  with two others, rather than left for someone else to find.
- **A false alarm:** `.env.example` line 5 is `user:password@localhost`, a
  placeholder. Template files are the tool's two false positives in the
  benchmark, and both are written up.

### Scene 3: browser settings (6:00–7:00)

```powershell
Audit --skip extensions --skip secrets
```
```
Findings: 8  (CRITICAL=0 HIGH=0 MEDIUM=4 LOW=4)

--- MEDIUM (4) ---
[risky_setting] Built-in password manager is enabled
  location: chrome:Default:Preferences
[risky_setting] Safe Browsing / phishing protection is disabled
  location: chrome:Default:Preferences
[risky_setting] Firefox saved logins are enabled
  location: firefox:p1.default:prefs.js
[risky_setting] Firefox phishing/malware protection is disabled
  location: firefox:p1.default:prefs.js

--- LOW (4) ---
[risky_setting] Credit card autofill is enabled
[risky_setting] Password breach/leak detection is disabled
[risky_setting] Geolocation is allowed by default for all sites
[risky_setting] Firefox breach alerts are disabled
```

(Shortened here: each finding also has a `detail:` and `fix:` line.)

Demo notes: these come from Chrome's `Preferences` file and Firefox's
`prefs.js`. Saved browser passwords decrypt for any program running as
you, which is exactly what infostealer malware relies on. The tool only
reads these settings; it never changes one.

### Scene 4: automation and the benchmark (7:00–9:00)

For CI or a scheduled task: JSON, filtered to the worst findings, and an exit
code:

```powershell
Audit --json --min-severity CRITICAL --out "$d\report.json"; "exit code: $LASTEXITCODE"
```
```
Report written to …\ca-demo\report.json
exit code: 1
```

Demo notes: exit code 1 means at least one High or Critical finding, so a
pipeline or a scheduled task can fail on it. My host intrusion detector
project calls `credaudit --json` this same way and folds the findings into
its own risk scores.

The benchmark: every check scored against hand-labeled test files, the same
files the fake laptop was built from:

```powershell
python scripts\run_benchmark.py
```
```
Credential Auditor -- detection benchmark
==================================================================
category     cases   TP   FP   FN   TN  precision   recall     F1
------------------------------------------------------------------
secrets         57   20    2    0   35      0.909    1.000  0.952
extensions      10    7    0    0    3      1.000    1.000  1.000
settings         7    5    0    0    2      1.000    1.000  1.000
------------------------------------------------------------------
overall         74   32    2    0   40      0.941    1.000  0.970

secrets - mis-flagged (false positives):
  - secrets/env.example:5 -> Connection string with credentials [tracked]  (user:password@localhost in a committed .env.example)
  - secrets/config.template.yml:3 -> Connection string with credentials [tracked]  (${DB_USER}:${DB_PASS}@ templated DSN)

known gaps (formats not yet covered; not scored):
  - secrets/gaps/stripe.env:2 [not detected] Stripe sk_live_ secret key - ...
  - secrets/gaps/redis_passwordonly.env:1 [not detected] redis://:password@host - ...
  - secrets/gaps/high_entropy.txt:1 [not detected] high-entropy token with no nearby key name - ...
...
OK: no untracked false positives, no false negatives
```

Demo notes:
- Recall is 100%: no labeled case was missed. 37 of the secrets cases are
  lines that must *not* be flagged, and they're deliberately tricky: empty
  passwords, `${VAR}` placeholders, `CHANGEME`. 35 of them pass.
- The false alarm and the Stripe miss from scene 2 are both here, labeled.
- CI fails if recall drops or if a new, untracked false positive appears.

### Wrap-up (9:00–10:00)

Demo notes:
- 74 labeled cases: precision 0.94, recall 1.00, F1 0.97. 45 tests, CI on
  Linux, macOS and Windows.
- It never touches the network during a scan and never changes anything.
  You can run it on a machine you don't fully trust.
- The limits: secrets are found by patterns, so a format without a pattern
  (Stripe) or a random token with no key name next to it is missed. It sees
  that saved browser passwords are turned on, but not whether they're weak
  or reused. No Safari yet.

## If something goes wrong

| Symptom | Cause | What to do |
|---|---|---|
| The report shows your real extensions or files | `Audit` wasn't used, or the setup block didn't run in this window | Run the setup block again and use `Audit`, not `credaudit`. |
| `Audit` shows `No module named credaudit` | The venv isn't active in this window | `cd C:\Work\Internship\credential_auditor; .venv\Scripts\Activate.ps1` |
| The setup check doesn't show 21 findings | A copy failed, often because the window wasn't in the project folder | Check `$fx` points at `data\benchmark`, then rerun the setup block. It starts from an empty folder each time. |
| Someone asks to see `update-blocklist` | It needs the network, and with `Audit` it saves the list inside the fake home | `Audit update-blocklist` works (one download, several thousand IDs) and leaves your real cache alone. Skip it if the venue's network is unreliable. |
| `scripts\run_benchmark.py` isn't found | The window isn't in the project folder | `cd C:\Work\Internship\credential_auditor` |

## Afterwards

The fake laptop and the JSON report are in `%TEMP%\ca-demo`. The host
intrusion detector's demo uses the same folder, so keep it if you're
showing that next; otherwise delete it:

```powershell
Remove-Item -Recurse -Force "$env:TEMP\ca-demo"
```
