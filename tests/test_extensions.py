import json
import zipfile
from pathlib import Path
from unittest.mock import patch

import pytest

from credaudit.browsers import BrowserProfile
from credaudit.extensions import scan_extensions


@pytest.fixture(autouse=True)
def _no_cached_feed():
    """Tests must not depend on whatever feed cache happens to exist on the
    machine running them -- isolate against the built-in list only."""
    with patch("credaudit.blocklist.load_cached_feed", return_value={}):
        yield


def _make_chromium_profile(tmp_path: Path, manifest: dict, ext_id: str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"):
    """Helper: a fake Chrome profile with one installed extension, laid out like
    `Extensions/<id>/<version>/manifest.json` on disk."""
    profile_dir = tmp_path / "Default"
    ext_version_dir = profile_dir / "Extensions" / ext_id / "1.0_0"
    ext_version_dir.mkdir(parents=True)
    (ext_version_dir / "manifest.json").write_text(json.dumps(manifest))
    return BrowserProfile(
        browser="chrome",
        profile_name="Default",
        profile_dir=profile_dir,
        extensions_dir=profile_dir / "Extensions",
    )


def test_flags_high_risk_permissions(tmp_path):
    """cookies + webRequest + all-URL host access is flagged, and the dangerous
    combination is raised separately as CRITICAL."""
    manifest = {
        "name": "Suspicious Extension",
        "manifest_version": 3,
        "permissions": ["cookies", "webRequest", "tabs"],
        "host_permissions": ["<all_urls>"],
    }
    profile = _make_chromium_profile(tmp_path, manifest)

    findings = scan_extensions([profile])

    categories = {f.category for f in findings}
    assert "extension_permission" in categories
    assert "extension_permission_combo" in categories
    assert any(f.severity.value == "CRITICAL" for f in findings)


def test_benign_extension_produces_no_permission_findings(tmp_path):
    """An extension asking only for `storage` raises no permission finding."""
    manifest = {
        "name": "Simple Note Taker",
        "manifest_version": 3,
        "permissions": ["storage"],
    }
    profile = _make_chromium_profile(tmp_path, manifest)

    findings = scan_extensions([profile])

    assert not any(f.category == "extension_permission" for f in findings)


def test_manifest_v2_flagged_as_low_severity(tmp_path):
    """Deprecated Manifest V2 is reported once, as LOW: outdated, not malicious."""
    manifest = {"name": "Old Extension", "manifest_version": 2, "permissions": ["storage"]}
    profile = _make_chromium_profile(tmp_path, manifest)

    findings = scan_extensions([profile])

    mv2_findings = [f for f in findings if f.category == "extension_manifest_version"]
    assert len(mv2_findings) == 1
    assert mv2_findings[0].severity.value == "LOW"


def test_flags_blocklisted_extension_id(tmp_path):
    """A known-malicious ID from the built-in blocklist is CRITICAL, even with a harmless
    name and permissions."""
    blocklisted_id = "obifanppcpchlehkjipahhphbcbjekfa"
    manifest = {"name": "Innocuous Name", "manifest_version": 3, "permissions": ["storage"]}
    profile = _make_chromium_profile(tmp_path, manifest, ext_id=blocklisted_id)

    findings = scan_extensions([profile])

    blocklist_findings = [f for f in findings if f.category == "extension_blocklisted"]
    assert len(blocklist_findings) == 1
    assert blocklist_findings[0].severity.value == "CRITICAL"


def test_custom_blocklist_file(tmp_path):
    """A user-supplied blocklist file is honored, and its reason text ends up in the finding."""
    custom_id = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
    manifest = {"name": "Custom Flagged", "manifest_version": 3, "permissions": ["storage"]}
    profile = _make_chromium_profile(tmp_path, manifest, ext_id=custom_id)

    blocklist_file = tmp_path / "blocklist.json"
    blocklist_file.write_text(json.dumps([{"id": custom_id, "reason": "flagged internally"}]))

    findings = scan_extensions([profile], blocklist_path=blocklist_file)

    blocklist_findings = [f for f in findings if f.category == "extension_blocklisted"]
    assert len(blocklist_findings) == 1
    assert blocklist_findings[0].detail == "flagged internally"


def test_resolves_msg_placeholder_name_from_locales(tmp_path):
    """`__MSG_appName__` names are looked up in _locales, so findings show the real name."""
    manifest = {
        "name": "__MSG_appName__",
        "default_locale": "en",
        "manifest_version": 3,
        "permissions": ["cookies", "webRequest", "tabs"],
    }
    profile = _make_chromium_profile(tmp_path, manifest)
    version_dir = profile.profile_dir / "Extensions" / "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" / "1.0_0"
    locale_dir = version_dir / "_locales" / "en"
    locale_dir.mkdir(parents=True)
    (locale_dir / "messages.json").write_text(json.dumps({"appName": {"message": "Real Name"}}))

    findings = scan_extensions([profile])

    assert findings
    assert all("Real Name" in f.title for f in findings if f.category == "extension_permission")
    assert not any("__MSG_" in f.title for f in findings)


def test_picks_highest_version_dir(tmp_path):
    """With several version folders, the newest is scanned, compared numerically
    (10.0 > 9.0) rather than as text."""
    ext_id = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
    profile_dir = tmp_path / "Default"
    for version, perms in (("9.0_0", ["storage"]), ("10.0_0", ["cookies", "webRequest", "tabs"])):
        vdir = profile_dir / "Extensions" / ext_id / version
        vdir.mkdir(parents=True)
        (vdir / "manifest.json").write_text(json.dumps({"name": "X", "manifest_version": 3, "permissions": perms}))
    profile = BrowserProfile("chrome", "Default", profile_dir, profile_dir / "Extensions")

    findings = scan_extensions([profile])

    # The 10.0 manifest (high-risk perms) must be the one scanned, not 9.0 (storage only).
    assert any(f.category == "extension_permission" for f in findings)


def _make_firefox_profile(tmp_path: Path, manifest: dict, xpi_name: str = "ext@example.com.xpi",
                          extra_files: dict | None = None):
    """Helper: a fake Firefox profile with one .xpi (zip) extension. `manifest=None`
    leaves out the root manifest; `extra_files` adds other entries to the zip."""
    profile_dir = tmp_path / "abc.default"
    ext_dir = profile_dir / "extensions"
    ext_dir.mkdir(parents=True)
    with zipfile.ZipFile(ext_dir / xpi_name, "w") as zf:
        if manifest is not None:
            zf.writestr("manifest.json", json.dumps(manifest))
        for name, content in (extra_files or {}).items():
            zf.writestr(name, content)
    return BrowserProfile("firefox", "abc.default", profile_dir, ext_dir)


def test_firefox_mv3_host_permissions_count(tmp_path):
    """Firefox MV3 `host_permissions` count toward the risky combo, just as in Chrome."""
    # MV3 moved host access into host_permissions in Firefox too; the combo must fire.
    manifest = {"name": "X", "manifest_version": 3, "permissions": ["cookies"],
                "host_permissions": ["<all_urls>"]}
    findings = scan_extensions([_make_firefox_profile(tmp_path, manifest)])

    combos = [f for f in findings if f.category == "extension_permission_combo"]
    assert combos and combos[0].severity.value == "CRITICAL"
    perm = next(f for f in findings if f.category == "extension_permission")
    assert "<all_urls>" in perm.detail


def test_firefox_ignores_nested_manifest(tmp_path):
    """Only the .xpi's root manifest.json counts; a library's nested one must not cause
    false findings."""
    nested = json.dumps({"permissions": ["cookies", "webRequest", "<all_urls>"]})
    profile = _make_firefox_profile(
        tmp_path, {"name": "Clean", "manifest_version": 3, "permissions": ["storage"]},
        extra_files={"aaa/lib/manifest.json": nested},
    )
    assert scan_extensions([profile]) == []


def test_firefox_xpi_without_root_manifest_is_skipped(tmp_path):
    """An .xpi with no root manifest is skipped quietly, not crashed on."""
    profile = _make_firefox_profile(tmp_path, None, extra_files={"lib/manifest.json": "{}"})
    assert scan_extensions([profile]) == []


def test_content_script_on_all_urls_is_flagged_but_not_as_combo(tmp_path):
    """A content script on every site is flagged, but it doesn't make the cookies combo
    CRITICAL, because content-script matches don't grant cookie-API host access."""
    manifest = {
        "name": "Highlighter", "manifest_version": 3, "permissions": ["storage", "cookies"],
        "content_scripts": [{"matches": ["<all_urls>"], "js": ["c.js"]}],
    }
    findings = scan_extensions([_make_chromium_profile(tmp_path, manifest)])

    perm = next(f for f in findings if f.category == "extension_permission")
    assert "Content script" in perm.detail
    # content-script matches don't grant the cookies API host scope
    assert not any(f.category == "extension_permission_combo" for f in findings)


def test_optional_permissions_are_not_counted(tmp_path):
    """Optional permissions aren't granted until the user approves them, so they don't count."""
    manifest = {"name": "Opt", "manifest_version": 3, "permissions": ["storage"],
                "optional_permissions": ["cookies", "history"], "optional_host_permissions": ["<all_urls>"]}
    assert scan_extensions([_make_chromium_profile(tmp_path, manifest)]) == []


def test_non_object_manifest_is_skipped(tmp_path):
    """A manifest that is valid JSON but not an object is skipped, not crashed on."""
    profile = _make_chromium_profile(tmp_path, ["not", "a", "manifest"])
    assert scan_extensions([profile]) == []


def test_no_extensions_dir_returns_empty(tmp_path):
    """A profile with no extensions folder simply yields no findings."""
    profile = BrowserProfile(
        browser="chrome", profile_name="Default", profile_dir=tmp_path, extensions_dir=None
    )
    assert scan_extensions([profile]) == []
