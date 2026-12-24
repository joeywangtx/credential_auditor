import json
import urllib.error
from unittest.mock import patch

import pytest

from credaudit.cli import main
from credaudit.feed import load_cached_feed, update_cache


def _fake_feed_payload():
    """Helper: a minimal threat-feed response with two extensions (one has no threat types)."""
    return {
        "meta": {"total": 2},
        "extensions": [
            {
                "ext_id": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                "name": "Fake Malicious Extension",
                "threat_types": ["spyware", "data-theft"],
            },
            {
                "ext_id": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
                "name": "Another One",
                "threat_types": [],
            },
        ],
    }


def test_update_cache_writes_feed_and_returns_count(tmp_path):
    """Updating saves the fetched feed to disk and reports how many entries it holds."""
    cache_path = tmp_path / "feed.json"
    with patch("credaudit.feed.fetch_feed", return_value=_fake_feed_payload()):
        path, count = update_cache(cache_path)

    assert path == cache_path
    assert count == 2
    assert json.loads(cache_path.read_text())["meta"]["total"] == 2


def test_load_cached_feed_builds_id_to_reason_map(tmp_path):
    """The cached feed loads as {extension_id: reason}, with threat types in the reason."""
    cache_path = tmp_path / "feed.json"
    cache_path.write_text(json.dumps(_fake_feed_payload()))

    result = load_cached_feed(cache_path)

    assert set(result) == {"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"}
    assert "spyware" in result["aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"]


def test_update_cache_rejects_unexpected_payload_and_keeps_old_cache(tmp_path):
    """A malformed feed response is rejected and does not overwrite the good cache."""
    cache_path = tmp_path / "feed.json"
    cache_path.write_text(json.dumps(_fake_feed_payload()))

    for bad in ({"meta": {}}, ["not", "a", "dict"], {"extensions": "nope"}):
        with patch("credaudit.feed.fetch_feed", return_value=bad):
            with pytest.raises(ValueError):
                update_cache(cache_path)

    assert len(load_cached_feed(cache_path)) == 2


def test_cli_update_blocklist_reports_errors_without_traceback(tmp_path, capsys):
    """Bad JSON, a wrong format, no network and an unwritable cache each give a one-line
    `error:` and exit code 2, not a Python traceback."""
    cache_path = tmp_path / "feed.json"
    cases = [
        json.JSONDecodeError("bad", "doc", 0),
        ValueError("unexpected feed format"),
        urllib.error.URLError("offline"),
    ]
    for exc in cases:
        with patch("credaudit.feed.fetch_feed", side_effect=exc):
            assert main(["update-blocklist", "--cache-path", str(cache_path)]) == 2
    with patch("credaudit.feed.fetch_feed", return_value=_fake_feed_payload()), \
         patch("pathlib.Path.write_text", side_effect=PermissionError("denied")):
        assert main(["update-blocklist", "--cache-path", str(cache_path)]) == 2
    assert capsys.readouterr().err.count("error:") == 4


def test_load_cached_feed_missing_file_returns_empty(tmp_path):
    """No cache yet (never updated) means an empty feed, not an error."""
    assert load_cached_feed(tmp_path / "does-not-exist.json") == {}


def test_load_cached_feed_corrupt_file_returns_empty(tmp_path):
    """A corrupt cache file is ignored so scans still run on the built-in blocklist."""
    cache_path = tmp_path / "feed.json"
    cache_path.write_text("not valid json{{{")

    assert load_cached_feed(cache_path) == {}
