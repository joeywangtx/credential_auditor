import base64
from pathlib import Path

from credaudit.secrets_scan import _scan_file, scan_local_configs


def test_detects_aws_access_key(tmp_path):
    """An AKIA... AWS access key ID is detected as CRITICAL."""
    f = tmp_path / "credentials"
    f.write_text("aws_access_key_id = AKIAABCDEFGHIJKLMNOP\n")

    findings = _scan_file(f)

    assert any("AWS Access Key" in x.title for x in findings)
    assert findings[0].severity.value == "CRITICAL"


def test_detects_password_assignment(tmp_path):
    """A `*_password = value` line in a config file is a plaintext secret."""
    f = tmp_path / "config.ini"
    f.write_text("db_password = SuperSecret123!\n")

    findings = _scan_file(f)

    assert any(x.category == "plaintext_secret" for x in findings)


def test_redacts_secret_value_in_output(tmp_path):
    """The report must never repeat the full secret it found."""
    f = tmp_path / ".env"
    f.write_text("API_KEY=abcdef1234567890abcdef1234567890\n")

    findings = _scan_file(f)

    assert findings
    assert "abcdef1234567890abcdef1234567890" not in findings[0].detail


def test_ignores_placeholder_values(tmp_path):
    """Placeholders like CHANGEME and <your-key-here> aren't reported as secrets."""
    f = tmp_path / ".env"
    f.write_text("password=CHANGEME\napi_key=<your-key-here>\n")

    findings = _scan_file(f)

    assert findings == []


def test_skips_binary_extensions(tmp_path):
    """Binary files (e.g. .png) aren't scanned, even if their bytes happen to look like a key."""
    f = tmp_path / "image.png"
    f.write_bytes(b"\x89PNG\r\n\x1a\napi_key=abcdef1234567890abcdef1234567890")

    findings = _scan_file(f)

    assert findings == []


def test_detects_json_quoted_keys(tmp_path):
    """JSON-style `"key": "value"` pairs are matched, each by the right pattern."""
    f = tmp_path / "settings.json"
    f.write_text('{\n  "client_secret": "GOCSPX-q8Zk2Lw9Vt4Rn6Hy1Bx3",\n  "password": "Tr0ub4dor-and-3"\n}\n')

    patterns = {x.metadata["pattern"] for x in _scan_file(f)}

    assert patterns == {"Generic API key/token assignment", "Password-like assignment"}


def test_shell_variable_reference_is_not_a_password(tmp_path):
    """`PGPASSWORD=$DB_PASS` points to a variable; it isn't a hardcoded password."""
    f = tmp_path / "backup.sh"
    f.write_text("PGPASSWORD=$DB_PASS pg_dump app\n")

    assert _scan_file(f) == []


def _openssh_key(cipher: bytes) -> str:
    """Helper: a structurally valid OpenSSH private key; cipher b"none" means unencrypted."""

    def s(b: bytes) -> bytes:
        return len(b).to_bytes(4, "big") + b
    blob = b"openssh-key-v1\x00" + s(cipher) + s(b"none" if cipher == b"none" else b"bcrypt") + s(b"") + b"\x00" * 40
    return ("-----BEGIN OPENSSH PRIVATE KEY-----\n" + base64.b64encode(blob).decode()
            + "\n-----END OPENSSH PRIVATE KEY-----\n")


def test_unencrypted_private_key_is_flagged(tmp_path):
    """An unencrypted private key on disk is exactly one CRITICAL finding."""
    f = tmp_path / "id_ed25519"
    f.write_text(_openssh_key(b"none"))

    findings = _scan_file(f)

    assert [x.severity.value for x in findings] == ["CRITICAL"]


def test_encrypted_private_keys_are_not_flagged(tmp_path):
    """Passphrase-protected keys in OpenSSH, legacy PEM and PKCS#8 formats are not flagged."""
    openssh = tmp_path / "id_ed25519"
    openssh.write_text(_openssh_key(b"aes256-ctr"))
    pem = tmp_path / "id_rsa"
    pem.write_text("-----BEGIN RSA PRIVATE KEY-----\nProc-Type: 4,ENCRYPTED\n"
                   "DEK-Info: AES-128-CBC,00\n\nAAAA\n-----END RSA PRIVATE KEY-----\n")
    pkcs8 = tmp_path / "key.pem"
    pkcs8.write_text("-----BEGIN ENCRYPTED PRIVATE KEY-----\nAAAA\n-----END ENCRYPTED PRIVATE KEY-----\n")

    for f in (openssh, pem, pkcs8):
        assert _scan_file(f) == [], f.name


def test_scan_dir_picks_up_credential_filenames(tmp_path):
    """The directory walk picks up credential-type files (.npmrc, keys, scripts), including
    in subfolders, and skips prose like README.md."""
    project = tmp_path / "project"
    (project / "keys").mkdir(parents=True)
    (project / ".npmrc").write_text("//registry.npmjs.org/:_authToken=x\nauth_token=abcdef1234567890\n")
    (project / "keys" / "id_ed25519").write_text(_openssh_key(b"none"))
    (project / "deploy.sh").write_text("export GITHUB_TOKEN=ghp_" + "a" * 36 + "\n")
    (project / "README.md").write_text("password = hunter2hunter2\n")  # prose: not walked

    scanned = {Path(f.location).name for f in scan_local_configs(extra_roots=[project])}

    assert scanned == {".npmrc", "id_ed25519", "deploy.sh"}


def test_scan_local_configs_walks_extra_root(tmp_path):
    """Folders passed as `extra_roots` are scanned on top of the default locations."""
    project = tmp_path / "project"
    project.mkdir()
    (project / ".env").write_text("SECRET_TOKEN=abcdef1234567890abcdef1234567890\n")

    findings = scan_local_configs(extra_roots=[project])

    assert any(f.location.endswith(".env") for f in findings)
