import os

from ephor import perms


def test_capeff_decode(tmp_path, monkeypatch):
    # CAP_SYS_ADMIN is bit 21 -> 0x200000 ; CAP_NET_RAW is bit 13 -> 0x2000
    status = tmp_path / "status"
    status.write_text("Name:\tx\nUid:\t0\t0\t0\t0\nGid:\t0\t0\t0\t0\nCapEff:\t0000000000202000\n")
    monkeypatch.setattr(perms, "_status", lambda pid: _parse(status.read_text()))
    caps = perms.capabilities(1)
    assert "sys_admin" in caps
    assert "net_raw" in caps
    assert set(caps) & set(perms._HIGH_RISK)


def test_capeff_zero_is_empty(monkeypatch):
    monkeypatch.setattr(perms, "_status", lambda pid: {"CapEff": "0000000000000000"})
    assert perms.capabilities(1) == []


def test_sudo_unknown_when_not_root(monkeypatch):
    monkeypatch.setattr(os, "geteuid", lambda: 1000)
    assert perms.sudo_nopasswd("someuser") == "unknown"


def test_readable_secrets_world_readable(tmp_path, monkeypatch):
    secret = tmp_path / "world.env"
    secret.write_text("TOKEN=x")
    os.chmod(secret, 0o644)  # world-readable
    _tree(monkeypatch, {os.path.realpath(secret): (502, 20, 0o100644)})  # parents: root 0755 (tmp dirs are often 0700)
    monkeypatch.setattr(perms, "_status", lambda pid: {"Uid": "1000 1000 1000 1000"})
    hits = perms.readable_secrets(1, [str(secret)])
    assert str(secret) in hits


def test_readable_secrets_root_reads_all(tmp_path, monkeypatch):
    secret = tmp_path / "locked.env"
    secret.write_text("x")
    os.chmod(secret, 0o600)
    monkeypatch.setattr(perms, "_status", lambda pid: {"Uid": "0 0 0 0"})
    assert str(secret) in perms.readable_secrets(1, [str(secret)])


def test_snapshot_shape(monkeypatch):
    monkeypatch.setattr(perms, "_status", lambda pid: {"Uid": "0 0 0 0", "Gid": "0 0 0 0", "CapEff": "0"})
    monkeypatch.setattr(perms, "sudo_nopasswd", lambda u: "unknown")
    snap = perms.snapshot(1, "root", [])
    assert set(snap) == {"identity", "caps", "high_risk_caps", "sudo", "readable_secrets"}


def _parse(text):
    out = {}
    for line in text.splitlines():
        if ":" in line:
            k, v = line.split(":", 1)
            out[k.strip()] = v.strip()
    return out


# --- readable_secrets checks the *agent's* uid and groups, not ephor's (ephor usually runs as root) ---

class _St:
    def __init__(self, uid, gid, mode):
        self.st_uid, self.st_gid, self.st_mode = uid, gid, mode


def _tree(monkeypatch, files, default=(0, 0, 0o40755)):
    """Describe ownership/mode per path; anything unlisted is a root-owned 0755 directory."""
    def fake_stat(p):
        return _St(*files.get(os.path.realpath(p), default))
    monkeypatch.setattr(perms, "_stat", fake_stat)


def _secret(tmp_path, name="id_ed25519"):
    f = tmp_path / name
    f.write_text("x")
    return os.path.realpath(f)


def test_agents_own_0600_file_is_readable(tmp_path, monkeypatch):
    # regression: an agent's own 0600 key was missed whenever ephor itself ran as root
    key = _secret(tmp_path)
    _tree(monkeypatch, {key: (1000, 1000, 0o100600)})
    monkeypatch.setattr(perms, "_status", lambda pid: {"Uid": "1000 1000 1000 1000", "Gid": "1000 1000 1000 1000"})
    monkeypatch.setattr(os, "geteuid", lambda: 0)
    assert perms.readable_secrets(1, [key]) == [key]


def test_other_users_0600_file_is_not_readable(tmp_path, monkeypatch):
    key = _secret(tmp_path)
    _tree(monkeypatch, {key: (1001, 1001, 0o100600)})
    monkeypatch.setattr(perms, "_status", lambda pid: {"Uid": "1000 1000 1000 1000", "Gid": "1000 1000 1000 1000"})
    assert perms.readable_secrets(1, [key]) == []


def test_group_bit_needs_membership(tmp_path, monkeypatch):
    f = _secret(tmp_path, "db.env")
    _tree(monkeypatch, {f: (0, 50, 0o100640)})
    st = {"Uid": "1000 1000 1000 1000", "Gid": "1000 1000 1000 1000"}
    monkeypatch.setattr(perms, "_status", lambda pid: st)
    assert perms.readable_secrets(1, [f]) == []
    st["Groups"] = "27 50"
    assert perms.readable_secrets(1, [f]) == [f]


def test_parent_without_search_blocks(tmp_path, monkeypatch):
    f = _secret(tmp_path, "world.env")
    _tree(monkeypatch, {f: (0, 0, 0o100644), os.path.realpath(tmp_path): (0, 0, 0o40700)})
    monkeypatch.setattr(perms, "_status", lambda pid: {"Uid": "1000 1000 1000 1000"})
    assert perms.readable_secrets(1, [f]) == []


def test_owner_class_wins_over_other(tmp_path, monkeypatch):
    # kernel rule: an owner with no read bit is refused even if "other" may read
    f = _secret(tmp_path, "odd.env")
    _tree(monkeypatch, {f: (1000, 1000, 0o100044)})
    monkeypatch.setattr(perms, "_status", lambda pid: {"Uid": "1000 1000 1000 1000", "Gid": "1000 1000 1000 1000"})
    assert perms.readable_secrets(1, [f]) == []


def test_dac_read_search_capability_reads_all(tmp_path, monkeypatch):
    f = _secret(tmp_path)
    _tree(monkeypatch, {f: (0, 0, 0o100600)})
    monkeypatch.setattr(perms, "_status", lambda pid: {"Uid": "1000 1000 1000 1000", "CapEff": "0000000000000004"})
    assert perms.readable_secrets(1, [f]) == [f]
