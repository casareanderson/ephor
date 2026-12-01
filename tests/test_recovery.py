import pytest

from ephor import recovery


def test_packet():
    mac = bytes.fromhex('020000000010')
    assert recovery.packet('02:00:00:00:00:10') == b'\xff' * 6 + mac * 16
    with pytest.raises(ValueError):
        recovery.packet('ff:ff:ff:ff:ff:ff')


def test_no_wake_when_guard_down(tmp_path, monkeypatch):
    cfg = tmp_path / 'r.toml'
    cfg.write_text('[guard]\nhost="192.0.2.1"\nports=[80]\n[nodes.a]\nhost="192.0.2.10"\nports=[22]\nmac="02:00:00:00:00:10"\nbroadcast="192.0.2.255"\nauto_wake=true\n')
    monkeypatch.setattr(recovery, 'reachable', lambda *_: False)
    monkeypatch.setattr(recovery, 'send', lambda *_: pytest.fail('sent without guard'))
    assert recovery.main(['--config', str(cfg), 'check', '--attempts', '1']) == 1
