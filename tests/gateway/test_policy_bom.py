from tripwire.policy import load_policy


def test_policy_with_utf8_bom_loads(tmp_path):
    p = tmp_path / "policy.toml"
    p.write_bytes(b"\xef\xbb\xbf" + b'[downstream]\ncommand = ["python", "server.py"]\n')
    assert load_policy(p).downstream_command == ["python", "server.py"]
