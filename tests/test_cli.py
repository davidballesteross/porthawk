import json
import socket

from porthawk.cli import main


def _listener():
    """A listening TCP socket on 127.0.0.1; connects succeed via the backlog."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.bind(("127.0.0.1", 0))
    sock.listen(8)
    return sock


def test_json_output_includes_resolved_address(capsys):
    with _listener() as sock:
        port = sock.getsockname()[1]
        code = main(["localhost", "-p", str(port), "--json", "--no-progress"])

    assert code == 0
    out = json.loads(capsys.readouterr().out)
    assert out["host"] == "localhost"
    assert out["address"] == "127.0.0.1"
    assert [p["port"] for p in out["open"]] == [port]


def test_text_output_shows_name_and_address(capsys):
    code = main(["localhost", "-p", "1", "--no-progress"])
    assert code == 0
    assert "porthawk scan of localhost (127.0.0.1)" in capsys.readouterr().out


def test_unresolvable_host_exits_with_error(capsys):
    assert main(["no-such-host.invalid", "-p", "80", "--no-progress"]) == 2
    assert "cannot scan" in capsys.readouterr().err


def test_cidr_json_lists_every_host(capsys):
    with _listener() as sock:
        port = sock.getsockname()[1]
        code = main(["127.0.0.0/30", "-p", str(port), "-t", "0.5", "--json", "--no-progress"])

    assert code == 0
    out = json.loads(capsys.readouterr().out)
    assert out["network"] == "127.0.0.0/30"
    assert out["hosts_scanned"] == 2
    by_host = {h["address"]: h["open"] for h in out["hosts"]}
    assert [p["port"] for p in by_host["127.0.0.1"]] == [port]
    assert by_host["127.0.0.2"] == []


def test_cidr_text_shows_only_hosts_with_open_ports(capsys):
    with _listener() as sock:
        port = sock.getsockname()[1]
        code = main(["127.0.0.0/30", "-p", str(port), "-t", "0.5", "--no-progress"])

    assert code == 0
    out = capsys.readouterr().out
    assert "127.0.0.1" in out
    assert "\n127.0.0.2\n" not in out
    assert "1 hosts with open ports / 2 scanned, 1 open ports." in out


def test_too_large_network_exits_with_error(capsys):
    assert main(["10.0.0.0/8", "--no-progress"]) == 2
    assert "limit" in capsys.readouterr().err
