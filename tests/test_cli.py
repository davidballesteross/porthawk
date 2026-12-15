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
