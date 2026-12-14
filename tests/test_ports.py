import pytest

from porthawk.ports import TOP_PORTS, parse_ports


def test_single():
    assert parse_ports("80") == [80]


def test_list():
    assert parse_ports("22,80,443") == [22, 80, 443]


def test_range():
    assert parse_ports("1-5") == [1, 2, 3, 4, 5]


def test_mixed_and_deduped():
    assert parse_ports("1-3,3,5,2") == [1, 2, 3, 5]


def test_top():
    assert parse_ports("top") == sorted(TOP_PORTS)


def test_all_is_full_range():
    assert parse_ports("all") == list(range(1, 65536))


def test_whitespace_tolerated():
    assert parse_ports(" 22 , 80 ") == [22, 80]


@pytest.mark.parametrize("bad", ["0", "70000", "abc", "10-5", ""])
def test_invalid(bad):
    with pytest.raises(ValueError):
        parse_ports(bad)
