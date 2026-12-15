import pytest

from porthawk.targets import MAX_HOSTS, expand_targets


@pytest.mark.parametrize("spec", ["example.com", "127.0.0.1", "::1", "  10.0.0.5 "])
def test_single_host_passes_through(spec):
    assert expand_targets(spec) == [spec.strip()]


def test_network_expands_to_usable_hosts():
    assert expand_targets("192.168.1.0/30") == ["192.168.1.1", "192.168.1.2"]


def test_host_bits_are_allowed():
    assert expand_targets("192.168.1.10/30") == ["192.168.1.9", "192.168.1.10"]


def test_slash_24_has_254_hosts():
    hosts = expand_targets("10.0.0.0/24")
    assert len(hosts) == 254
    assert hosts[0] == "10.0.0.1" and hosts[-1] == "10.0.0.254"


def test_single_address_network():
    assert expand_targets("10.0.0.7/32") == ["10.0.0.7"]


def test_ipv6_network():
    assert expand_targets("2001:db8::/126") == ["2001:db8::1", "2001:db8::2", "2001:db8::3"]


def test_largest_allowed_network():
    assert len(expand_targets("10.0.0.0/20")) == MAX_HOSTS - 2


@pytest.mark.parametrize("spec", ["10.0.0.0/19", "10.0.0.0/8", "0.0.0.0/0"])
def test_too_large_network_is_rejected(spec):
    with pytest.raises(ValueError, match="limit"):
        expand_targets(spec)


@pytest.mark.parametrize("spec", ["10.0.0.0/33", "not-an-ip/24", "10.0.0.0/"])
def test_invalid_network_is_rejected(spec):
    with pytest.raises(ValueError, match="invalid network"):
        expand_targets(spec)
