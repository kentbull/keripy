"""Which public keys of a peer an IPEX DH round takes, against the vectors shared with keri-ts."""

import json
from pathlib import Path

import pysodium
import pytest

from keri.acdc.agreeing import UnusableKeyError, peerKey
from keri.core import Diger, Matter, MtrDex

# A copy of packages/keri/test/fixtures/dhke-peer-keys.json of kentbull/keri-ts at
# commit 15749918d22c7bf1dbcf99e18b58369e197a078b. Change it there first.
Vectors = json.loads((Path(__file__).parent / "fixtures" / "dhke-peer-keys.json").read_text())


@pytest.mark.parametrize("peer", Vectors["usable"], ids=["peer 1", "peer 2"])
def test_one_key_under_three_codes_is_one_x25519_key(peer):
    codes = []
    for case in peer["keys"]:
        key = peerKey(case["qb64"])
        assert key.raw.hex() == peer["x25519_public_hex"]
        assert key.qb64 == case["qb64"]
        codes.append(key.code)
    assert codes == [MtrDex.Ed25519, MtrDex.Ed25519N, MtrDex.X25519]


@pytest.mark.parametrize("case", Vectors["refused"], ids=lambda case: case["name"])
def test_every_unusable_key_is_refused_by_name(case):
    with pytest.raises(UnusableKeyError) as refusal:
        peerKey(case["qb64"])
    assert refusal.value.reason == case["refusal"]


def test_fresh_keys_are_usable():
    for _ in range(16):
        verkey, _ = pysodium.crypto_sign_keypair()
        point = peerKey(Matter(raw=verkey, code=MtrDex.Ed25519).qb64)
        assert peerKey(Matter(raw=point.raw, code=MtrDex.X25519).qb64).raw == point.raw


@pytest.mark.parametrize("value", [
    None, "", "C", Vectors["own_public_qb64"][:-1], Vectors["own_public_qb64"] + "AAAA",
    Vectors["own_public_qb64"] + "=", "Cz" + Vectors["own_public_qb64"][2:],
    Diger(ser=b"not a public key").qb64])
def test_anything_but_one_canonical_public_key_is_refused(value):
    with pytest.raises(ValueError):
        peerKey(value)
