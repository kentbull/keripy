"""The derivation of a registry root, against the vectors shared with keri-ts."""

import json
from pathlib import Path

import pytest

from keri.acdc.agreeing import UnusableKeyError, peerKey
from keri.acdc.dhking import deriveRoot, generateKeyPair
from keri.core import Diger, MtrDex


# Its source is named in test_agreeing.py.
Vectors = json.loads((Path(__file__).parent / "fixtures" / "dhke-peer-keys.json").read_text())
Private, Public = bytes.fromhex(Vectors["own_private_hex"]), Vectors["own_public_qb64"]


@pytest.mark.parametrize("peer", Vectors["usable"], ids=["peer 1", "peer 2"])
def test_a_root_is_half_of_the_box_key_whatever_code_the_peer_key_has(peer):
    for case in peer["keys"]:
        root = deriveRoot(Private, Public, case["qb64"])
        assert root.code == MtrDex.Salt_128
        assert root.raw.hex() == peer["s0_salt_hex"] and root.qb64 == peer["s0_salt_qb64"]


@pytest.mark.parametrize("case", Vectors["refused"], ids=lambda case: case["name"])
def test_no_root_comes_from_an_unusable_key(case):
    with pytest.raises(UnusableKeyError, match=case["refusal"]):
        deriveRoot(Private, Public, case["qb64"])


def test_no_root_comes_from_a_key_of_another_code():
    with pytest.raises(ValueError, match="no DH salt is derived"):
        deriveRoot(Private, Public, Diger(ser=b"not a public key").qb64)


@pytest.mark.parametrize("private", [b"", bytes(31), bytes(33), "a" * 32, None])
def test_invalid_private_key(private):
    with pytest.raises(ValueError, match="32-byte"):
        deriveRoot(private, Public, Vectors["usable"][0]["keys"][0]["qb64"])


def test_fresh_keys_derive_reciprocally():
    issuerPrivate, issuerPublic = generateKeyPair()
    issueePrivate, issueePublic = generateKeyPair()
    assert issuerPrivate != issueePrivate and issuerPublic != issueePublic
    assert peerKey(issuerPublic).code == peerKey(issueePublic).code == MtrDex.X25519
    root = deriveRoot(issuerPrivate, issuerPublic, issueePublic)
    assert root.qb64 == deriveRoot(issueePrivate, issueePublic, issuerPublic).qb64
    with pytest.raises(ValueError, match="do not match"):
        deriveRoot(issueePrivate, issuerPublic, issueePublic)
