"""Public RFC 7748 secrets and independently checked R07a derivation vectors."""

import json
from pathlib import Path

import pytest

from keri.acdc.agreeing import UnusableKeyError, peerKey
from keri.acdc.dhking import Domain, deriveRoot, generateKeyPair
from keri.core import Blinder, Matter, MtrDex


Fixtures = Path(__file__).parent / "fixtures"
Vector = json.loads((Fixtures / "dhke.json").read_text())
# Its source is named in test_agreeing.py.
PeerKeys = json.loads((Fixtures / "dhke-peer-keys.json").read_text())


@pytest.mark.parametrize("role", ["issuer", "issuee"])
def test_derivation_matches_independent_vector(role):
    private = bytes.fromhex(Vector[f"{role}_private_hex"])
    root = deriveRoot(private, suite="S1", role=role, **Vector["context"])
    assert Domain.decode() == Vector["profile"]
    assert root.code == MtrDex.Salt_128
    assert root.raw.hex() == Vector["root_hex"]
    assert root.qb64 == Vector["root_qb64"]
    for sn, expected in Vector["uuids"].items():
        assert Blinder.makeUUID(raw=root.raw, sn=int(sn), tier="low") == expected


@pytest.mark.parametrize("suite", ["S0", "S1"])
@pytest.mark.parametrize("case", Vector["rejected_public_keys"], ids=lambda case: case["name"])
@pytest.mark.parametrize("role", ["issuer", "issuee"])
def test_derivation_refuses_invalid_peer_keys(case, role, suite):
    peer = "issuee_pk" if role == "issuer" else "issuer_pk"
    context = {**Vector["context"], peer: case["qb64"]}
    with pytest.raises(ValueError):
        deriveRoot(bytes.fromhex(Vector[f"{role}_private_hex"]), suite=suite, role=role, **context)


@pytest.mark.parametrize("field", list(Vector["context"]))
@pytest.mark.parametrize("role", ["issuer", "issuee"])
def test_every_context_field_is_bound(field, role):
    other = (PeerKeys["own_public_qb64"] if field.endswith("_pk")
             else Matter(raw=bytes(range(32)), code=MtrDex.Blake3_256).qb64)
    context = {**Vector["context"], field: other}
    private = bytes.fromhex(Vector[f"{role}_private_hex"])
    if field == f"{role}_pk":
        with pytest.raises(ValueError, match="do not match"):
            deriveRoot(private, suite="S1", role=role, **context)
    else:
        assert deriveRoot(private, suite="S1", role=role, **context).qb64 != Vector["root_qb64"]


@pytest.mark.parametrize("field", ["x", "grant", "registry", "issuer", "issuee"])
@pytest.mark.parametrize("suffix", ["AAAA", "=", "\N{SNOWMAN}"])
def test_context_identifiers_are_complete_cesr(field, suffix):
    context = {**Vector["context"], field: Vector["context"][field] + suffix}
    with pytest.raises(ValueError):
        deriveRoot(bytes.fromhex(Vector["issuer_private_hex"]), suite="S1", role="issuer", **context)


@pytest.mark.parametrize("private", [b"", bytes(31), bytes(33), "a" * 32, None])
def test_invalid_private_key(private):
    with pytest.raises(ValueError, match="32-byte"):
        deriveRoot(private, suite="S1", role="issuer", **Vector["context"])


@pytest.mark.parametrize("suite", ["S0", "S1"])
def test_fresh_keys_derive_reciprocally_and_validate_role(suite):
    issuerPrivate, issuerPublic = generateKeyPair()
    issueePrivate, issueePublic = generateKeyPair()
    assert issuerPrivate != issueePrivate and issuerPublic != issueePublic
    assert peerKey(issuerPublic).code == peerKey(issueePublic).code == MtrDex.X25519
    context = {**Vector["context"], "issuer_pk": issuerPublic, "issuee_pk": issueePublic}
    issuerRoot = deriveRoot(issuerPrivate, suite=suite, role="issuer", **context)
    assert issuerRoot.qb64 == deriveRoot(issueePrivate, suite=suite, role="issuee", **context).qb64
    with pytest.raises(ValueError, match="role"):
        deriveRoot(issuerPrivate, suite=suite, role="presenter", **context)
    with pytest.raises(ValueError, match="do not match"):
        deriveRoot(issueePrivate, suite=suite, role="issuer", **context)
    with pytest.raises(ValueError):
        deriveRoot(issuerPrivate, suite=suite, role="issuer", **{**context, "x": issuerPublic})


@pytest.mark.parametrize("peer", PeerKeys["usable"], ids=["peer 1", "peer 2"])
@pytest.mark.parametrize("role", ["issuer", "issuee"])
def test_s0_is_half_of_the_box_key_whatever_code_the_peer_key_has(peer, role):
    """The transcript does not enter the salt, so the peer's code changes nothing."""
    ownField, peerField = f"{role}_pk", "issuee_pk" if role == "issuer" else "issuer_pk"
    private = bytes.fromhex(PeerKeys["own_private_hex"])
    for case in peer["keys"]:
        context = {**Vector["context"], ownField: PeerKeys["own_public_qb64"], peerField: case["qb64"]}
        root = deriveRoot(private, suite="S0", role=role, **context)
        assert root.raw.hex() == peer["s0_salt_hex"] and root.qb64 == peer["s0_salt_qb64"]


@pytest.mark.parametrize("index", [0, 1], ids=["code D", "code B"])
def test_s1_takes_x25519_keys_only(index):
    context = {**Vector["context"], "issuee_pk": PeerKeys["usable"][0]["keys"][index]["qb64"]}
    with pytest.raises(ValueError, match="S1 takes no public key"):
        deriveRoot(bytes.fromhex(Vector["issuer_private_hex"]), suite="S1", role="issuer", **context)


@pytest.mark.parametrize("suite", ["S0", "S1"])
@pytest.mark.parametrize("case", PeerKeys["refused"], ids=lambda case: case["name"])
def test_no_suite_derives_from_an_unusable_key(case, suite):
    context = {**Vector["context"], "issuer_pk": case["qb64"]}
    with pytest.raises(UnusableKeyError, match=case["refusal"]):
        deriveRoot(bytes.fromhex(Vector["issuee_private_hex"]), suite=suite, role="issuee", **context)


def test_an_unknown_suite_is_refused():
    with pytest.raises(ValueError, match="S0 or S1"):
        deriveRoot(bytes.fromhex(Vector["issuer_private_hex"]), suite="S2", role="issuer", **Vector["context"])
