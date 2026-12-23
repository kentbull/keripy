"""Serialized individual DH, authenticated pending Grants and real issuance."""

from contextlib import ExitStack, contextmanager
from copy import deepcopy
from datetime import timedelta
import json
from pathlib import Path
from types import SimpleNamespace

import pysodium
import pytest
from hio.base import doing

from keri import Vrsn_2_0 as V2
from keri.acdc import Regery, Registrar, acdcmap, grant, admit, apply, loadHandlers, spurn
from keri.acdc import dhking
from keri.acdc.agreeing import peerKey
from keri.acdc.dhking import Dhke, HeadUnopenableError, deriveRoot, generateKeyPair
from keri.acdc.ipexing import _normalizeNodeStream, _sign
from keri.app import openCF, openHby
from keri.core import (Blinder, Codens, Counter, Diger, Kevery, Kramer, Matter, MtrDex,
                       Number, Parser, Salter, SealSource, SerderACDC, SerderKERI, Signer, messagize)
from keri.kering import Kinds, AuthError, MissingSignatureError, ValidationError
from keri.help import helping
from keri.peer import Exchanger, exchanging

# The source of these vectors is named in test_agreeing.py.
PeerKeys = json.loads((Path(__file__).parent / "fixtures" / "dhke-peer-keys.json").read_text())
UnusableKeys = PeerKeys["refused"]


@contextmanager
def parties(enabled=True, count=1, opener="grant", approve_issuee=True, approve_issuer=True):
    """Two isolated encrypted Haberies; TEL crosses authenticated parser intake."""
    with ExitStack() as stack:
        sides = []
        for number, name in enumerate(("issuer", "issuee"), 1):
            signer = Signer(raw=bytes([number]) * 32, transferable=False)
            hby = stack.enter_context(openHby(name=name, base="test", version=V2,
                salt=Salter(raw=bytes([number]) * 16).qb64,
                seed=signer.qb64, aeid=signer.verfer.qb64))
            hab = hby.makeHab(name=name, icount=2, isith="2", ncount=2, nsith="2")
            rgy = Regery(hby=hby, name=name, temp=True)
            stack.callback(rgy.close)
            exc = Exchanger(hby=hby, handlers=[])
            exc.TimeoutPSE = 300
            loadHandlers(hby=hby, exc=exc, notifier=SimpleNamespace(add=lambda **_: None), rgy=rgy)
            cf = stack.enter_context(openCF(name=name, base="test"))
            cf.put({"kram": {"enabled": enabled, "denials": [],
                    "caches": {"~": [1000, 5000, 60000, 300000, 5000, 60000, 300000]}}})
            dh = Dhke(hab, exc)
            hby.rtr.addRoute(Dhke.Route, dh, attachments=True)
            kvy = Kevery(db=hby.db, rvy=hby.rvy, exc=exc, qvy=dh,
                         kramer=Kramer(db=hby.db, cf=cf))
            psr = Parser(version=V2, kvy=kvy, exc=exc, rvy=hby.rvy, rgy=rgy)
            sides.append(SimpleNamespace(hby=hby, hab=hab, rgy=rgy, exc=exc,
                                          dh=dh, kvy=kvy, psr=psr))
        issuer, issuee = sides
        receive(issuee, issuer.hab.msgOwnEvent(sn=0, framed=False, gvrsn=V2))
        receive(issuer, issuee.hab.msgOwnEvent(sn=0, framed=False, gvrsn=V2))
        registrar = Registrar(rgy=issuer.rgy)
        registries, nodes = [], []
        for number in range(count):
            registry = registrar.makeRegistry(name=f"registry{number}", prefix=issuer.hab.pre)
            event = issuer.rgy.store.event(registry.regk)
            transfer(issuer, issuee, registry, event)
            registries.append(registry)
            nodes.append(acdcmap(israid=issuer.hab.pre, iseaid=issuee.hab.pre,
                regid=registry.regk, attribute=dict(d="", role=f"role{number}")))
        if count > 1:
            nodes[0] = acdcmap(israid=issuer.hab.pre, iseaid=issuee.hab.pre,
                regid=registries[0].regk, attribute=dict(d="", role="root"),
                edge=dict(d="", **{f"child{n}": dict(d="", n=node.said, o="E1E")
                                     for n, node in enumerate(nodes[1:])}))
        plan = [[nodes[0].schema["$id"], "/", []]] + [
            [node.schema["$id"], f"/e/child{n}/_/", []] for n, node in enumerate(nodes[1:])]
        prior = {}
        if opener == "apply":
            application, atc = apply(hab=issuee.hab, recp=issuer.hab.pre, message="apply",
                                     modifiers=dict(dp=[plan]))
            for side in sides:
                receive(side, application.raw + atc)
            prior["apply"] = application
        message, atc = grant(hab=issuer.hab, recp=issuee.hab.pre, message="issue",
                             origin=nodes[0], artifacts=nodes[1:] or None,
                             modifiers=dict(dp=[plan]), **prior)
        xid = message.said if message.ilk == "xip" else message.ked["x"]
        for side in sides:
            receive(side, message.raw + atc)
            assert side.hby.db.epse.get((message.said,)) is not None
            assert side.hby.db.exns.get((message.said,)) is None
            if approve_issuer if side is issuer else approve_issuee:
                assert side.dh.approve(message.said) == xid
        yield SimpleNamespace(issuer=issuer, issuee=issuee, registrar=registrar,
                              registries=registries, nodes=nodes, grant=message,
                              xid=xid, prior=prior)


def receive(side, raw):
    ims = bytearray(raw)
    side.psr.parse(ims=ims, framed=False)
    assert not ims


def transfer(issuer, issuee, registry, event):
    """Commit a real KEL anchor, then deliver KEL and TEL bytes to the peer."""
    anchor = issuer.hab.interact(data=[dict(i=registry.regk, s=event.sad["n"], d=event.said)],
                                 framed=False, gvrsn=V2)
    assert registry.anchorMsg(event.said)
    receive(issuee, anchor)
    anchorSerder = SerderKERI(raw=anchor)
    receive(issuee, messagize(serder=event,
        bonds=[SealSource(s=anchorSerder.snh, d=anchorSerder.said)], gvrsn=V2))
    assert issuee.rgy.store.headEvent(registry.regk).said == event.said


def roots(side, setup):
    return [side.hab.mgr.getRegistryRoot(side.hab.pre, reg.regk) for reg in setup.registries]


def test_pending_dh_issue_and_admit():
    with parties(count=2) as setup:
        issuer, issuee, message = setup.issuer, setup.issuee, setup.grant
        assert not issuer.dh.peerQueried(setup.xid) and not issuee.dh.peerQueried(setup.xid)
        with pytest.raises(ValidationError, match="no local approval"):
            issuee.dh.peerQueried(Diger(ser=b"unapproved").qb64)
        stream = issuer.dh.start(message.said)
        assert issuer.dh.start(message.said) == stream
        receive(issuee, stream)
        assert issuee.dh.peerQueried(setup.xid) and not issuer.dh.peerQueried(setup.xid)
        response = issuee.dh.cues.popleft()["msg"]
        receive(issuer, response)
        assert issuer.dh.peerQueried(setup.xid)
        assert issuer.dh.complete(message.said) and issuee.dh.complete(message.said)
        assert [root.qb64 for root in roots(issuer, setup)] == [root.qb64 for root in roots(issuee, setup)]
        assert not issuer.dh._operations[message.said]["private"]
        # The issuee keeps its keys until a BUP shows which query the issuer used.
        assert issuee.dh._operations[message.said]["private"]
        # KRAM may suppress duplicate delivery; the owner still returns exact bytes.
        assert issuer.dh.start(message.said) == stream
        early, atc = admit(hab=issuee.hab, message="premature", grant=message)
        receive(issuee, early.raw + atc)
        assert issuee.hby.db.exns.get((early.said,)) is None
        nests = []
        for registry, node, root in zip(setup.registries, setup.nodes, roots(issuer, setup)):
            opening, event = setup.registrar.issue(registry, acdc=node, salt=root.qb64)
            transfer(issuer, issuee, registry, event)
            # The holder derives the opening itself from its retained root.
            localRoot = issuee.hab.mgr.getRegistryRoot(issuee.hab.pre, registry.regk)
            recovered = Blinder.unblind(said=event.sad["b"],
                uuid=Blinder.makeUUID(salt=localRoot.qb64, sn=1), acdc=node.said, states=["issued"])
            assert recovered.qb64 == opening.qb64
            nests.append(_normalizeNodeStream(messagize(serder=node, bonds=[recovered.data], gvrsn=V2)))
        issued = _sign(hab=issuer.hab, serder=message, nests=nests)
        for side in (issuer, issuee):
            # KRAM still refuses duplicate wire delivery with new openings.
            receive(side, issued)
            assert side.hby.db.exns.get((message.said,)) is None
            assert side.dh.finish(message.said) is True
            assert not side.dh._operations[message.said]["private"]
            assert not side.dh._operations[message.said]["candidates"]
            assert side.hby.db.exns.get((message.said,)).raw == message.raw
            assert side.hby.db.epse.get((message.said,)) is None
            for node in setup.nodes:
                assert side.hby.db.exrs.get((message.said, node.said)).state == "issued"
        final, atc = admit(hab=issuee.hab, message="verified", grant=message)
        receive(issuer, final.raw + atc)
        assert issuer.hby.db.exns.get((final.said,)) is not None
        with pytest.raises(ValidationError):
            issuer.dh.start(message.said)


def test_chain_deadline_follows_prior_to_the_opener_window():
    """Every chain message shares its opener's xdt + xl, even after KRAM pruning."""
    with parties(opener="apply") as setup:
        application = setup.prior["apply"]
        expected = (helping.fromIso8601(application.stamp)
                    + timedelta(milliseconds=300000))  # "~" policy xl
        for side in (setup.issuer, setup.issuee):
            assert side.exc.chainDeadline(application) == expected
            assert side.exc.chainDeadline(setup.grant) == expected
        # A received opener's accepted row and the configured policy agree.
        issuer = setup.issuer
        assert issuer.hby.db.kramTMSC.get(
            keys=(application.pre, application.said, application.said)).rdt
        issuer.hby.db.kramTMSC.rem(keys=(application.pre, application.said, application.said))
        assert issuer.exc.chainDeadline(setup.grant) == expected
        # A missing prior is a broken chain, not a fresh opener.
        orphan, _ = admit(hab=setup.issuee.hab, message="orphan", grant=setup.grant)
        assert issuer.hby.db.exns.get((setup.grant.said,)) is None
        assert issuer.exc.chainDeadline(orphan) is None
    with parties() as setup:
        for side in (setup.issuer, setup.issuee):
            assert (side.exc.chainDeadline(setup.grant)
                    == side.exc.exchangeDeadline(setup.grant) is not None)


def test_kram_off_grant_has_no_live_dh_authority():
    """Without an accepted KRAM transaction, an approved Grant cannot start DH."""
    with parties(False, approve_issuee=False, approve_issuer=False) as setup:
        for side in (setup.issuer, setup.issuee):
            assert side.exc.exchangeDeadline(setup.grant) is None
            with pytest.raises(ValidationError, match="unavailable, terminated or expired"):
                side.dh.approve(setup.grant.said)
            assert roots(side, setup) == [None]


def resign(side, message, index=None):
    if index is None:
        return side.hab.endorse(message, last=False, gvrsn=V2)
    signatures = side.hab.sign(ser=message.raw, indexed=True)
    return messagize(serder=message, tsgs=[(side.hab.kever.prefixer,
        Number(sn=side.hab.kever.lastEst.s), Diger(qb64=side.hab.kever.lastEst.d),
        [signatures[index]])], gvrsn=V2)


@pytest.mark.parametrize("fault", ["sender", "scope", "shape", "return-route", "forged",
    "partial", "low-order-last", "malformed-last", "expired", "abandoned", "restarted", "root", "xid", "recipient"])
def test_query_refusals_write_no_roots(fault, fakeHelpingClock):
    with parties(count=2) as setup:
        issuer, issuee = setup.issuer, setup.issuee
        original = SerderKERI(raw=issuer.dh.start(setup.grant.said))
        sad = deepcopy(original.sad)
        signing = issuer
        registry = setup.registries[-1].regk
        if fault == "sender":
            sad["i"] = issuee.hab.pre
            signing = issuee
        elif fault == "scope":
            sad["q"]["pk"].pop(registry)
        elif fault == "shape":
            sad["q"]["grant"] = setup.grant.said
        elif fault == "xid":
            sad["q"]["x"] = Diger(ser=b"another transaction").qb64
        elif fault == "recipient":
            # Even a fully signed query cannot be used by the wrong local role.
            issuee.kvy.qvy = issuer.dh
        elif fault == "return-route":
            sad["rr"] = "/other"
        elif fault == "forged":
            signing = issuee
        elif fault == "low-order-last":
            sad["q"]["pk"][registry] = Matter(raw=bytes(32), code=MtrDex.X25519).qb64
        elif fault == "malformed-last":
            sad["q"]["pk"][registry] = Diger(ser=b"not a public key").qb64
        elif fault == "expired":
            fakeHelpingClock.advance(seconds=301)
            sad["dt"] = helping.nowIso8601()  # Fresh auxiliary message, expired Grant.
        elif fault == "abandoned":
            issuee.dh.abandon(setup.grant.said)
        elif fault == "restarted":
            issuee.dh = issuee.kvy.qvy = Dhke(issuee.hab, issuee.exc)
        elif fault == "root":
            issuee.hab.mgr.putRegistryRoot(issuee.hab.pre, registry, Salter())
        message = SerderKERI(sad=sad, makify=True)
        receive(issuee, resign(signing, message, 0 if fault == "partial" else None))
        assert not issuee.dh.cues
        assert all(root is None for root in roots(issuee, setup)[:1])
        if fault != "root":
            assert all(root is None for root in roots(issuee, setup))


@pytest.mark.parametrize("fault", ["sender", "scope", "forged", "partial", "low-order-last",
                                    "expired", "abandoned", "restarted"])
def test_reply_refusals_write_no_roots(fault, fakeHelpingClock):
    with parties(count=2) as setup:
        issuer, issuee = setup.issuer, setup.issuee
        receive(issuee, issuer.dh.start(setup.grant.said))
        original = SerderKERI(raw=issuee.dh.cues.popleft()["msg"])
        sad = deepcopy(original.sad)
        signing = issuee
        if fault == "sender":
            sad["i"] = issuer.hab.pre
            signing = issuer
        elif fault == "scope":
            sad["a"]["pk"].pop(setup.registries[-1].regk)
        elif fault == "forged":
            signing = issuer
        elif fault == "low-order-last":
            sad["a"]["pk"][setup.registries[-1].regk] = Matter(raw=bytes(32), code=MtrDex.X25519).qb64
        elif fault == "expired":
            fakeHelpingClock.advance(seconds=301)
            sad["dt"] = helping.nowIso8601()  # Fresh auxiliary message, expired Grant.
        elif fault == "abandoned":
            issuer.dh.abandon(setup.grant.said)
        elif fault == "restarted":
            issuer.dh = Dhke(issuer.hab, issuer.exc)
            issuer.hby.rtr.routes[-1].resource = issuer.dh
        receive(issuer, resign(signing, SerderKERI(sad=sad, makify=True),
                               0 if fault == "partial" else None))
        assert all(root is None for root in roots(issuer, setup))


def held(side):
    """Every query that waits for this side's consent, with its (receiver, x, digest) key."""
    return list(side.hby.db.dhqs.getTopItemIter())


def heldBody(side):
    """The body of the only held query."""
    ((_, record),) = held(side)
    return Dhke._parse(record.msg)[0].raw


def restart(side):
    """A new process: the same stores, and none of the old owner's memory."""
    old = side.dh
    side.dh = side.kvy.qvy = Dhke(side.hab, side.exc)
    for route in side.hby.rtr.routes:
        if route.resource is old:
            route.resource = side.dh


def kramRows(side, author, message):
    """Every replay marker and partial signature KRAM keeps for one message."""
    db, key = side.hby.db, (author.hab.pre, message.said)
    return [row for row in (db.kramMSGC.get(key), db.kramPMKM.get(key), *db.kramPMKS.get(key))
            if row is not None]


def establishmentGroup(hab, sigers):
    """The one attachment form of an auxiliary message: -C## -X## pre snu dig -K## sigs."""
    group = Counter.enclose(qb64=b"".join(siger.qb64b for siger in sigers),
                            code=Codens.ControllerIdxSigs, version=V2)
    est = hab.kever.lastEst
    group = hab.kever.prefixer.qb64b + Number(sn=est.s).qb64b + est.d.encode() + group
    group = Counter.enclose(qb64=group, code=Codens.TransIdxSigGroups, version=V2)
    return bytes(Counter.enclose(qb64=group, code=Codens.AttachmentGroup, version=V2))


def test_query_carries_one_establishment_signature_group():
    with parties() as setup:
        issuer = setup.issuer
        stream = issuer.dh.start(setup.grant.said)
        qry = SerderKERI(raw=stream)
        wanted = establishmentGroup(issuer.hab, issuer.hab.sign(qry.raw))
        assert stream[qry.size:] == wanted
        assert wanted.startswith(b"-C") and wanted[4:6] == b"-X"


def test_query_signed_with_the_last_establishment_form_is_refused():
    with parties() as setup:
        issuer, issuee = setup.issuer, setup.issuee
        qry = SerderKERI(raw=issuer.dh.start(setup.grant.said))
        sigers = issuer.hab.sign(qry.raw)
        with pytest.raises(MissingSignatureError, match="establishment"):
            issuee.dh.processQuery(qry, lsgs=[(issuer.hab.kever.prefixer, sigers)])
        receive(issuee, issuer.hab.endorse(qry, last=True, gvrsn=V2))
        assert not issuee.dh.cues and roots(issuee, setup) == [None]


def test_message_with_a_foreign_signature_is_refused():
    with parties() as setup:
        issuer, issuee = setup.issuer, setup.issuee

        def bothSign(message):
            groups = [(hab.kever.prefixer, Number(sn=hab.kever.lastEst.s),
                       Diger(qb64=hab.kever.lastEst.d), hab.sign(message.raw))
                      for hab in (issuer.hab, issuee.hab)]
            return messagize(message, tsgs=groups, gvrsn=V2)

        stream = issuer.dh.start(setup.grant.said)
        receive(issuee, bothSign(SerderKERI(raw=stream)))
        assert not issuee.dh.cues
        receive(issuee, stream)
        response = issuee.dh.cues.popleft()["msg"]
        receive(issuer, bothSign(SerderKERI(raw=response)))
        assert roots(issuer, setup) == [None]
        receive(issuer, response)
        assert roots(issuer, setup) != [None]


def test_message_with_attached_evidence_is_refused():
    """DH messages carry keys and signatures only; evidence belongs to unblind."""
    with parties() as setup:
        issuer, issuee = setup.issuer, setup.issuee
        proof = Blinder.blind(acdc=setup.nodes[0].said, state="issued")

        def withProof(side, message):
            est = side.hab.kever.lastEst
            group = (side.hab.kever.prefixer, Number(sn=est.s), Diger(qb64=est.d),
                     side.hab.sign(message.raw))
            return messagize(message, tsgs=[group], bonds=[proof.data], gvrsn=V2)

        stream = issuer.dh.start(setup.grant.said)
        receive(issuee, withProof(issuer, SerderKERI(raw=stream)))
        assert not issuee.dh.cues
        receive(issuee, stream)
        response = issuee.dh.cues.popleft()["msg"]
        receive(issuer, withProof(issuee, SerderKERI(raw=response)))
        assert roots(issuer, setup) == [None]
        receive(issuer, response)
        assert roots(issuer, setup) != [None]


def test_each_registry_and_each_party_needs_its_own_key():
    with parties(count=2) as setup:
        issuer, issuee = setup.issuer, setup.issuee
        stream = issuer.dh.start(setup.grant.said)
        qry = SerderKERI(raw=stream)
        first, second = (registry.regk for registry in setup.registries)
        sad = deepcopy(qry.sad)
        sad["q"]["pk"][second] = sad["q"]["pk"][first]
        receive(issuee, resign(issuer, SerderKERI(sad=sad, makify=True)))
        assert not issuee.dh.cues
        receive(issuee, stream)
        rpy = SerderKERI(raw=issuee.dh.cues.popleft()["msg"])
        sad = deepcopy(rpy.sad)
        sad["a"]["pk"][second] = qry.sad["q"]["pk"][second]
        receive(issuer, resign(issuee, SerderKERI(sad=sad, makify=True)))
        assert roots(issuer, setup) == [None, None]


def test_peer_query_and_reply_need_one_complete_delivery():
    """KRAM checks a peer's DH messages for time and threshold but stores nothing."""
    with parties(True, approve_issuee=False) as setup:
        issuer, issuee = setup.issuer, setup.issuee
        stream = issuer.dh.start(setup.grant.said)
        qry = SerderKERI(raw=stream)
        for index in (0, 1):
            receive(issuee, resign(issuer, qry, index))
        assert held(issuee) == []  # Two partial deliveries never add up.
        receive(issuee, stream)
        assert held(issuee) and not issuee.dh.cues and roots(issuee, setup) == [None]
        assert issuee.dh.approve(setup.grant.said) == setup.xid
        response = issuee.dh.cues.popleft()["msg"]
        rpy = SerderKERI(raw=response)
        for index in (0, 1):
            receive(issuer, resign(issuee, rpy, index))
        assert roots(issuer, setup) == [None]
        receive(issuer, response)
        assert roots(issuer, setup)[0].qb64 == roots(issuee, setup)[0].qb64
        assert kramRows(issuee, issuer, qry) == kramRows(issuer, issuee, rpy) == []


def test_every_copy_of_the_query_gets_the_same_reply_while_the_grant_lives(fakeHelpingClock):
    with parties() as setup:
        issuer, issuee = setup.issuer, setup.issuee
        stream = issuer.dh.start(setup.grant.said)
        receive(issuee, stream)
        response = issuee.dh.cues.popleft()["msg"]
        for _ in range(12):  # No count ends this; only the Grant's end does.
            fakeHelpingClock.advance(seconds=24)
            receive(issuee, stream)
            assert issuee.dh.cues.popleft() == dict(kin="reply", dest=issuer.hab.pre, msg=response)
            assert not issuee.dh.cues
        fakeHelpingClock.advance(seconds=12)
        receive(issuee, stream)
        assert not issuee.dh.cues


def test_held_query_waits_for_approval_as_long_as_its_grant(fakeHelpingClock):
    with parties(approve_issuee=False) as setup:
        issuer, issuee = setup.issuer, setup.issuee
        stream = issuer.dh.start(setup.grant.said)
        receive(issuee, stream)
        first = held(issuee)
        assert [keys[:2] for keys, _ in first] == [(issuee.hab.pre, setup.xid)]
        fakeHelpingClock.advance(seconds=290)
        receive(issuee, stream)
        assert held(issuee) == first  # A repeat changes nothing.
        assert not issuee.dh.cues and roots(issuee, setup) == [None]
        issuee.dh.approve(setup.grant.said)
        response = issuee.dh.cues.popleft()
        assert response["kin"] == "reply" and not issuee.dh.cues
        receive(issuer, response["msg"])
        assert roots(issuer, setup)[0].qb64 == roots(issuee, setup)[0].qb64


def test_held_query_ends_with_its_grant(fakeHelpingClock):
    with parties(approve_issuee=False) as setup:
        issuer, issuee = setup.issuer, setup.issuee
        stream = issuer.dh.start(setup.grant.said)
        receive(issuee, stream)
        fakeHelpingClock.advance(seconds=300)
        receive(issuee, stream)
        with pytest.raises(ValidationError, match="unavailable, terminated or expired"):
            issuee.dh.approve(setup.grant.said)
        assert not issuee.dh.cues and roots(issuee, setup) == [None]


def test_query_under_an_unseen_rotation_asks_for_the_next_sender_event():
    with parties() as setup:
        issuer, issuee = setup.issuer, setup.issuee
        qry = SerderKERI(raw=issuer.dh.start(setup.grant.said))
        known = issuee.hby.kevers[issuer.hab.pre].sn
        rotation = issuer.hab.rotate(framed=False, gvrsn=V2)
        wire = issuer.hab.endorse(qry, last=False, gvrsn=V2)
        receive(issuee, wire)
        (asked,) = keyStateRequests(issuee)
        assert asked["dest"] == issuer.hab.pre
        assert SerderKERI(raw=asked["msg"]).sad["q"]["fn"] == f"{known + 1:x}"
        issuee.dh.cues.clear()
        receive(issuee, rotation)
        issuee.dh.readHeld()  # The query waited, so its sender need not repeat it.
        assert issuee.dh.cues.popleft()["kin"] == "reply" and held(issuee) == []


def test_same_operation_conflict_and_local_approval(fakeHelpingClock):
    with parties() as setup:
        issuer, issuee, grantSaid = setup.issuer, setup.issuee, setup.grant.said
        outsider = issuee.hby.makeHab(name="outsider")
        with pytest.raises(ValidationError, match="not a DH party"):
            Dhke(outsider, issuee.exc).approve(grantSaid)
        qry = SerderKERI(raw=issuer.dh.start(grantSaid))
        receive(issuee, resign(issuer, qry))
        response = issuee.dh.cues.popleft()["msg"]
        previous = roots(issuee, setup)[0].qb64
        changed = deepcopy(qry.sad)
        changed["q"]["pk"][setup.registries[0].regk] = generateKeyPair()[1]
        receive(issuee, resign(issuer, SerderKERI(sad=changed, makify=True)))
        assert not issuee.dh.cues and roots(issuee, setup)[0].qb64 == previous
        # An exact repeat gets the first reply again, byte for byte.
        receive(issuee, resign(issuer, qry))
        assert issuee.dh.cues.popleft()["msg"] == response
        assert not issuee.dh.cues and roots(issuee, setup)[0].qb64 == previous
        assert issuee.dh._operations[grantSaid]["reply"] == response
        fakeHelpingClock.advance(seconds=301)
        receive(issuee, resign(issuer, qry))
        assert not issuee.dh.cues
        with pytest.raises(ValidationError):
            issuer.dh.start(grantSaid)


@pytest.mark.parametrize("fault", ["revoked", "placeholder", "wrong-target", "signatures", "expired", "terminated"])
def test_finish_refuses_without_mutating_pending_evidence(fault, fakeHelpingClock):
    with parties(True, count=2) as setup:
        issuer, issuee = setup.issuer, setup.issuee
        receive(issuee, issuer.dh.start(setup.grant.said))
        receive(issuer, issuee.dh.cues.popleft()["msg"])
        for index, (registry, node, root) in enumerate(zip(setup.registries, setup.nodes, roots(issuer, setup))):
            state = "issued"
            if index == 1 and fault == "revoked":
                state = "revoked"
            if index == 1 and fault == "wrong-target":
                node = acdcmap(israid=issuer.hab.pre, iseaid=issuee.hab.pre,
                               regid=registry.regk, attribute=dict(d="", role="unrelated"))
            _, event = setup.registrar.issue(registry, acdc=node, state=state, salt=root.qb64)
            transfer(issuer, issuee, registry, event)
            if index == 1 and fault == "placeholder":
                _, event = setup.registrar.vacate(registry, salt=root.qb64)
                transfer(issuer, issuee, registry, event)
        if fault == "signatures":
            issuee.hby.db.esigs.trim(keys=(setup.grant.said,))
        elif fault == "expired":
            fakeHelpingClock.advance(seconds=301)
        elif fault == "terminated":
            # Model the accepted terminal index supplied by the ordinary owner.
            issuee.hby.db.erpy.pin((setup.grant.said,), Diger(ser=b"accepted terminal reply"))
        before = issuee.hby.db.enst.get((setup.grant.said,))
        # Only an update that opens for nothing we were granted ends the round.
        isUnopenable = fault == "wrong-target"
        with pytest.raises(HeadUnopenableError if isUnopenable else ValidationError) as refusal:
            issuee.dh.finish(setup.xid)
        assert isinstance(refusal.value, HeadUnopenableError) is isUnopenable
        assert [cue["kin"] for cue in issuee.dh.cues] == (["spurn"] if isUnopenable else [])
        assert issuee.hby.db.enst.get((setup.grant.said,)) == before
        assert issuee.hby.db.exns.get((setup.grant.said,)) is None
        assert list(issuee.hby.db.exrs.getTopItemIter(keys=(setup.grant.said,))) == []


def test_apply_xid_and_second_grant_cannot_replace_approval():
    with parties(opener="apply") as setup:
        issuer, issuee = setup.issuer, setup.issuee
        assert setup.xid != setup.grant.said
        original = issuer.dh.start(setup.grant.said)
        assert SerderKERI(raw=original).sad["q"]["x"] == setup.xid
        alternative, atc = grant(hab=issuer.hab, recp=issuee.hab.pre,
            message="different Grant", origin=setup.nodes[0], **setup.prior)
        for side in (issuer, issuee):  # The first Grant has the round, on both sides.
            receive(side, alternative.raw + atc)
            assert side.hby.db.epse.get((alternative.said,)) is None
            with pytest.raises(ValidationError, match="requires a pending Grant"):
                side.dh.approve(alternative.said)
        receive(issuee, original)
        receive(issuer, issuee.dh.cues.popleft()["msg"])
        assert issuer.dh.complete(setup.xid)
        assert roots(issuer, setup)[0].qb64 == roots(issuee, setup)[0].qb64


@pytest.mark.parametrize("action", ["forged", "duplicate", "poll"])
def test_post_bup_packet_or_poll_does_not_abandon_completion(action):
    with parties() as setup:
        issuer, issuee = setup.issuer, setup.issuee
        qry = SerderKERI(raw=issuer.dh.start(setup.grant.said))
        receive(issuee, resign(issuer, qry))
        receive(issuer, issuee.dh.cues.popleft()["msg"])
        _, event = setup.registrar.issue(setup.registries[0], acdc=setup.nodes[0],
                                         salt=roots(issuer, setup)[0].qb64)
        transfer(issuer, issuee, setup.registries[0], event)
        if action == "poll":
            assert issuee.dh.complete(setup.xid)
        else:
            receive(issuee, resign(issuee if action == "forged" else issuer, qry))
            assert not issuee.dh.cues
        assert issuee.dh.finish(setup.xid) is True


def test_dh_requires_encrypted_keeper_before_approval():
    with openHby(name="unencrypted-dh", base="test", version=V2) as hby:
        hab = hby.makeHab(name="unencrypted-dh")
        owner = Dhke(hab, Exchanger(hby=hby, handlers=[]))
        with pytest.raises(AuthError, match="encrypted, unlocked"):
            owner.approve(Diger(ser=b"unavailable Grant").qb64)
        assert owner._operations == {}


def redated(side, message, moment):
    """The same body with another date, signed again by its sender."""
    sad = deepcopy(message.sad)
    sad["dt"] = helping.toIso8601(moment)
    return resign(side, SerderKERI(sad=sad, makify=True))


@pytest.mark.parametrize("read, dated, accepted", [
    (200, 0, True),        # Read long after KRAM's own window for its date.
    (290, 100, True),
    (0, 0, True),          # The Grant's own date is inside.
    (0, -1, True),         # A sender's clock may be behind ours by KRAM's drift.
    (0, -1.001, False),
    (299.5, 299.999, True),
    (299.5, 300, False),   # The Grant's deadline is outside.
    (100, 101, True),      # Ahead of our clock by exactly KRAM's drift.
    (100, 101.001, False),
])
@pytest.mark.parametrize("kind", ["query", "reply"])
def test_the_grants_life_bounds_the_date_of_a_query_and_a_reply(
        kind, read, dated, accepted, fakeHelpingClock):
    with parties() as setup:
        issuer, issuee = setup.issuer, setup.issuee
        opened = helping.fromIso8601(setup.grant.stamp)
        stream = issuer.dh.start(setup.grant.said)
        sender, receiver = issuer, issuee
        if kind == "reply":
            receive(issuee, stream)
            stream = issuee.dh.cues.popleft()["msg"]
            sender, receiver = issuee, issuer
        fakeHelpingClock.advance(milliseconds=read * 1000)
        receive(receiver, redated(sender, SerderKERI(raw=stream),
                                  opened + timedelta(seconds=dated)))
        assert receiver.dh.peerQueried(setup.xid) is accepted
        assert (roots(receiver, setup) != [None]) is accepted


@pytest.mark.parametrize("kind", ["query", "reply"])
@pytest.mark.parametrize("fault", ["wrong-party", "unknown-grant", "ended-grant"])
def test_only_the_right_party_of_a_live_grant_is_answered(kind, fault, fakeHelpingClock):
    with parties() as setup:
        issuer, issuee = setup.issuer, setup.issuee
        stream = issuer.dh.start(setup.grant.said)
        sender, receiver = issuer, issuee
        if kind == "reply":
            receive(issuee, stream)
            stream = issuee.dh.cues.popleft()["msg"]
            sender, receiver = issuee, issuer
        message = SerderKERI(raw=stream)
        sad = deepcopy(message.sad)
        if fault == "wrong-party":
            sender = receiver
            sad["i"] = sender.hab.pre
        elif fault == "unknown-grant":
            sad["q" if kind == "query" else "a"]["x"] = Diger(ser=b"another Grant").qb64
        fakeHelpingClock.advance(seconds=300 if fault == "ended-grant" else 100)
        message = SerderKERI(sad=sad, makify=True)
        assert receiver.dh.window(message) is None
        receive(receiver, resign(sender, message))
        assert not receiver.dh.cues and roots(receiver, setup) == [None]
        assert not receiver.dh.peerQueried(setup.xid)


@pytest.mark.parametrize("kind", ["query", "reply"])
def test_a_long_window_still_removes_a_superseded_sender_group(kind, fakeHelpingClock):
    """Only the date check is skipped: signatures by rotated-out keys stay refused."""
    with parties() as setup:
        issuer, issuee = setup.issuer, setup.issuee
        stream = issuer.dh.start(setup.grant.said)
        sender, receiver = issuer, issuee
        if kind == "reply":
            receive(issuee, stream)
            stream = issuee.dh.cues.popleft()["msg"]
            sender, receiver = issuee, issuer
        message = SerderKERI(raw=stream)
        fakeHelpingClock.advance(seconds=200)
        receive(receiver, sender.hab.rotate(framed=False, gvrsn=V2))
        receive(receiver, stream)
        assert not receiver.dh.peerQueried(setup.xid) and roots(receiver, setup) == [None]
        receive(receiver, resign(sender, message, 0))  # Nor may a threshold be missed.
        assert not receiver.dh.peerQueried(setup.xid)
        receive(receiver, resign(sender, message))
        assert receiver.dh.peerQueried(setup.xid) and roots(receiver, setup) != [None]
        assert kramRows(receiver, sender, message) == []


def copies(side, clock, seconds):
    """Run the resend step once a second; return (second, cue) of every cue."""
    seen = []
    for second in range(1, seconds + 1):
        clock.advance(seconds=1)
        side.dh.resend()
        while side.dh.cues:
            seen.append((second, side.dh.cues.popleft()))
    return seen


def test_the_one_signed_query_is_repeated_at_a_doubling_interval(fakeHelpingClock, monkeypatch):
    assert (dhking.FirstResendGap, dhking.MaxResendGap) == (1, 3600)
    monkeypatch.setattr(dhking, "MaxResendGap", 60)
    with parties() as setup:
        issuer = setup.issuer
        stream = issuer.dh.start(setup.grant.said)
        issuer.dh.resend()
        assert not issuer.dh.cues  # The caller has just sent the first copy.
        seen = copies(issuer, fakeHelpingClock, 400)
        # Gaps 1, 2, 4, 8, 16, 32, then 60 each time, and none after the Grant's 300 s.
        assert [second for second, _ in seen] == [1, 3, 7, 15, 31, 63, 123, 183, 243]
        assert all(cue == dict(kin="query", dest=setup.issuee.hab.pre, msg=stream)
                   for _, cue in seen)
        assert not hasattr(issuer.dh, "requery")


def test_repeats_stop_at_the_reply_and_do_not_pile_up(fakeHelpingClock):
    with parties() as setup:
        issuer, issuee = setup.issuer, setup.issuee
        stream = issuer.dh.start(setup.grant.said)
        for _ in range(20):  # Nothing drains the cues meanwhile.
            fakeHelpingClock.advance(seconds=1)
            issuer.dh.resend()
        assert list(issuer.dh.cues) == [dict(kin="query", dest=issuee.hab.pre, msg=stream)]
        receive(issuee, issuer.dh.cues.popleft()["msg"])
        receive(issuer, issuee.dh.cues.popleft()["msg"])
        assert issuer.dh.complete(setup.xid)
        assert copies(issuer, fakeHelpingClock, 100) == []
        issuee.dh.resend()
        assert not issuee.dh.cues  # The issuee has no query of its own.


def test_a_rotated_issuer_signs_the_same_query_again_behind_its_kel(fakeHelpingClock):
    with parties() as setup:
        issuer, issuee = setup.issuer, setup.issuee
        stream = issuer.dh.start(setup.grant.said)
        copies(issuer, fakeHelpingClock, 100)
        issuer.hab.rotate(framed=False, gvrsn=V2)
        issuer.dh.resend()  # At once, although the next copy was due much later.
        kel, again = issuer.dh.cues.popleft(), issuer.dh.cues.popleft()
        assert not issuer.dh.cues
        assert kel["kin"] == "kel" and again["kin"] == "query"
        assert again["msg"] != stream
        assert SerderKERI(raw=again["msg"]).raw == SerderKERI(raw=stream).raw
        assert issuer.dh.start(setup.grant.said) == again["msg"]
        assert copies(issuer, fakeHelpingClock, 3) == [(1, again), (3, again)]
        receive(issuee, kel["msg"])
        receive(issuee, again["msg"])
        receive(issuer, issuee.dh.cues.popleft()["msg"])
        assert issuer.dh.complete(setup.xid) and issuee.dh.complete(setup.xid)


def reopen(setup):
    """The issuer starts over with the same Grant, as upstream does after its own expiry.

    Upstream stores no query, so what this fork stored has to go first.
    """
    issuer = setup.issuer
    for keys, stored in list(issuer.hby.db.dhrd.getTopItemIter()):
        stored.query = ""
        issuer.hby.db.dhrd.pin(keys=keys, val=stored)
    issuer.hab.mgr.remDhKeys(issuer.hab.pre, setup.xid)
    restart(issuer)
    issuer.dh.approve(setup.grant.said)
    return issuer.dh.start(setup.grant.said)


@pytest.mark.parametrize("before", [0, 1, 4])
def test_three_later_queries_may_replace_the_first(before, fakeHelpingClock):
    """``before`` of the four queries arrive before consent; the limit covers both sides of it."""
    with parties(approve_issuee=False) as setup:
        issuer, issuee = setup.issuer, setup.issuee
        streams = []
        for _ in range(5):
            streams.append(reopen(setup))
            fakeHelpingClock.advance(seconds=10)
        *allowed, excess = streams
        if before == 0:
            issuee.dh.approve(setup.grant.said)
        replies = []
        for number, stream in enumerate(allowed, 1):
            receive(issuee, stream)
            if number == before:
                assert not issuee.dh.cues
                issuee.dh.approve(setup.grant.said)
            replies.extend(cue["msg"] for cue in issuee.dh.cues)
            issuee.dh.cues.clear()
        assert len(replies) == 5 - max(before, 1) and len(set(replies)) == 1
        for refused in (excess, allowed[0]):  # One too many, and an older one replayed.
            receive(issuee, refused)
            assert not issuee.dh.cues
        receive(issuee, allowed[-1])
        assert issuee.dh.cues.popleft()["msg"] == replies[0]


def test_an_older_query_cannot_replace_the_held_one(fakeHelpingClock):
    with parties(approve_issuee=False) as setup:
        issuee = setup.issuee
        older = reopen(setup)
        fakeHelpingClock.advance(seconds=10)
        newer = reopen(setup)
        receive(issuee, newer)
        receive(issuee, older)
        assert heldBody(issuee) == SerderKERI(raw=newer).raw


@pytest.mark.parametrize("used", [0, 1, 2])
def test_the_bup_selects_the_root_of_the_query_the_issuer_used(used, fakeHelpingClock):
    with parties() as setup:
        issuer, issuee = setup.issuer, setup.issuee
        streams, owners = [], []
        for _ in range(3):
            streams.append(reopen(setup))
            owners.append(issuer.dh)
            fakeHelpingClock.advance(seconds=10)
        for stream in streams:
            receive(issuee, stream)
            response = issuee.dh.cues.popleft()["msg"]
        issuer.kvy.qvy = issuer.dh = owners[used]
        for route in issuer.hby.rtr.routes:
            if route.resource in owners:
                route.resource = issuer.dh
        receive(issuer, response)
        root = roots(issuer, setup)[0].qb64
        assert (roots(issuee, setup)[0].qb64 == root) is (used == 2)
        _, event = setup.registrar.issue(setup.registries[0], acdc=setup.nodes[0], salt=root)
        transfer(issuer, issuee, setup.registries[0], event)
        assert issuee.dh.finish(setup.xid) is True
        assert roots(issuee, setup)[0].qb64 == root
        assert not issuee.dh._operations[setup.xid]["private"]
        fakeHelpingClock.advance(seconds=1)
        # The BUP confirmed the round, so no later query replaces anything.
        receive(issuee, redated(issuer, SerderKERI(raw=streams[used]), helping.nowUTC()))
        assert not issuee.dh.cues and roots(issuee, setup)[0].qb64 == root


def test_resend_runs_as_a_doer_beside_the_loop_that_drains_cues(fakeHelpingClock):
    with parties() as setup:
        issuer = setup.issuer
        stream = issuer.dh.start(setup.grant.said)
        doist = doing.Doist(limit=0.0, tock=0.03125, real=False,
                            doers=[doing.doify(issuer.dh.resendDo)])
        doist.enter()
        doist.recur()
        assert not issuer.dh.cues
        fakeHelpingClock.advance(seconds=1)
        doist.recur()
        doist.exit()
        assert issuer.dh.cues.popleft()["msg"] == stream


def test_a_held_query_survives_a_restart(fakeHelpingClock):
    with parties(approve_issuee=False) as setup:
        issuer, issuee = setup.issuer, setup.issuee
        stream = issuer.dh.start(setup.grant.said)
        receive(issuee, stream)
        fakeHelpingClock.advance(seconds=200)
        restart(issuee)
        assert heldBody(issuee) == SerderKERI(raw=stream).raw
        issuee.dh.approve(setup.grant.said)
        assert held(issuee) == []
        receive(issuer, issuee.dh.cues.popleft()["msg"])
        assert roots(issuer, setup)[0].qb64 == roots(issuee, setup)[0].qb64


def test_an_ended_grant_takes_its_held_query_from_the_store(fakeHelpingClock):
    with parties(approve_issuee=False) as setup:
        issuer, issuee = setup.issuer, setup.issuee
        stream = issuer.dh.start(setup.grant.said)
        receive(issuee, stream)
        fakeHelpingClock.advance(seconds=300)
        assert held(issuee)
        issuee.dh._dropEnded()
        assert held(issuee) == []


def rotated(issuer, stream):
    """Rotate; return the rotation and the same query signed by the new keys."""
    rotation = issuer.hab.rotate(framed=False, gvrsn=V2)
    return rotation, resign(issuer, SerderKERI(raw=stream))


def keyStateRequests(side):
    """Whatever this side would send to learn the sender's next key event."""
    return ([cue for cue in side.kvy.cues if cue["kin"] == "keystate"]
            + [cue for cue in side.kvy.kramer.cues if cue["kin"] == "keystate"]
            + [cue for cue in side.dh.cues if cue["kin"] == "logs"])


@pytest.mark.parametrize("known", ["before-consent", "after-consent"])
def test_a_query_by_unseen_keys_is_held_unread_and_asks_nothing_before_consent(known, fakeHelpingClock):
    with parties(approve_issuee=False) as setup:
        issuer, issuee = setup.issuer, setup.issuee
        rotation, wire = rotated(issuer, issuer.dh.start(setup.grant.said))
        receive(issuee, wire)
        ((_, record),) = held(issuee)
        assert record.unread and keyStateRequests(issuee) == []
        fakeHelpingClock.advance(seconds=200)
        issuee.dh.readHeld()
        assert keyStateRequests(issuee) == []
        if known == "before-consent":
            receive(issuee, rotation)
            issuee.dh.approve(setup.grant.said)
            assert keyStateRequests(issuee) == []
        else:
            issuee.dh.approve(setup.grant.said)
            issuee.dh.readHeld()  # The later passes wait; they do not ask again.
            (ask,) = keyStateRequests(issuee)
            assert ask["dest"] == issuer.hab.pre
            request = SerderKERI(raw=ask["msg"])
            assert request.route == "logs" and request.sad["q"]["fn"] == rotation_fn(rotation)
            issuee.dh.cues.clear()
            assert roots(issuee, setup) == [None]
            receive(issuee, rotation)
            issuee.dh.readHeld()
        response = issuee.dh.cues.popleft()
        assert response["kin"] == "reply" and held(issuee) == []
        receive(issuer, response["msg"])
        assert roots(issuer, setup)[0].qb64 == roots(issuee, setup)[0].qb64


def rotation_fn(rotation):
    """The first-seen number to ask from; this KEL has no recovery, so it equals ``s``."""
    return SerderKERI(raw=rotation).sad["s"]


@pytest.mark.parametrize("fault", ["forged", "superseded", "outside"])
def test_an_unread_query_is_authenticated_at_consent(fault, fakeHelpingClock):
    with parties(approve_issuee=False) as setup:
        issuer, issuee = setup.issuer, setup.issuee
        qry = SerderKERI(raw=issuer.dh.start(setup.grant.said))
        if fault == "outside":
            sad = deepcopy(qry.sad)
            sad["dt"] = "2020-01-01T00:00:00.000000+00:00"
            qry = SerderKERI(sad=sad, makify=True)
        forged = issuee.hab.sign(qry.raw)
        rotation, wire = rotated(issuer, qry.raw)
        if fault == "forged":
            est = issuer.hab.kever.lastEst
            wire = messagize(qry, tsgs=[(issuer.hab.kever.prefixer, Number(sn=est.s),
                                         Diger(qb64=est.d), forged)], gvrsn=V2)
        receive(issuee, wire)
        assert held(issuee)
        receive(issuee, rotation)
        if fault == "superseded":
            receive(issuee, issuer.hab.rotate(framed=False, gvrsn=V2))
        issuee.dh.approve(setup.grant.said)
        assert held(issuee) == [] and not issuee.dh.cues and roots(issuee, setup) == [None]


@pytest.mark.parametrize("case", [UnusableKeys[0], UnusableKeys[-1]], ids=lambda case: case["name"])
def test_an_unread_query_with_an_unusable_key_is_not_held(case, fakeHelpingClock):
    with parties(approve_issuee=False) as setup:
        issuer, issuee = setup.issuer, setup.issuee
        sad = deepcopy(SerderKERI(raw=issuer.dh.start(setup.grant.said)).sad)
        sad["q"]["pk"][setup.registries[0].regk] = case["qb64"]
        _, wire = rotated(issuer, SerderKERI(sad=sad, makify=True).raw)
        receive(issuee, wire)
        assert held(issuee) == [] and keyStateRequests(issuee) == []


def test_an_unread_query_never_displaces_a_proven_one(fakeHelpingClock):
    with parties(approve_issuee=False) as setup:
        issuer, issuee = setup.issuer, setup.issuee
        first = SerderKERI(raw=issuer.dh.start(setup.grant.said))
        known = issuer.hab.kever.lastEst
        old = [(issuer.hab.kever.prefixer, Number(sn=known.s), Diger(qb64=known.d),
                issuer.hab.sign(first.raw))]
        issuer.hab.rotate(framed=False, gvrsn=V2)
        unread = redated(issuer, first, helping.nowUTC() + timedelta(milliseconds=1))
        receive(issuee, unread)
        assert heldBody(issuee) == SerderKERI(raw=unread).raw
        receive(issuee, messagize(first, tsgs=old, gvrsn=V2))
        receive(issuee, unread)
        ((_, record),) = held(issuee)
        assert heldBody(issuee) == first.raw
        assert not record.unread and record.replacements == 0


@pytest.mark.parametrize("kind", [Kinds.cbor, Kinds.mgpk])
@pytest.mark.parametrize("consent", ["before", "after"])
def test_binary_queries_and_replies_are_accepted(kind, consent):
    with parties(approve_issuee=consent == "before") as setup:
        issuer, issuee = setup.issuer, setup.issuee

        def encoded(stream):
            sad = deepcopy(SerderKERI(raw=stream).sad)
            return SerderKERI(sad=sad, kind=kind, makify=True)

        qry = encoded(issuer.dh.start(setup.grant.said))
        assert qry.kind == kind
        receive(issuee, resign(issuer, qry))
        if consent == "after":
            assert heldBody(issuee) == qry.raw
            issuee.dh.approve(setup.grant.said)
        response = encoded(issuee.dh.cues.popleft()["msg"])
        receive(issuer, resign(issuee, response))
        assert roots(issuer, setup)[0].qb64 == roots(issuee, setup)[0].qb64


@pytest.mark.parametrize("consented", [False, True])
def test_a_spurn_of_the_pending_grant_ends_the_round(consented, fakeHelpingClock):
    with parties(approve_issuee=consented) as setup:
        issuer, issuee = setup.issuer, setup.issuee
        stream = issuer.dh.start(setup.grant.said)
        if not consented:
            receive(issuee, stream)
            assert held(issuee)
        refusal, atc = spurn(issuee.hab, message="no thank you", spurned=setup.grant)
        for side in (issuee, issuer):
            receive(side, refusal.raw + atc)
            assert side.hby.db.exns.get((refusal.said,)) is not None
            assert side.exc.pendingGrant(setup.grant.said, xid=setup.xid,
                sender=issuer.hab.pre, recipient=issuee.hab.pre) is None
        assert held(issuee) == []
        receive(issuee, stream)
        assert held(issuee) == [] and not issuee.dh.cues and roots(issuee, setup) == [None]
        with pytest.raises(ValidationError):
            issuee.dh.approve(setup.grant.said)
        assert copies(issuer, fakeHelpingClock, 10) == []


@pytest.mark.parametrize("fault", ["sender", "unsigned-grant"])
def test_only_the_recipient_may_spurn_an_authenticated_pending_grant(fault):
    with parties(approve_issuee=False) as setup:
        issuer, issuee = setup.issuer, setup.issuee
        refusal, atc = spurn(issuee.hab, message="no", spurned=setup.grant)
        if fault == "sender":
            sad = deepcopy(refusal.sad)
            sad["i"], sad["ri"] = issuer.hab.pre, issuee.hab.pre
            refusal = SerderKERI(sad=sad, makify=True)
            wire = resign(issuer, refusal)
        else:
            wire = refusal.raw + atc
            issuee.hby.db.esigs.trim(keys=(setup.grant.said,))
        receive(issuee, wire)
        assert issuee.hby.db.exns.get((refusal.said,)) is None
        assert issuee.hby.db.erpy.get((setup.grant.said,)) is None


def test_the_first_accepted_reply_fixes_the_round(fakeHelpingClock):
    with parties() as setup:
        issuer, issuee = setup.issuer, setup.issuee
        receive(issuee, issuer.dh.start(setup.grant.said))
        response = SerderKERI(raw=issuee.dh.cues.popleft()["msg"])
        receive(issuer, resign(issuee, response))
        first = roots(issuer, setup)[0].qb64
        fakeHelpingClock.advance(seconds=10)
        sad = deepcopy(response.sad)
        sad["a"]["pk"][setup.registries[0].regk] = generateKeyPair()[1]
        sad["dt"] = helping.nowIso8601()
        receive(issuer, resign(issuee, SerderKERI(sad=sad, makify=True)))
        assert roots(issuer, setup)[0].qb64 == first
        assert issuer.dh._operations[setup.xid]["peer"] == response.sad["a"]["pk"]


def unseenGroup(issuer, sigers, sn=99):
    """A signature group that names a sender establishment event nobody has seen."""
    return [(issuer.hab.kever.prefixer, Number(sn=sn), Diger(ser=b"no such event"), sigers)]


def forgedUnread(setup, message, milliseconds=1):
    """A query that anyone who knows ``x`` can make: new keys and a junk signature."""
    sad = deepcopy(message.sad)
    sad["dt"] = helping.toIso8601(helping.nowUTC() + timedelta(milliseconds=milliseconds))
    sad["q"]["pk"] = {registry.regk: generateKeyPair()[1] for registry in setup.registries}
    forged = SerderKERI(sad=sad, makify=True)
    junk = setup.issuee.hab.sign(forged.raw)
    return messagize(forged, tsgs=unseenGroup(setup.issuer, junk), gvrsn=V2)


def test_a_forged_unread_query_cannot_bring_a_second_reply_after_a_restart(fakeHelpingClock):
    with parties(approve_issuee=False) as setup:
        issuer, issuee = setup.issuer, setup.issuee
        stream = issuer.dh.start(setup.grant.said)
        receive(issuee, forgedUnread(setup, SerderKERI(raw=stream)))
        ((_, record),) = held(issuee)
        assert record.unread
        issuee.dh.approve(setup.grant.said)
        issuee.dh.cues.clear()  # The request for the key events that the forgery names.
        receive(issuee, stream)
        response = issuee.dh.cues.popleft()
        assert response["kin"] == "reply"
        root = roots(issuee, setup)[0].qb64
        assert held(issuee) == []  # The answered round has no use for another query.
        restart(issuee)
        receive(issuee, forgedUnread(setup, SerderKERI(raw=stream), 2))
        issuee.dh.approve(setup.grant.said)
        replies = [cue for cue in issuee.dh.cues if cue["kin"] == "reply"]
        assert replies == [response] and roots(issuee, setup)[0].qb64 == root
        assert held(issuee) == []


def answeredTwice(setup, clock):
    """The issuee answers two queries of the issuer; return their owners and its reply."""
    owners = []
    for _ in range(2):
        receive(setup.issuee, reopen(setup))
        owners.append(setup.issuer.dh)
        response = setup.issuee.dh.cues.popleft()
        clock.advance(seconds=10)
    return owners, response


@pytest.mark.parametrize("used", [0, 1])
def test_a_restarted_issuee_goes_on_with_its_stored_reply(used, fakeHelpingClock):
    with parties() as setup:
        issuer, issuee = setup.issuer, setup.issuee
        owners, response = answeredTwice(setup, fakeHelpingClock)
        restart(issuee)
        issuee.dh.approve(setup.grant.said)
        assert list(issuee.dh.cues) == [response]  # Sent again once, unasked.
        issuee.dh.approve(setup.grant.said)
        assert list(issuee.dh.cues) == [response]
        for route in issuer.hby.rtr.routes:
            if route.resource in owners:
                route.resource = owners[used]
        issuer.dh = owners[used]
        receive(issuer, response["msg"])
        root = roots(issuer, setup)[0].qb64
        _, event = setup.registrar.issue(setup.registries[0], acdc=setup.nodes[0], salt=root)
        transfer(issuer, issuee, setup.registries[0], event)
        assert issuee.dh.finish(setup.xid) is True
        assert roots(issuee, setup)[0].qb64 == root
        assert list(issuee.hby.ks.dhks.getTopItemIter()) == []


def test_a_restart_does_not_reset_the_replacement_limit(fakeHelpingClock):
    with parties() as setup:
        issuee = setup.issuee
        for _ in range(4):
            stream = reopen(setup)
            receive(issuee, stream)
            fakeHelpingClock.advance(seconds=10)
        root = roots(issuee, setup)[0].qb64
        excess = reopen(setup)
        restart(issuee)
        receive(issuee, excess)  # Held, because the new process has no consent yet.
        issuee.dh.approve(setup.grant.said)
        issuee.dh.cues.clear()
        receive(issuee, excess)
        assert not issuee.dh.cues and roots(issuee, setup)[0].qb64 == root
        receive(issuee, stream)
        assert issuee.dh.cues.popleft()["kin"] == "reply"


def test_an_abandoned_reply_is_never_made_again(fakeHelpingClock):
    with parties() as setup:
        issuer, issuee = setup.issuer, setup.issuee
        stream = issuer.dh.start(setup.grant.said)
        receive(issuee, stream)
        issuee.dh.abandon(setup.xid)
        assert list(issuee.hby.ks.dhks.getTopItemIter()) == []
        restart(issuee)
        with pytest.raises(ValidationError, match="round of this Grant is over"):
            issuee.dh.approve(setup.grant.said)
        receive(issuee, stream)
        assert not issuee.dh.cues


@pytest.mark.parametrize("genuine", ["unread", "proven"])
def test_a_forged_unread_query_never_displaces_a_genuine_one(genuine, fakeHelpingClock):
    with parties(approve_issuee=False) as setup:
        issuer, issuee = setup.issuer, setup.issuee
        stream = issuer.dh.start(setup.grant.said)
        if genuine == "unread":
            rotation, stream = rotated(issuer, stream)
        receive(issuee, forgedUnread(setup, SerderKERI(raw=stream)))
        receive(issuee, stream)
        for milliseconds in range(2, 9):
            receive(issuee, forgedUnread(setup, SerderKERI(raw=stream), milliseconds))
        bodies = [Dhke._parse(record.msg)[0].raw for _, record in held(issuee)]
        assert SerderKERI(raw=stream).raw in bodies
        assert len(bodies) == (dhking.MaxUnreadQueries if genuine == "unread" else 1)
        if genuine == "unread":
            receive(issuee, rotation)
        issuee.dh.approve(setup.grant.said)
        replies = [cue for cue in issuee.dh.cues if cue["kin"] == "reply"]
        assert len(replies) == 1 and held(issuee) == []


def test_a_forgery_that_came_first_yields_to_a_proven_query(fakeHelpingClock):
    with parties(approve_issuee=False) as setup:
        issuer, issuee = setup.issuer, setup.issuee
        stream = issuer.dh.start(setup.grant.said)
        receive(issuee, forgedUnread(setup, SerderKERI(raw=stream)))
        receive(issuee, stream)
        ((_, record),) = held(issuee)
        assert heldBody(issuee) == SerderKERI(raw=stream).raw and not record.unread


@pytest.mark.parametrize("field", ["key", "return-route"])
def test_an_unread_query_takes_little_room(field, fakeHelpingClock):
    """Nobody has proven who sent it, so it may not fill the store."""
    with parties(approve_issuee=False) as setup:
        issuer, issuee = setup.issuer, setup.issuee
        sad = deepcopy(SerderKERI(raw=issuer.dh.start(setup.grant.said)).sad)
        if field == "key":
            sad["q"]["pk"][setup.registries[0].regk] = "A" * 100000
        else:
            sad["rr"] = "A" * 100000
        message = SerderKERI(sad=sad, makify=True)
        junk = issuee.hab.sign(message.raw)
        receive(issuee, messagize(message, tsgs=unseenGroup(issuer, junk), gvrsn=V2))
        assert held(issuee) == [] and keyStateRequests(issuee) == []


def test_a_query_out_of_its_grants_scope_makes_no_request_before_consent(fakeHelpingClock):
    with parties(approve_issuee=False) as setup:
        issuer, issuee = setup.issuer, setup.issuee
        sad = deepcopy(SerderKERI(raw=issuer.dh.start(setup.grant.said)).sad)
        sad["q"]["pk"] = {Diger(ser=b"another registry").qb64: generateKeyPair()[1]}
        message = SerderKERI(sad=sad, makify=True)
        receive(issuee, messagize(message, gvrsn=V2,
                                  tsgs=unseenGroup(issuer, issuee.hab.sign(message.raw))))
        assert held(issuee) == [] and keyStateRequests(issuee) == []


def test_forged_queries_add_no_rows_beyond_the_limit_of_each_pending_grant(fakeHelpingClock):
    with parties(approve_issuee=False) as setup:
        issuer, issuee = setup.issuer, setup.issuee
        query = SerderKERI(raw=issuer.dh.start(setup.grant.said))
        for number in range(20):
            receive(issuee, forgedUnread(setup, query, number + 1))
            sad = deepcopy(query.sad)
            sad["q"]["x"] = Diger(ser=b"%d" % number).qb64
            receive(issuee, forgedUnread(setup, SerderKERI(sad=sad, makify=True)))
        assert len(held(issuee)) == dhking.MaxUnreadQueries and issuee.dh._operations == {}
        fakeHelpingClock.advance(seconds=300)
        issuee.dh._dropEnded()
        assert held(issuee) == []


def test_replayed_queries_queue_one_reply_between_sends(fakeHelpingClock):
    with parties() as setup:
        issuer, issuee = setup.issuer, setup.issuee
        stream = issuer.dh.start(setup.grant.said)
        for _ in range(500):
            receive(issuee, stream)
        response = issuee.dh.cues.popleft()
        assert response["kin"] == "reply" and not issuee.dh.cues
        receive(issuee, stream)  # Sent once, so the next copy is answered again.
        assert list(issuee.dh.cues) == [response]


def sibling(setup):
    """Another Grant, with its own registry, that answers the same Apply."""
    issuer, issuee = setup.issuer, setup.issuee
    registry = setup.registrar.makeRegistry(name="sibling", prefix=issuer.hab.pre)
    transfer(issuer, issuee, registry, issuer.rgy.store.event(registry.regk))
    node = acdcmap(israid=issuer.hab.pre, iseaid=issuee.hab.pre,
                   regid=registry.regk, attribute=dict(d="", role="sibling"))
    message, atc = grant(hab=issuer.hab, recp=issuee.hab.pre, message="sibling",
        origin=node, modifiers=dict(dp=[[[node.schema["$id"], "/", []]]]), **setup.prior)
    assert message.said != setup.grant.said and message.ked["x"] == setup.xid
    return message, message.raw + atc


@pytest.mark.parametrize("stage", ["waiting", "replied", "restarted"])
def test_a_sibling_grant_never_gets_the_round_of_the_first(stage, fakeHelpingClock):
    with parties(opener="apply", approve_issuee=stage != "waiting") as setup:
        issuer, issuee = setup.issuer, setup.issuee
        stream = issuer.dh.start(setup.grant.said)
        receive(issuee, stream)
        issuee.dh.cues.clear()
        first = held(issuee)
        other, wire = sibling(setup)
        for side in (issuer, issuee):
            if stage == "restarted":
                restart(side)
            notes = len(side.exc.cues)
            receive(side, wire)
            side.exc.processEscrow()
            assert side.hby.db.epse.get((other.said,)) is None
            assert len(side.exc.cues) == notes and not side.dh.cues  # Its sender hears nothing.
            with pytest.raises(ValidationError):
                side.dh.approve(other.said)
        assert held(issuee) == first
        issuee.dh.approve(setup.grant.said)
        receive(issuee, stream)
        assert [cue["kin"] for cue in issuee.dh.cues] == ["reply"]


@pytest.mark.parametrize("end", ["accepted", "spurned", "expired"])
def test_an_ended_round_cannot_be_approved_again_after_a_restart(end, fakeHelpingClock):
    with parties() as setup:
        issuer, issuee = setup.issuer, setup.issuee
        stream = issuer.dh.start(setup.grant.said)
        receive(issuee, stream)
        refusal, atc = spurn(issuee.hab, message="no", spurned=setup.grant)
        if end == "accepted":
            receive(issuer, issuee.dh.cues[0]["msg"])
            _, event = setup.registrar.issue(setup.registries[0], acdc=setup.nodes[0],
                                             salt=roots(issuer, setup)[0].qb64)
            transfer(issuer, issuee, setup.registries[0], event)
            assert issuee.dh.finish(setup.xid) is True
        elif end == "spurned":
            receive(issuee, refusal.raw + atc)
        else:
            fakeHelpingClock.advance(seconds=300)
        restart(issuee)
        with pytest.raises(ValidationError):
            issuee.dh.approve(setup.grant.said)
        receive(issuee, stream)
        assert not issuee.dh.cues
        issuee.dh._dropEnded()
        assert list(issuee.hby.ks.dhks.getTopItemIter()) == []


def test_the_first_answer_to_a_grant_is_not_overwritten(fakeHelpingClock):
    with parties() as setup:
        issuee = setup.issuee
        first, atc = spurn(issuee.hab, message="no", spurned=setup.grant)
        receive(issuee, first.raw + atc)
        second, atc = spurn(issuee.hab, message="no, again", spurned=setup.grant)
        receive(issuee, second.raw + atc)
        assert issuee.hby.db.exns.get((second.said,)) is None
        assert issuee.hby.db.erpy.get((setup.grant.said,)).qb64 == first.said


def test_an_issuer_takes_a_spurn_with_any_text_after_the_reply(fakeHelpingClock):
    with parties() as setup:
        issuer, issuee = setup.issuer, setup.issuee
        receive(issuee, issuer.dh.start(setup.grant.said))
        receive(issuer, issuee.dh.cues.popleft()["msg"])
        refusal, atc = spurn(issuee.hab, message="dhke-unopenable", spurned=setup.grant)
        receive(issuer, refusal.raw + atc)
        assert issuer.hby.db.exns.get((refusal.said,)).ked["a"]["m"] == "dhke-unopenable"
        with pytest.raises(ValidationError):
            issuer.dh.complete(setup.xid)


def test_a_grant_between_strangers_is_not_kept():
    with parties(approve_issuee=False, approve_issuer=False) as setup, ExitStack() as stack:
        hby = stack.enter_context(openHby(name="stranger", base="test", version=V2))
        hby.makeHab(name="stranger")
        rgy = Regery(hby=hby, name="stranger", temp=True)
        stack.callback(rgy.close)
        exc = Exchanger(hby=hby, handlers=[])
        loadHandlers(hby=hby, exc=exc, notifier=SimpleNamespace(add=lambda **_: None), rgy=rgy)
        cf = stack.enter_context(openCF(name="stranger", base="test"))
        cf.put(setup.issuer.kvy.kramer.cf.get())
        kvy = Kevery(db=hby.db, rvy=hby.rvy, exc=exc, kramer=Kramer(db=hby.db, cf=cf))
        stranger = SimpleNamespace(
            hby=hby, psr=Parser(version=V2, kvy=kvy, exc=exc, rvy=hby.rvy, rgy=rgy))
        for side in (setup.issuer, setup.issuee):
            receive(stranger, side.hab.replay(gvrsn=V2))
        regk, anchor = setup.registries[0].regk, setup.issuer.hab.kever.serder
        receive(stranger, messagize(setup.issuer.rgy.store.event(regk), gvrsn=V2,
                                    bonds=[SealSource(s=anchor.snh, d=anchor.said)]))
        assert rgy.store.headEvent(regk) is not None
        nests = setup.issuee.hby.db.enst.get(keys=(setup.grant.said,))
        wire = _sign(hab=setup.issuer.hab, serder=setup.grant,
                     nests=[bytearray(nest.encode()) for nest in nests])
        receive(stranger, wire)
        assert exc.exchangeDeadline(setup.grant) is not None  # KRAM read and accepted it.
        assert hby.db.epse.get((setup.grant.said,)) is None and not exc.cues
        assert list(hby.db.dhrd.getTopItemIter()) == []


def issue(setup, roots):
    """The issuer anchors one update for each credential, made from ``roots``."""
    for registry, node, root in zip(setup.registries, setup.nodes, roots):
        _, event = setup.registrar.issue(registry, acdc=node, salt=root.qb64)
        transfer(setup.issuer, setup.issuee, registry, event)


def test_no_message_names_the_derivation():
    with parties() as setup:
        issuer, issuee = setup.issuer, setup.issuee
        stream = issuer.dh.start(setup.grant.said)
        receive(issuee, stream)
        response = issuee.dh.cues.popleft()["msg"]
        assert set(SerderKERI(raw=stream).sad["q"]) == {"x", "pk"}
        assert set(SerderKERI(raw=response).sad["a"]) == {"x", "pk"}


def replied(setup):
    """The issuee has sent its reply and the issuer has read it."""
    receive(setup.issuee, setup.issuer.dh.start(setup.grant.said))
    receive(setup.issuer, setup.issuee.dh.cues.popleft()["msg"])


def assertRoundIsOver(setup):
    """The issuee holds no key, no root and no candidate of the round any more."""
    issuee = setup.issuee
    assert list(issuee.hby.ks.dhks.getTopItemIter()) == []
    assert not issuee.dh._operations[setup.xid]["private"]
    assert not issuee.dh._operations[setup.xid]["candidates"]
    assert roots(issuee, setup) == [None] * len(setup.registries)
    assert issuee.hby.db.exns.get((setup.grant.said,)) is None


@pytest.mark.parametrize("restarted", [False, True])
def test_the_first_update_that_does_not_open_declines_the_grant_once(restarted, fakeHelpingClock):
    with parties() as setup:
        issuer, issuee = setup.issuer, setup.issuee
        replied(setup)
        if restarted:
            restart(issuee)
            issuee.dh.approve(setup.grant.said)
            issuee.dh.cues.clear()  # The stored reply, again.
        wrong = Salter()
        issue(setup, [wrong])
        with pytest.raises(HeadUnopenableError):
            issuee.dh.finish(setup.xid)
        assertRoundIsOver(setup)
        (cue,) = issuee.dh.cues
        assert (cue["kin"], cue["dest"]) == ("spurn", issuer.hab.pre)
        issuee.dh.cues.clear()

        issue(setup, [wrong])  # A second update that does not open.
        with pytest.raises(HeadUnopenableError):
            issuee.dh.finish(setup.xid)
        receive(issuee, resign(issuer, SerderKERI(raw=issuer.dh._operations[setup.xid]["query"])))
        issuee.dh.resend()
        assert not issuee.dh.cues

        receive(issuer, cue["msg"])
        refusal = issuer.hby.db.exns.get((issuer.hby.db.erpy.get((setup.grant.said,)).qb64,))
        assert (refusal.route, refusal.sad["a"]) == ("/ipex/spurn", dict(m="dhke-unopenable"))
        assert issuee.hby.db.erpy.get((setup.grant.said,)).qb64 == refusal.said
        restart(issuee)
        with pytest.raises(ValidationError):
            issuee.dh.approve(setup.grant.said)
        assert not issuee.dh.cues


def test_an_issuer_that_finished_still_takes_the_automatic_spurn():
    with parties() as setup:
        issuer, issuee = setup.issuer, setup.issuee
        replied(setup)
        wrong = Salter()
        issuer.dh._operations[setup.xid]["candidates"] = [{setup.registries[0].regk: wrong}]
        issue(setup, [wrong])
        assert issuer.dh.finish(setup.xid) is True
        with pytest.raises(HeadUnopenableError):
            issuee.dh.finish(setup.xid)
        receive(issuer, issuee.dh.cues.popleft()["msg"])
        said = issuer.hby.db.erpy.get((setup.grant.said,)).qb64
        assert issuer.hby.db.exns.get((said,)).route == "/ipex/spurn"


def test_a_later_update_that_opens_does_not_save_the_round():
    with parties() as setup:
        issuer, issuee = setup.issuer, setup.issuee
        replied(setup)
        issue(setup, [Salter()])
        issue(setup, roots(issuer, setup))
        with pytest.raises(HeadUnopenableError):
            issuee.dh.finish(setup.xid)
        assert [cue["kin"] for cue in issuee.dh.cues] == ["spurn"]


def test_one_update_that_does_not_open_ends_the_round_before_the_others_come():
    with parties(count=2) as setup:
        issuee = setup.issuee
        replied(setup)
        with pytest.raises(ValidationError, match="registry head is unavailable"):
            issuee.dh.finish(setup.xid)
        assert not issuee.dh.cues and issuee.dh._operations[setup.xid]["private"]
        _, event = setup.registrar.issue(setup.registries[1], acdc=setup.nodes[1], salt=Salter().qb64)
        transfer(setup.issuer, issuee, setup.registries[1], event)
        with pytest.raises(HeadUnopenableError):
            issuee.dh.finish(setup.xid)
        assertRoundIsOver(setup)
        assert [cue["kin"] for cue in issuee.dh.cues] == ["spurn"]


def test_an_update_that_does_not_open_after_the_deadline_sends_nothing(fakeHelpingClock):
    with parties() as setup:
        issuee = setup.issuee
        replied(setup)
        fakeHelpingClock.advance(seconds=300)
        issue(setup, [Salter()])
        for _ in range(2):
            with pytest.raises(HeadUnopenableError):
                issuee.dh.finish(setup.xid)
        assertRoundIsOver(setup)
        assert not issuee.dh.cues
        assert issuee.hby.db.erpy.get((setup.grant.said,)) is None


def test_no_update_until_the_deadline_sends_nothing(fakeHelpingClock):
    with parties() as setup:
        issuee = setup.issuee
        replied(setup)
        fakeHelpingClock.advance(seconds=300)
        with pytest.raises(ValidationError, match="expired") as refusal:
            issuee.dh.finish(setup.xid)
        assert not isinstance(refusal.value, HeadUnopenableError)
        assert not issuee.dh.cues


def test_a_grant_that_answers_an_apply_cannot_be_spurned():
    """IPEX lets a holder spurn only a Grant that opens its exchange."""
    with parties(opener="apply") as setup:
        issuee = setup.issuee
        replied(setup)
        issue(setup, [Salter()])
        with pytest.raises(HeadUnopenableError):
            issuee.dh.finish(setup.xid)
        assertRoundIsOver(setup)
        assert not issuee.dh.cues


def test_a_rotated_issuee_sends_its_kel_before_the_spurn(fakeHelpingClock):
    with parties() as setup:
        issuer, issuee = setup.issuer, setup.issuee
        replied(setup)
        issue(setup, [Salter()])
        issuee.hab.rotate(framed=False, gvrsn=V2)
        with pytest.raises(HeadUnopenableError):
            issuee.dh.finish(setup.xid)
        assert [cue["kin"] for cue in issuee.dh.cues] == ["kel", "spurn"]
        for cue in issuee.dh.cues:
            receive(issuer, cue["msg"])
        assert issuer.hby.db.erpy.get((setup.grant.said,)) is not None


@pytest.mark.parametrize("index", [0, 1], ids=["code D", "code B"])
def test_an_issuee_answers_an_ed25519_key_of_the_issuer(index, fakeHelpingClock):
    """An upstream issuer may send its Ed25519 keys."""
    with parties() as setup:
        issuer, issuee = setup.issuer, setup.issuee
        peer, registry = PeerKeys["usable"][0], setup.registries[0].regk
        sad = deepcopy(SerderKERI(raw=issuer.dh.start(setup.grant.said)).sad)
        sad["q"]["pk"][registry] = peer["keys"][index]["qb64"]
        receive(issuee, resign(issuer, SerderKERI(sad=sad, makify=True)))
        response = SerderKERI(raw=issuee.dh.cues.popleft()["msg"])
        root = deriveRoot(bytes.fromhex(peer["x25519_private_hex"]), peer["keys"][2]["qb64"],
                          response.sad["a"]["pk"][registry])
        issue(setup, [root])
        assert issuee.dh.finish(setup.xid) is True
        assert roots(issuee, setup)[0].qb64 == root.qb64


def test_an_issuer_takes_an_ed25519_key_of_the_issuee(fakeHelpingClock):
    with parties() as setup:
        issuer, issuee = setup.issuer, setup.issuee
        peer, registry = PeerKeys["usable"][1], setup.registries[0].regk
        qry = SerderKERI(raw=issuer.dh.start(setup.grant.said))
        receive(issuee, resign(issuer, qry))
        sad = deepcopy(SerderKERI(raw=issuee.dh.cues.popleft()["msg"]).sad)
        sad["a"]["pk"][registry] = peer["keys"][0]["qb64"]
        receive(issuer, resign(issuee, SerderKERI(sad=sad, makify=True)))
        assert issuer.dh.peerQueried(setup.xid)
        shared = pysodium.crypto_box_beforenm(peerKey(qry.sad["q"]["pk"][registry]).raw,
                                              bytes.fromhex(peer["x25519_private_hex"]))
        assert roots(issuer, setup)[0].raw == shared[:16]


@pytest.mark.parametrize("kind", ["query", "reply"])
@pytest.mark.parametrize("case", UnusableKeys, ids=lambda case: case["name"])
def test_a_message_with_an_unusable_key_is_refused(kind, case, fakeHelpingClock):
    with parties() as setup:
        issuer, issuee, registry = setup.issuer, setup.issuee, setup.registries[0].regk
        stream = issuer.dh.start(setup.grant.said)
        sender, receiver, field = issuer, issuee, "q"
        if kind == "reply":
            receive(issuee, stream)
            stream = issuee.dh.cues.popleft()["msg"]
            sender, receiver, field = issuee, issuer, "a"
        sad = deepcopy(SerderKERI(raw=stream).sad)
        sad[field]["pk"][registry] = case["qb64"]
        receive(receiver, resign(sender, SerderKERI(sad=sad, makify=True)))
        assert not receiver.dh.cues and roots(receiver, setup) == [None]
        receive(receiver, stream)
        assert receiver.dh.peerQueried(setup.xid)


def test_one_key_in_two_codes_is_not_two_keys():
    with parties(count=2) as setup:
        issuer, issuee = setup.issuer, setup.issuee
        keys = PeerKeys["usable"][0]["keys"]
        sad = deepcopy(SerderKERI(raw=issuer.dh.start(setup.grant.said)).sad)
        for registry, key in zip(setup.registries, (keys[0], keys[2])):
            sad["q"]["pk"][registry.regk] = key["qb64"]
        receive(issuee, resign(issuer, SerderKERI(sad=sad, makify=True)))
        assert not issuee.dh.cues and roots(issuee, setup) == [None, None]


def forgedReply(setup, message):
    """A reply that anyone who knows ``x`` can make: new keys and a junk signature."""
    sad = deepcopy(message.sad)
    sad["a"]["pk"] = {registry.regk: generateKeyPair()[1] for registry in setup.registries}
    forged = SerderKERI(sad=sad, makify=True)
    junk = setup.issuer.hab.sign(forged.raw)
    return messagize(forged, tsgs=unseenGroup(setup.issuee, junk), gvrsn=V2)


def test_forged_queries_after_consent_leave_one_request_for_key_events(fakeHelpingClock):
    with parties() as setup:
        issuer, issuee = setup.issuer, setup.issuee
        stream = issuer.dh.start(setup.grant.said)
        for number in range(20):
            receive(issuee, forgedUnread(setup, SerderKERI(raw=stream), number + 1))
            issuee.dh.readHeld()
        assert len(keyStateRequests(issuee)) == 1
        issuee.dh.cues.clear()
        receive(issuee, stream)  # The genuine query needs no more room than any other.
        response = issuee.dh.cues.popleft()
        assert response["kin"] == "reply" and held(issuee) == []
        for number in range(20):
            receive(issuee, forgedUnread(setup, SerderKERI(raw=stream), number + 21))
            issuee.dh.readHeld()
        assert keyStateRequests(issuee) == [] and held(issuee) == []
        receive(issuer, response["msg"])
        assert issuer.dh.complete(setup.xid)


def test_forged_replies_leave_one_request_for_key_events(fakeHelpingClock):
    with parties() as setup:
        issuer, issuee = setup.issuer, setup.issuee
        receive(issuee, issuer.dh.start(setup.grant.said))
        response = issuee.dh.cues.popleft()["msg"]
        for _ in range(20):
            receive(issuer, forgedReply(setup, SerderKERI(raw=response)))
        assert len(keyStateRequests(issuer)) == 1
        issuer.dh.cues.clear()
        receive(issuer, response)
        assert issuer.dh.complete(setup.xid)
        fakeHelpingClock.advance(seconds=100)
        receive(issuer, forgedReply(setup, SerderKERI(raw=response)))
        assert keyStateRequests(issuer) == []


def test_missing_key_events_are_asked_for_again_at_a_growing_interval(fakeHelpingClock):
    """A forged query cannot use up the one request that a genuine one needs."""
    with parties() as setup:
        issuer, issuee = setup.issuer, setup.issuee
        stream = issuer.dh.start(setup.grant.said)
        receive(issuee, forgedUnread(setup, SerderKERI(raw=stream)))
        rotation, wire = rotated(issuer, stream)
        receive(issuee, wire)
        assert len(keyStateRequests(issuee)) == 1
        issuee.dh.cues.clear()
        asked = []
        for second in range(1, 200):
            fakeHelpingClock.advance(seconds=1)
            issuee.dh.readHeld()
            asked += [second for _ in keyStateRequests(issuee)]
            issuee.dh.cues.clear()
        assert asked == [8, 24, 56, 116, 176]
        receive(issuee, rotation)
        issuee.dh.readHeld()
        assert issuee.dh.cues.popleft()["kin"] == "reply"


def test_a_rotated_issuer_whose_events_were_lost_still_gets_the_reply(fakeHelpingClock):
    with parties() as setup:
        issuer, issuee = setup.issuer, setup.issuee
        stream = issuer.dh.start(setup.grant.said)
        receive(issuee, stream)
        response = issuee.dh.cues.popleft()  # Lost on its way.
        rotation, wire = rotated(issuer, stream)
        receive(issuee, wire)
        (asked,) = keyStateRequests(issuee)
        issuee.dh.cues.clear()
        receive(issuee, rotation)
        receive(issuee, wire)
        assert list(issuee.dh.cues) == [response]


@pytest.mark.parametrize("known", ["rotation-first", "from-the-issuee"])
@pytest.mark.parametrize("restarted", [False, True])
def test_a_holder_that_rotated_after_a_lost_reply_signs_it_again(restarted, known, fakeHelpingClock):
    with parties() as setup:
        issuer, issuee = setup.issuer, setup.issuee
        stream = issuer.dh.start(setup.grant.said)
        receive(issuee, stream)
        lost = issuee.dh.cues.popleft()["msg"]
        rotation = issuee.hab.rotate(framed=False, gvrsn=V2)
        if known == "rotation-first":
            receive(issuer, rotation)
            receive(issuer, lost)
            assert roots(issuer, setup) == [None]  # Old keys prove nothing now.
        if restarted:
            restart(issuee)
            issuee.dh.approve(setup.grant.said)
        else:
            receive(issuee, stream)
        kel, again = issuee.dh.cues
        assert (kel["kin"], again["kin"]) == ("kel", "reply")
        assert kel["dest"] == again["dest"] == issuer.hab.pre
        assert SerderKERI(raw=again["msg"]).raw == SerderKERI(raw=lost).raw != again["msg"]
        issuee.dh.cues.clear()
        receive(issuee, stream)  # Signed once under the new keys, not at each copy.
        assert list(issuee.dh.cues) == [again]
        restart(issuee)
        issuee.dh.approve(setup.grant.said)
        assert list(issuee.dh.cues) == [again]
        receive(issuer, kel["msg"])
        receive(issuer, again["msg"])
        issue(setup, roots(issuer, setup))
        assert issuee.dh.finish(setup.xid) is True and issuer.dh.finish(setup.xid) is True


@pytest.mark.parametrize("rotates", [False, True])
def test_a_restarted_issuer_sends_its_stored_query_again(rotates, fakeHelpingClock):
    with parties() as setup:
        issuer, issuee = setup.issuer, setup.issuee
        stream = issuer.dh.start(setup.grant.said)
        receive(issuee, stream)
        response = issuee.dh.cues.popleft()["msg"]
        fakeHelpingClock.advance(seconds=100)
        if rotates:
            issuer.hab.rotate(framed=False, gvrsn=V2)
        restart(issuer)
        issuer.dh.approve(setup.grant.said)
        assert issuer.dh.start(setup.grant.said) == stream
        issuer.dh.resend()
        if rotates:
            kel, again = issuer.dh.cues
            assert (kel["kin"], again["kin"]) == ("kel", "query")
            assert SerderKERI(raw=again["msg"]).raw == SerderKERI(raw=stream).raw
            issuer.dh.cues.clear()
            receive(issuee, kel["msg"])
            receive(issuee, again["msg"])
            assert issuee.dh.cues.popleft()["msg"] == response
        else:
            assert copies(issuer, fakeHelpingClock, 1)[0][1]["msg"] == stream
        # The keys are the ones the first reply answers, so no replacement is used.
        receive(issuer, response)
        issue(setup, roots(issuer, setup))
        assert issuee.dh.finish(setup.xid) is True and issuer.dh.finish(setup.xid) is True
        assert issuee.dh._operations[setup.xid]["replacements"] == 0
        for side in (issuer, issuee):
            assert list(side.hby.ks.dhks.getTopItemIter()) == []


@pytest.mark.parametrize("end", ["replied", "abandoned", "expired"])
def test_an_issuers_stored_keys_end_with_its_round(end, fakeHelpingClock):
    with parties() as setup:
        issuer, issuee = setup.issuer, setup.issuee
        stream = issuer.dh.start(setup.grant.said)
        assert len(list(issuer.hby.ks.dhks.getTopItemIter())) == 1
        if end == "replied":
            receive(issuee, stream)
            receive(issuer, issuee.dh.cues.popleft()["msg"])
        elif end == "abandoned":
            issuer.dh.abandon(setup.xid)
        else:
            fakeHelpingClock.advance(seconds=300)
            issuer.dh._dropEnded()
        assert list(issuer.hby.ks.dhks.getTopItemIter()) == []
        restart(issuer)
        with pytest.raises(ValidationError):
            issuer.dh.approve(setup.grant.said)


def another(setup, name, *, knownSchema=True):
    """Another Grant of the same issuer that opens an exchange of its own."""
    issuer, issuee = setup.issuer, setup.issuee
    registry = setup.registrar.makeRegistry(name=name, prefix=issuer.hab.pre)
    transfer(issuer, issuee, registry, issuer.rgy.store.event(registry.regk))
    node = acdcmap(israid=issuer.hab.pre, iseaid=issuee.hab.pre,
                   regid=registry.regk, attribute=dict(d="", role=name))
    schema = node.schema["$id"]
    if not knownSchema:
        schema = Diger(ser=name.encode()).qb64
        node = SerderACDC(sad={**node.sad, "s": schema}, makify=True)
    message, atc = grant(hab=issuer.hab, recp=issuee.hab.pre, message=name, origin=node,
                         modifiers=dict(dp=[[[schema, "/", []]]]))
    return message, message.raw + atc


def waiting(side):
    """The SAIDs of the Grants that this side keeps for its person, from both escrows."""
    return ({keys[0] for keys, _ in side.hby.db.epse.getTopItemIter()}
            | {keys[0] for keys, _ in side.hby.db.emse.getTopItemIter()})


@pytest.mark.parametrize("knownSchema", [True, False])
def test_one_sender_may_leave_four_grants_waiting(knownSchema, fakeHelpingClock):
    with parties(approve_issuee=False) as setup:
        issuee = setup.issuee
        grants = [another(setup, f"more{number}", knownSchema=knownSchema) for number in range(5)]
        for _, wire in grants:
            receive(issuee, wire)
        kept = {setup.grant.said, *(message.said for message, _ in grants[:3])}
        assert waiting(issuee) == kept
        assert {row.grant for _, row in issuee.hby.db.dhrd.getTopItemIter()} == kept
        if not knownSchema:
            assert len(list(issuee.hby.db.emse.getTopItemIter())) == 3
            asked = [cue for cue in issuee.exc.cues if cue["kin"] == "query"]
            assert len(asked) == 3  # Nothing is asked for a refused Grant.


def test_an_answered_or_ended_grant_makes_room(fakeHelpingClock):
    with parties() as setup:
        issuer, issuee = setup.issuer, setup.issuee
        grants = [another(setup, f"more{number}") for number in range(6)]
        for _, wire in grants[:4]:
            receive(issuee, wire)
        assert len(waiting(issuee)) == 4
        receive(issuee, issuer.dh.start(setup.grant.said))  # Replied, so it waits no more.
        receive(issuee, grants[4][1])
        assert len(waiting(issuee)) == 5
        refusal, atc = spurn(issuee.hab, message="no", spurned=grants[0][0])
        receive(issuee, refusal.raw + atc)
        receive(issuee, grants[5][1])
        assert grants[5][0].said in waiting(issuee) and grants[3][0].said not in waiting(issuee)


def test_all_senders_together_have_a_limit(fakeHelpingClock, monkeypatch):
    assert (exchanging.MaxWaitingGrantsPerSender, exchanging.MaxWaitingGrants) == (4, 64)
    monkeypatch.setattr(exchanging, "MaxWaitingGrants", 2)
    with parties(approve_issuee=False) as setup:
        issuee = setup.issuee
        grants = [another(setup, f"more{number}") for number in range(2)]
        for _, wire in grants:
            receive(issuee, wire)
        assert waiting(issuee) == {setup.grant.said, grants[0][0].said}
        receive(issuee, grants[0][1])  # A copy of one that waits is no newcomer.
        assert waiting(issuee) == {setup.grant.said, grants[0][0].said}
