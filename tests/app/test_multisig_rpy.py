"""KERI v2 group reply proposals approved through the real multisig join command."""

from uuid import uuid4

import pytest

from keri import Kinds, Vrsn_2_0
from keri.app.grouping import multisigRpyExn
from keri.core import Parser, reply
from keri.kering import ConfigurationError
from keri.peer.exchanging import loadParsedNestedSubstreams
from tests.app.test_multisig_rip import participant_stores, processors, restart_join


SALTS = ['1AAH' + 'A' * 96, '1AAH' + 'B' * 96]


def propose(hbys, groups, rgys, *, route='/end/role/add', data=None, **kwa):
    """Retain groups[0]'s signed v2 reply proposal at itself and at the joining member."""
    gid = groups[0].pre
    data = data if data is not None else dict(cid=gid, role='mailbox', eid=groups[2].mhab.pre)
    rserder = reply(pre=gid, route=route, data=data, pvrsn=Vrsn_2_0, kind=Kinds.json)
    signed = groups[0].endorse(rserder, framed=True, gvrsn=Vrsn_2_0)
    wrapper, atc = multisigRpyExn(groups[0], signed, version=Vrsn_2_0, gvrsn=Vrsn_2_0, **kwa)

    _, mux, proposer = processors(hbys[0], rgys[0])
    # As in `kli ends add`, the proposer parses its own signed reply before proposing it.
    Parser(version=Vrsn_2_0, kvy=mux.kvy, rvy=mux.rvy).parse(ims=bytearray(signed), local=True)
    proposer.parse(ims=bytearray(wrapper.raw + atc), local=True)
    notifier, _, receiver = processors(hbys[1], rgys[1])
    receiver.parse(ims=bytearray(wrapper.raw + atc))
    attrs = next(notifier.noter.notes.getTopItemIter())[1].attrs
    notifier.noter.close()
    assert attrs == dict(r='/multisig/rpy', d=wrapper.said)
    return rserder, wrapper, attrs, proposer, mux


def drive(joined, approval):
    """Run an approval to its end, standing in for transport; return its result and sends."""
    sends = []
    for _ in range(20):
        try:
            next(approval)
        except StopIteration as done:
            return done.value, sends
        while joined.postman.evts:
            evt = joined.postman.evts.popleft()
            sends.append(evt)
            joined.postman.cues.append(dict(dest=evt['dest'], topic=evt['topic'],
                                            said=evt['serder'].said))
    pytest.fail('approval did not finish')


@pytest.mark.parametrize('salts', [None, SALTS], ids=['no-salts', 'salts'])
def test_join_approves_v2_group_reply(monkeypatch, salts):
    with participant_stores(temp=False, base=f'rpy-{uuid4().hex}') as (hbys, groups, rgys):
        kwa = dict(salts=salts) if salts is not None else {}
        rserder, wrapper, attrs, proposer, mux = propose(hbys, groups, rgys, **kwa)
        gid, eid = groups[0].pre, groups[2].mhab.pre
        assert wrapper.sad['a'].get('salts') == salts

        with restart_join(hbys[1], rgys[1]) as joined:
            joined.org.update(wrapper.pre, dict(alias='proposer'))
            monkeypatch.setattr('builtins.input', lambda prompt: 'y')
            assert joined.hby.db.ends.get(keys=(gid, 'mailbox', eid)) is None

            approved, sends = drive(joined, joined.rpy(attrs))

            assert approved is True
            assert joined.hby.db.ends.get(keys=(gid, 'mailbox', eid)).allowed
            assert {evt['dest'] for evt in sends} == {groups[0].mhab.pre, groups[2].mhab.pre}
            for evt in sends:
                own = evt['serder']
                assert evt['stream'] is True
                assert evt['gvrsn'] == own.pvrsn == Vrsn_2_0
                assert own.pre == groups[1].mhab.pre
                expected = dict(gid=gid, rpy=rserder.said)
                if salts is not None:
                    expected['salts'] = salts
                assert own.sad['a'] == expected

            # The local contribution is retained as authenticated consent.
            assert joined.exc.complete(own.said)

            # The proposer completes the threshold from the joiner's copy alone.
            assert groups[0].db.ends.get(keys=(gid, 'mailbox', eid)) is None
            stream = bytearray(own.raw + sends[0]['attachment'])
            child = Parser(version=Vrsn_2_0).parseOneBare(ims=bytearray(stream),
                                                          processive=False).nests[0]
            assert child.serder.raw == rserder.raw
            proposer.parse(ims=stream)
            mux.rvy.processEscrowReply()
            assert groups[0].db.ends.get(keys=(gid, 'mailbox', eid)).allowed


def test_join_declines_v2_group_reply(monkeypatch):
    with participant_stores(temp=False, base=f'rpy-{uuid4().hex}') as (hbys, groups, rgys):
        _, wrapper, attrs, _, _ = propose(hbys, groups, rgys)
        with restart_join(hbys[1], rgys[1]) as joined:
            joined.org.update(wrapper.pre, dict(alias='proposer'))
            monkeypatch.setattr('builtins.input', lambda prompt: 'n')
            assert drive(joined, joined.rpy(attrs)) == (False, [])
            assert joined.hby.db.ends.get(
                keys=(groups[0].pre, 'mailbox', groups[2].mhab.pre)) is None


def test_join_v2_group_reply_requires_v2_configuration():
    with participant_stores(temp=False, base=f'rpy-{uuid4().hex}') as (hbys, groups, rgys):
        _, _, attrs, _, _ = propose(hbys, groups, rgys)
        with restart_join(hbys[1], rgys[1]) as joined:
            owner, joined.rgyV2 = joined.rgyV2, None
            try:
                with pytest.raises(ConfigurationError, match='--version 2.0'):
                    next(joined.rpy(attrs))
            finally:
                joined.rgyV2 = owner
            assert not joined.postman.evts


def test_join_refuses_v2_dh_contribution():
    with participant_stores(temp=False, base=f'rpy-{uuid4().hex}') as (hbys, groups, rgys):
        _, _, attrs, _, _ = propose(hbys, groups, rgys, route='/ipex/dhke', data=dict(x='exchange'))
        with restart_join(hbys[1], rgys[1]) as joined:
            with pytest.raises(ConfigurationError, match='DH contributions'):
                next(joined.rpy(attrs))
            assert not joined.postman.evts
