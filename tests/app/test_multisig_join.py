"""Group inception and interaction proposals approved through the real multisig join command."""

from uuid import uuid4

import pytest

from keri import Kinds, Vrsn_1_0, Vrsn_2_0
from keri.app.grouping import multisigInceptExn, multisigInteractExn
from keri.core import SerderKERI
from keri.kering import ConfigurationError, ValidationError
from tests.app.test_multisig_rip import participant_stores, processors, restart_join
from tests.app.test_multisig_rpy import drive


VERSIONS = pytest.mark.parametrize('version', [Vrsn_1_0, Vrsn_2_0], ids=['v1', 'v2'])


def deliver(hbys, rgys, wrapper, atc, *, version):
    """Retain a proposal at its proposer and at the joining member."""
    _, mux, proposer = processors(hbys[0], rgys[0], version=version)
    proposer.parse(ims=bytearray(wrapper.raw + atc), local=True)
    notifier, _, receiver = processors(hbys[1], rgys[1], version=version)
    receiver.parse(ims=bytearray(wrapper.raw + atc))
    attrs = next(notifier.noter.notes.getTopItemIter())[1].attrs
    notifier.noter.close()
    assert attrs == dict(r=wrapper.ked['r'], d=wrapper.said)
    return attrs, proposer, mux


def propose_incept(hbys, groups, rgys, *, version=Vrsn_2_0):
    """Propose a second group of the same members from groups[0]'s member."""
    mhab = groups[0].mhab
    second = hbys[0].makeGroupHab(group='second', mhab=mhab, smids=groups[0].smids,
                                  isith='2', nsith='1', toad=0, wits=[],
                                  version=version, kind=Kinds.json)
    icp = second.msgOwnInception(allowPartiallySigned=True, gvrsn=version)
    wrapper, atc = multisigInceptExn(mhab, smids=second.smids, rmids=second.rmids, icp=icp,
                                     version=version, gvrsn=version)
    return second, *deliver(hbys, rgys, wrapper, atc, version=version)


def propose_interact(hbys, groups, rgys, *, version=Vrsn_2_0):
    """Propose an anchoring interaction from groups[0]'s member."""
    ixn = groups[0].interact(data=[dict(note='anchored')], framed=True, version=version,
                             gvrsn=version)
    wrapper, atc = multisigInteractExn(groups[0], aids=groups[0].smids, ixn=ixn,
                                       version=version, gvrsn=version)
    return SerderKERI(raw=ixn), *deliver(hbys, rgys, wrapper, atc, version=version)


def check_sends(sends, groups, version):
    """Every other member gets the joiner's own wrapper, framed as the proposal was."""
    assert {evt['dest'] for evt in sends} == {groups[0].mhab.pre, groups[2].mhab.pre}
    for evt in sends:
        assert evt.get('stream', False) is (version == Vrsn_2_0)
        assert evt['gvrsn'] == evt['serder'].pvrsn == version
        assert evt['serder'].pre == groups[1].mhab.pre


@VERSIONS
def test_join_approves_group_inception(monkeypatch, version):
    with participant_stores(temp=False, base=f'join-{uuid4().hex}',
                            version=version) as (hbys, groups, rgys):
        second, attrs, proposer, mux = propose_incept(hbys, groups, rgys, version=version)
        with restart_join(hbys[1], rgys[1], version=version) as joined:
            answers = iter(['y', 'joined-second'])
            monkeypatch.setattr('builtins.input', lambda prompt: next(answers))
            approved, sends = drive(joined, joined.incept(attrs))

            assert approved is True
            ghab = joined.hby.habByName('joined-second')
            assert ghab.pre == second.pre
            assert ghab.accepted
            assert ghab.kever.serder.raw == hbys[0].db.evts.get((second.pre, second.pre)).raw
            check_sends(sends, groups, version)

            # The proposer completes the threshold from the joiner's copy alone.
            assert not second.accepted
            proposer.parse(ims=bytearray(sends[0]['serder'].raw + sends[0]['attachment']))
            mux.kvy.processEscrows()
            assert second.accepted


@VERSIONS
def test_join_approves_group_interaction(monkeypatch, version):
    with participant_stores(temp=False, base=f'join-{uuid4().hex}',
                            version=version) as (hbys, groups, rgys):
        ixn, attrs, proposer, mux = propose_interact(hbys, groups, rgys, version=version)
        with restart_join(hbys[1], rgys[1], version=version) as joined:
            monkeypatch.setattr('builtins.input', lambda prompt: 'y')
            approved, sends = drive(joined, joined.interact(attrs))

            assert approved is True
            assert joined.hby.habs[ixn.pre].kever.serder.said == ixn.said
            check_sends(sends, groups, version)

            # The proposer completes the threshold from the joiner's copy alone.
            assert groups[0].kever.sn == 0
            proposer.parse(ims=bytearray(sends[0]['serder'].raw + sends[0]['attachment']))
            mux.kvy.processEscrows()
            assert groups[0].kever.serder.said == ixn.said


@pytest.mark.parametrize('route, propose', [('incept', propose_incept),
                                            ('interact', propose_interact)],
                         ids=['incept', 'interact'])
def test_join_v2_group_event_requires_v2_configuration(route, propose):
    with participant_stores(temp=False, base=f'join-{uuid4().hex}') as (hbys, groups, rgys):
        _, attrs, _, _ = propose(hbys, groups, rgys)
        with restart_join(hbys[1], rgys[1], version=None) as joined:
            with pytest.raises(ConfigurationError, match='--version 2.0'):
                next(getattr(joined, route)(attrs))
            assert not joined.postman.evts


def test_join_refuses_v2_interaction_of_another_identifier():
    """The signed group must be the one the nested interaction belongs to."""
    with participant_stores(temp=False, base=f'join-{uuid4().hex}') as (hbys, groups, rgys):
        ixn = groups[0].mhab.interact(framed=True, version=Vrsn_2_0, gvrsn=Vrsn_2_0)
        wrapper, atc = multisigInteractExn(groups[0], aids=groups[0].smids, ixn=ixn,
                                           version=Vrsn_2_0, gvrsn=Vrsn_2_0)
        attrs, _, _ = deliver(hbys, rgys, wrapper, atc, version=Vrsn_2_0)
        with restart_join(hbys[1], rgys[1], auto=True) as joined:
            with pytest.raises(ValidationError, match='does not match its selected group'):
                next(joined.interact(attrs))
            assert not joined.postman.evts
