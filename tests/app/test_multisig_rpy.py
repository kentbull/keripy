"""KERI v2 group reply proposals approved through the real multisig join command."""

from uuid import uuid4

import pytest
from hio.base import tyming

from keri import Kinds, Vrsn_1_0, Vrsn_2_0
from keri.app.grouping import multisigRpyExn
from keri.cli.commands.ends.add import RoleDoer
from keri.cli.commands.location.add import LocationDoer
from keri.core import Parser, reply
from keri.kering import ConfigurationError
from keri.peer.exchanging import loadParsedNestedSubstreams
from tests.app.test_multisig_rip import participant_stores, processors, restart_join


SALTS = ['1AAH' + 'A' * 96, '1AAH' + 'B' * 96]


def propose(hbys, groups, rgys, *, route='/end/role/add', data=None, version=Vrsn_2_0,
            framing=None, **kwa):
    """Retain groups[0]'s signed reply proposal at itself and at the joining member.

    ``version`` is that of the reply and its wrapper. ``framing`` is the attachment
    genus of the reply, when it differs.
    """
    framing = framing if framing is not None else version
    gid = groups[0].pre
    data = data if data is not None else dict(cid=gid, role='mailbox', eid=groups[2].mhab.pre)
    rserder = reply(pre=gid, route=route, data=data, pvrsn=version, kind=Kinds.json)
    signed = groups[0].endorse(rserder, framed=True, gvrsn=framing)
    wrapper, atc = multisigRpyExn(groups[0], signed, version=version, gvrsn=framing, **kwa)

    _, mux, proposer = processors(hbys[0], rgys[0], version=version)
    # As in `kli ends add`, the proposer parses its own signed reply before proposing it.
    Parser(version=framing, kvy=mux.kvy, rvy=mux.rvy).parse(ims=bytearray(signed), local=True)
    proposer.parse(ims=bytearray(wrapper.raw + atc), local=True)
    notifier, _, receiver = processors(hbys[1], rgys[1], version=version)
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
        joined.hby.kvy.processEscrows()
        joined.counselor.processEscrows()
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


@pytest.mark.parametrize('framing, configured', [
    (Vrsn_1_0, Vrsn_1_0),
    (Vrsn_1_0, None),
    (Vrsn_1_0, Vrsn_2_0),
    (Vrsn_2_0, Vrsn_1_0),
], ids=['v1-as-v1', 'v1-unversioned', 'v1-as-v2', 'v2-framing-as-v1'])
def test_join_approves_v1_group_reply(framing, configured):
    """The proposal decides the framing, whatever --version the approver runs with."""
    with participant_stores(temp=False, base=f'rpy-{uuid4().hex}',
                            version=Vrsn_1_0) as (hbys, groups, rgys):
        rserder, wrapper, attrs, proposer, mux = propose(hbys, groups, rgys, version=Vrsn_1_0,
                                                         framing=framing)
        gid, eid = groups[0].pre, groups[2].mhab.pre

        with restart_join(hbys[1], rgys[1], version=configured, auto=True) as joined:
            joined.org.update(wrapper.pre, dict(alias='proposer'))
            approved, sends = drive(joined, joined.rpy(attrs))

            assert approved is True
            assert joined.hby.db.ends.get(keys=(gid, 'mailbox', eid)).allowed
            assert {evt['dest'] for evt in sends} == {groups[0].mhab.pre, groups[2].mhab.pre}
            own = sends[0]['serder']
            assert own.pvrsn == sends[0]['gvrsn'] == Vrsn_1_0
            assert own.ked['e']['rpy'] == rserder.ked

            # The proposer completes the threshold from the joiner's copy alone.
            assert groups[0].db.ends.get(keys=(gid, 'mailbox', eid)) is None
            proposer.parse(ims=bytearray(own.raw + sends[0]['attachment']))
            mux.rvy.processEscrowReply()
            assert groups[0].db.ends.get(keys=(gid, 'mailbox', eid)).allowed


def test_v1_group_reply_approver_uses_a_later_approval():
    """With a threshold of three, a joiner completes when the third member's copy arrives."""
    with participant_stores(temp=False, base=f'rpy-{uuid4().hex}', version=Vrsn_1_0,
                            threshold=3) as (hbys, groups, rgys):
        rserder, wrapper, attrs, _, _ = propose(hbys, groups, rgys, version=Vrsn_1_0)
        gid, eid = groups[0].pre, groups[2].mhab.pre
        third, atc = multisigRpyExn(groups[2], groups[2].endorse(rserder, gvrsn=Vrsn_1_0),
                                    version=Vrsn_1_0)

        with restart_join(hbys[1], rgys[1], version=Vrsn_1_0, auto=True) as joined:
            joined.org.update(wrapper.pre, dict(alias='proposer'))
            approval = joined.rpy(attrs)
            for _ in groups[1:]:
                next(approval)
                sent = joined.postman.evts.popleft()
                joined.postman.cues.append(dict(said=sent['serder'].said))
            next(approval)
            assert joined.hby.db.ends.get(keys=(gid, 'mailbox', eid)) is None

            joined.psr.parse(ims=bytearray(third.raw + atc))
            assert drive(joined, approval) == (True, [])
            assert joined.hby.db.ends.get(keys=(gid, 'mailbox', eid)).allowed


def test_ends_add_marks_v2_framing_of_v1_group_reply():
    """An unversioned `kli ends add` signs a v1 reply with v2 framing, so it must say so."""
    with participant_stores(temp=False, base=f'rpy-{uuid4().hex}',
                            version=Vrsn_1_0) as (hbys, groups, rgys):
        gid, eid = groups[0].pre, groups[2].mhab.pre
        name, base = hbys[0].name, hbys[0].base
        rgys[0].close()
        hbys[0].close()
        adding = RoleDoer(name=name, base=base, alias='issuer', bran=None, role='mailbox', eid=eid)
        try:
            proposal = adding.roleDo(tyming.Tymist().tymen())
            next(proposal)
            next(proposal)
            sent = adding.postman.evts[0]
            assert sent['serder'].ked['a'] == dict(gid=gid, cgvrsn=[2, 0])

            notifier, _, receiver = processors(hbys[1], rgys[1], version=Vrsn_1_0)
            receiver.parse(ims=bytearray(sent['serder'].raw + sent['attachment']))
            attrs = next(notifier.noter.notes.getTopItemIter())[1].attrs
            notifier.noter.close()
            with restart_join(hbys[1], rgys[1], version=None, auto=True) as joined:
                joined.org.update(groups[0].mhab.pre, dict(alias='proposer'))
                approved, _ = drive(joined, joined.rpy(attrs))
                assert approved is True
                assert joined.hby.db.ends.get(keys=(gid, 'mailbox', eid)).allowed
        finally:
            adding.mux.notifier.noter.close()
            adding.hby.close()


@pytest.mark.parametrize('version', [Vrsn_1_0, Vrsn_2_0], ids=['v1', 'v2'])
def test_join_approves_group_location(monkeypatch, capsys, version):
    """A location proposal, here from a member with no contact record, is shown and completed."""
    with participant_stores(temp=False, base=f'rpy-{uuid4().hex}',
                            version=version) as (hbys, groups, rgys):
        gid, url = groups[0].pre, 'http://127.0.0.1:5642/group'
        _, wrapper, attrs, proposer, mux = propose(
            hbys, groups, rgys, route='/loc/scheme',
            data=dict(eid=gid, scheme='http', url=url), version=version)

        with restart_join(hbys[1], rgys[1], version=version) as joined:
            monkeypatch.setattr('builtins.input', lambda prompt: 'y')
            capsys.readouterr()
            approved, sends = drive(joined, joined.rpy(attrs))

            assert approved is True
            shown = capsys.readouterr().out
            assert f'Endpoint Location (from Unknown Participant {wrapper.pre})' in shown
            assert f'URL: {url}' in shown
            assert f'Location {url} added for aid {gid} with scheme http' in shown
            assert joined.hby.db.locs.get(keys=(gid, 'http')).url == url

            # The proposer completes the threshold from the joiner's copy alone.
            assert groups[0].db.locs.get(keys=(gid, 'http')) is None
            proposer.parse(ims=bytearray(sends[0]['serder'].raw + sends[0]['attachment']))
            mux.rvy.processEscrowReply()
            assert groups[0].db.locs.get(keys=(gid, 'http')).url == url


def test_join_approves_group_end_role_removal(capsys):
    with participant_stores(temp=False, base=f'rpy-{uuid4().hex}') as (hbys, groups, rgys):
        gid, eid = groups[0].pre, groups[2].mhab.pre
        data = dict(cid=gid, role='mailbox', eid=eid)
        added = reply(pre=gid, route='/end/role/add', data=data, pvrsn=Vrsn_2_0, kind=Kinds.json)
        for hby in hbys[:2]:
            for group in groups[:2]:
                Parser(version=Vrsn_2_0, kvy=hby.kvy, rvy=hby.rvy).parse(
                    ims=group.endorse(added, gvrsn=Vrsn_2_0), local=True)
            assert hby.db.ends.get(keys=(gid, 'mailbox', eid)).allowed
        _, _, attrs, _, _ = propose(hbys, groups, rgys, route='/end/role/cut', data=data)

        with restart_join(hbys[1], rgys[1], auto=True) as joined:
            approved, sends = drive(joined, joined.rpy(attrs))
            assert approved is True
            assert len(sends) == 2
            assert not joined.hby.db.ends.get(keys=(gid, 'mailbox', eid)).allowed
            shown = capsys.readouterr().out
            assert 'Endpoint Role Removal' in shown
            assert 'End role authorization removed for role mailbox' in shown


def test_join_refuses_location_of_another_endpoint_provider():
    """The group cannot sign for a location that only the endpoint provider may set."""
    with participant_stores(temp=False, base=f'rpy-{uuid4().hex}') as (hbys, groups, rgys):
        _, _, attrs, _, _ = propose(
            hbys, groups, rgys, route='/loc/scheme',
            data=dict(eid=groups[2].mhab.pre, scheme='http', url='http://127.0.0.1:5642/'))
        with restart_join(hbys[1], rgys[1], auto=True) as joined:
            with pytest.raises(ValueError, match='wrong endpoint provider'):
                next(joined.rpy(attrs))
            assert not joined.postman.evts


def test_join_refuses_unsupported_reply_route_by_name(capsys):
    with participant_stores(temp=False, base=f'rpy-{uuid4().hex}') as (hbys, groups, rgys):
        _, _, attrs, _, _ = propose(hbys, groups, rgys, route='/introduce', data=dict(oobi='url'))
        with restart_join(hbys[1], rgys[1], auto=True) as joined:
            assert drive(joined, joined.rpy(attrs)) == (False, [])
            assert 'Unsupported reply route /introduce' in capsys.readouterr().out


@pytest.mark.parametrize('command', ['ends', 'location'])
@pytest.mark.parametrize('version', [Vrsn_1_0, Vrsn_2_0], ids=['v1', 'v2'])
def test_command_proposal_completes_from_join_approval(command, version):
    """The command wraps its reply in the selected version and finishes on the joiner's copy."""
    with participant_stores(temp=False, base=f'rpy-{uuid4().hex}',
                            version=version) as (hbys, groups, rgys):
        gid, eid = groups[0].pre, groups[2].mhab.pre
        url = 'http://127.0.0.1:5642/group'
        options = dict(name=hbys[0].name, base=hbys[0].base, alias='issuer', bran=None,
                       version=version)
        rgys[0].close()
        hbys[0].close()
        if command == 'ends':
            doer = RoleDoer(role='mailbox', eid=eid, **options)
        else:
            doer = LocationDoer(url=url, eid=None, **options)

        def recorded(hby):
            if command == 'ends':
                end = hby.db.ends.get(keys=(gid, 'mailbox', eid))
                return end is not None and end.allowed
            loc = hby.db.locs.get(keys=(gid, 'http'))
            return loc is not None and loc.url == url

        try:
            proposal = doer.roleDo(tyming.Tymist().tymen())
            next(proposal)
            next(proposal)
            assert {evt['dest'] for evt in doer.postman.evts} == {groups[1].mhab.pre,
                                                                  groups[2].mhab.pre}
            for evt in doer.postman.evts:
                assert evt['serder'].pvrsn == evt['gvrsn'] == version
                assert evt.get('stream', False) is (version == Vrsn_2_0)
            sent = doer.postman.evts[0]

            notifier, _, receiver = processors(hbys[1], rgys[1], version=version)
            receiver.parse(ims=bytearray(sent['serder'].raw + sent['attachment']))
            attrs = next(notifier.noter.notes.getTopItemIter())[1].attrs
            notifier.noter.close()
            with restart_join(hbys[1], rgys[1], version=version, auto=True) as joined:
                approved, sends = drive(joined, joined.rpy(attrs))
                assert approved is True
                assert recorded(joined.hby)

            next(proposal)
            assert not recorded(doer.hby)
            assert not doer.witpub.msgs
            doer.psr.parse(ims=bytearray(sends[0]['serder'].raw + sends[0]['attachment']))
            next(proposal)
            assert recorded(doer.hby)
            assert doer.witpub.msgs
        finally:
            doer.mux.notifier.noter.close()
            if doer.rgy is not None:
                doer.rgy.close()
            doer.hby.close()
