# -*- encoding: utf-8 -*-
"""
tests.db.dbing module

"""

from contextlib import closing
import logging
import os
import socket

import pytest

from hio import hioing
from hio.base import doing
from hio.help import ogler
from hio.core.tcp import clienting, serving

from keri import Version, Kinds, Vrsn_1_0, Vrsn_2_0
from keri.core import Salter, Diger, MtrDex, SerderKERI, incept
from keri.app import (Director, Directant, Reactor, Reactant, directing,
                      openHab, openHby, runController)
from keri.demo import setupDemoController
from tests.support.transport import makeRemoter



@pytest.fixture()
def directHabs():
    """Provide temporary sender and receiver habitats for direct-mode tests."""
    with openHab(name="alice-directing", temp=True) as (_, alice), \
            openHab(name="bob-directing", temp=True) as (_, bob):
        yield alice, bob


def test_directing_defaults_use_hab_version_and_kind():
    with openHby(name="director-defaults", base="test") as hby:
        hab = hby.makeHab(name="director-defaults", kind=Kinds.cesr)
        client = clienting.Client(host='127.0.0.1', port=5631)

        director = Director(hab=hab, client=client)
        reactor = Reactor(hab=hab, client=client)

        assert director.version == Version
        assert director.kind == Kinds.cesr
        assert reactor.parser.version == Version


def test_directing_basic(unused_tcp_port_factory):
    """
    Test directing
    """
    ogler.resetLevel(level=logging.INFO)

    raw = b"raw salt to test"

    #  create bob signers and secrecies
    bobSigners = Salter(raw=raw).signers(count=8, path="bob", temp=True)
    bobSecrecies = [[signer.qb64] for signer in bobSigners]

    # bob inception transferable (nxt digest not empty)
    bobSerder = incept(keys=[bobSigners[0].verfer.qb64],
                                ndigs=[Diger(ser=bobSigners[1].verfer.qb64b).qb64],
                                code=MtrDex.Blake3_256, kind=Kinds.cesr)

    bob = bobSerder.ked["i"]
    assert bob == 'EOzUwijAAd525ZSKOID4E-wEtOeJdzxcjfDBfyd3JiB1'


    #  create eve signers and secrecies
    eveSigners = Salter(raw=raw).signers(count=8, path="eve", temp=True)
    eveSecrecies = [[signer.qb64] for signer in eveSigners]

    # eve inception transferable (nxt digest not empty)
    eveSerder = incept(keys=[eveSigners[0].verfer.qb64],
                                ndigs=[Diger(ser=eveSigners[1].verfer.qb64b).qb64],
                                code=MtrDex.Blake3_256, kind=Kinds.cesr)

    eve = eveSerder.ked["i"]
    assert eve == 'EBHhT6J7lAlaMPL4IseuNbvTuDktQ5epySJNwXL1Je61'


    with (openHby(name="eve", base="test") as eveHby,
          openHby(name="bob", base="test") as bobHby):

        limit = 1.0
        tock = 0.03125
        doist = doing.Doist(limit=limit, tock=tock)

        bobPort = unused_tcp_port_factory()
        evePort = unused_tcp_port_factory()

        # setup bob
        bobHab = bobHby.makeHab(name="Bob", secrecies=bobSecrecies, kind=Kinds.cesr)
        assert bobHab.iserder.said == bobSerder.said
        assert bobHab.pre == bob

        bobClient = clienting.Client(tymth=doist.tymen(), host='127.0.0.1', port=evePort)
        bobClientDoer = clienting.ClientDoer(tymth=doist.tymen(), client=bobClient)

        bobDirector = Director(hab=bobHab, client=bobClient)
        assert bobDirector.hab == bobHab
        assert bobDirector.client == bobClient
        assert id(bobDirector.hab.kvy.kevers) == id(bobHab.kevers)
        assert bobDirector.hab.kvy.db == bobHby.db

        bobReactor = Reactor(hab=bobHab, client=bobClient)
        assert bobReactor.hab == bobHab
        assert bobReactor.client == bobClient
        assert id(bobReactor.hab.kvy.kevers) == id(bobHab.kevers)
        assert bobReactor.hab.kvy.db == bobHby.db
        assert id(bobReactor.parser.ims) == id(bobReactor.client.rxbs)
        assert id(bobReactor.client.rxbs) == id(bobDirector.client.rxbs)

        bobServer = serving.Server(host="", port=bobPort)
        bobServerDoer = serving.ServerDoer(server=bobServer)

        bobDirectant = Directant(hab=bobHab, server=bobServer)
        assert bobDirectant.hab == bobHab
        assert bobDirectant.server == bobServer
        # Bob's Reactants created on demand

        # setup eve
        eveHab = eveHby.makeHab(name="Eve", secrecies=eveSecrecies, kind=Kinds.cesr)
        print(eveHab.iserder.pretty())
        print(eveSerder.pretty())
        assert eveHab.iserder.said == eveSerder.said
        assert eveHab.pre == eve

        eveClient = clienting.Client(tymth=doist.tymen(), host='127.0.0.1', port=bobPort)
        eveClientDoer = clienting.ClientDoer(tymth=doist.tymen(), client=eveClient)

        eveDirector = Director(hab=eveHab, client=eveClient)
        assert eveDirector.hab == eveHab
        assert eveDirector.client == eveClient
        assert id(eveDirector.hab.kvy.kevers) == id(eveHab.kevers)
        assert eveDirector.hab.kvy.db == eveHby.db

        eveReactor = Reactor(hab=eveHab, client=eveClient)
        assert eveReactor.hab == eveHab
        assert eveReactor.client == eveClient
        assert id(eveReactor.hab.kvy.kevers) == id(eveHab.kevers)
        assert eveReactor.hab.kvy.db == eveHby.db
        assert id(eveReactor.parser.ims) == id(eveReactor.client.rxbs)
        assert id(eveReactor.client.rxbs) == id(eveDirector.client.rxbs)

        eveServer = serving.Server(host="", port=evePort)
        eveServerDoer = serving.ServerDoer(server=eveServer)

        eveDirectant = Directant(hab=eveHab, server=eveServer)
        assert eveDirectant.hab == eveHab
        assert eveDirectant.server == eveServer
        # Eve's Reactants created on demand

        bobMsgTx = b"Hi Eve I am  Bob"
        bobDirector.client.tx(bobMsgTx)

        eveMsgTx = b"Hi Bob its me Eve"
        eveDirector.client.tx(eveMsgTx)

        doers = [bobClientDoer, bobDirector, bobReactor, bobServerDoer, bobDirectant,
                 eveClientDoer, eveDirector, eveReactor, eveServerDoer, eveDirectant]
        doist.do(doers=doers)
        assert doist.tyme == limit

        assert bobClient.opened is False
        assert bobServer.opened is False
        assert eveClient.opened is False
        assert eveServer.opened is False

        assert not bobClient.txbs
        ca, ix = list(eveServer.ixes.items())[0]
        eveMsgRx = bytes(ix.rxbs)  # ColdStart Error flushes buffer
        assert eveMsgRx == b''
        # assert eveMsgRx == bobMsgTx

        assert not eveClient.txbs
        ca, ix = list(bobServer.ixes.items())[0]
        bobMsgRx = bytes(ix.rxbs)  # ColdStart Error flushes buffer
        assert bobMsgRx == b''
        # assert bobMsgRx == eveMsgTx

    assert not os.path.exists(eveHby.db.path)
    assert not os.path.exists(bobHby.db.path)

    ogler.resetLevel(level=ogler.level)
    """End Test"""


# A read may end inside the body, between body and attachments, or inside an attachment.
@pytest.mark.parametrize("where", ["body", "boundary", "attachments"])
@pytest.mark.parametrize("version", [Vrsn_1_0, Vrsn_2_0])
def test_reactant_parses_message_split_across_reads(directHabs, version, where):
    """TCP does not keep message boundaries, so a message may arrive in two reads."""
    alice, bob = directHabs
    message = alice.msgOwnEvent(sn=0, gvrsn=version)
    size = SerderKERI(raw=bytes(message)).size
    split = dict(body=size // 2, boundary=size, attachments=size + 30)[where]
    remoter = makeRemoter(message[:split])
    reactant = Reactant(hab=bob, remoter=remoter)
    dog = reactant.msgDo(tymth=lambda: 0.0, tock=0.0)
    try:
        next(dog)
        next(dog)  # Parse what has arrived.
        assert alice.pre not in bob.kevers

        remoter.rxbs.extend(message[split:])
        next(dog)
        assert alice.pre in bob.kevers
    finally:
        dog.close()


# With an existing transport error, rejection must retain that original cause.
@pytest.mark.parametrize("priorFailure", [False, True])
def test_reactor_logs_response_rejected_after_transmit_cutoff(
        directHabs, monkeypatch, priorFailure):
    """A terminal client rejects response admission without escaping the Reactor.
    Log the rejected byte count and preserve an earlier transport error, if any;
    bytes admitted before failure remain queued and no success is logged.
    """
    alice, _ = directHabs
    with closing(clienting.Client(host="127.0.0.1", port=5631)) as client:
        reactor = Reactor(hab=alice, client=client)
        client.tx(b"previously queued response")
        client.txCutoff = True
        cause = OSError("original send failure") if priorFailure else None
        client.error = cause  # Otherwise hio records the admission error itself.
        errors, infos = [], []
        monkeypatch.setattr(directing.logger, "error",
                            lambda msg, *args: errors.append(msg % args))
        monkeypatch.setattr(directing.logger, "info",
                            lambda msg, *args: infos.append(msg % args))
        msg = alice.msgOwnInception()

        reactor.sendMessage(msg, label="receipt")

        assert client.txbs == b"previously queued response"
        assert len(errors) == 1
        assert "after transmit cutoff" in errors[0]
        assert f"rejected={len(msg)}" in errors[0]
        assert not infos  # Rejected admission must not produce the success log.
        if priorFailure:
            assert client.error is cause  # Do not replace the originating failure.
            assert str(cause) in errors[0]
        else:
            assert isinstance(client.error, hioing.TransmitClosedError)
            assert str(client.error) in errors[0]


def test_reactant_logs_response_rejected_after_transmit_cutoff(directHabs, monkeypatch):
    """A peer reset while Bob still owes responses must not stop his server.
    The Remoter rejects the response; the Reactant logs it and stays scheduled.
    """
    _, bob = directHabs
    remoter = makeRemoter()
    remoter.txCutoff = True
    remoter.error = ConnectionResetError("peer reset")
    reactant = Reactant(hab=bob, remoter=remoter)
    errors = []
    monkeypatch.setattr(directing.logger, "error",
                        lambda msg, *args: errors.append(msg % args))

    reactant.sendMessage(b"receipt", label="receipt")

    assert not remoter.txbs
    assert len(errors) == 1
    assert "rejected=7" in errors[0] and "peer reset" in errors[0]


def test_runcontroller_demo(unused_tcp_port_factory):
    """
    Test demo runController function
    """
    ogler.resetLevel(level=logging.DEBUG)

    name = "bob"  # must be one of 'bob', 'sam', 'eve'
    remote = unused_tcp_port_factory()
    local = unused_tcp_port_factory()
    expire = 1.0

    raw = b"raw salt to test"

    #  create secrecies
    secrecies = [[signer.qb64] for signer in
                 Salter(raw=raw).signers(count=8,
                                                path=name,
                                                temp=True)]

    doers = setupDemoController(secrecies=secrecies,
                                name=name,
                                remotePort=remote,
                                localPort=local,
                                kind=Kinds.cesr)

    # Listen on the remote port so the demo client connects. Recent macOS
    # reports EISCONN after a refused nonblocking connect, which hio's Client
    # treats as connected and then fails on getpeername().
    with socket.create_server(("127.0.0.1", remote)):
        runController(doers=doers, expire=expire)

    ogler.resetLevel(level=ogler.level)
    """End Test"""



if __name__ == "__main__":
    pass
    #test_runcontroller_demo_fix()
