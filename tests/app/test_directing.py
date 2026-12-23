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
from keri.core import (Salter, Diger, MtrDex, SerderKERI, Kevery, Parser, Revery,
                       Signer, incept, messagize)
from keri.app import (Director, Directant, Reactor, Reactant, directing,
                      openHab, openHby, runController)
from keri.demo import setupDemoController
from keri.kering import ShortageError
from tests.support.scheduling import openDoist
from tests.support.transport import makeRemoter, openTcpPair



@pytest.fixture()
def directHabs():
    """Provide temporary sender and receiver habitats for direct-mode tests."""
    with openHab(name="alice-directing", temp=True) as (_, alice), \
            openHab(name="bob-directing", temp=True) as (_, bob):
        yield alice, bob


def drainSocket(sock):
    """Return all currently readable bytes without blocking."""
    sock.setblocking(False)
    received = bytearray()
    while True:
        try:
            data = sock.recv(4096)
        except BlockingIOError:
            break
        if not data:
            break
        received.extend(data)
    return bytes(received)


def recurUntil(doist, condition, message):
    """Recur a bounded Doist until condition is true or its limit expires."""
    if doist.limit is None or doist.limit <= 0.0:
        raise ValueError("recurUntil requires a positive Doist limit")

    stop = doist.tyme + doist.limit
    while not condition():
        if doist.tyme >= stop:
            raise AssertionError(message)
        doist.recur()


def receiptedBy(sender, receiver):
    """Whether sender stored receiver's validator receipt of sender's inception."""
    topkeys = (sender.pre, sender.iserder.said, receiver.pre)
    return any(sender.db.vrcs.getTopItemIter(keys=topkeys))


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


def test_reactant_drains_complete_messages_after_receive_cutoff(directHabs):
    """Parse both buffered events after receive EOF, which completes the RX drain.
    Bob must advance Alice's key state through both events without receive failure.
    This checks inbound parsing only; Bob's receipt cues are not sent to Alice.
    """
    alice, bob = directHabs

    first = alice.msgOwnEvent(sn=0)
    alice.interact()
    second = alice.msgOwnEvent(sn=1)

    remoter = makeRemoter(first + second, cutoff=True)
    reactant = Reactant(hab=bob, remoter=remoter)
    dog = reactant.msgDo(tymth=lambda: 0.0, tock=0.0)

    assert next(dog) == 0.0  # Prime msgDo at its enter-context yield.

    assert not reactant.rxDrained  # Buffered input still prevents drain.

    assert next(dog) == 0.0  # Parse and dispatch every buffered message.
    assert not reactant.messageInProgress
    assert reactant.rxDrained  # Both complete messages reached a safe EOF boundary.
    assert not reactant.rxFailed
    assert reactant.kevery.kevers[alice.pre].sn == 1
    dog.close()


def test_reactant_rejects_incomplete_message_at_receive_cutoff(directHabs):
    """Treat EOF within a body or its attachments as incomplete-message failure.
    Record ShortageError and discard the unusable remainder without reporting
    successful receive drain.
    """
    alice, bob = directHabs

    message = alice.msgOwnEvent(sn=0)
    bodySize = SerderKERI(raw=bytes(message)).size

    # Exercise shortages in the body, at its boundary, and in attachments.
    for cut in (10, bodySize, len(message) - 1):
        remoter = makeRemoter(message[:cut], cutoff=True)
        reactant = Reactant(hab=bob, remoter=remoter)
        dog = reactant.msgDo(tymth=lambda: 0.0, tock=0.0)

        assert next(dog) == 0.0  # Prime msgDo at its enter-context yield.
        assert next(dog) == 0.0  # Turn the parser shortage at EOF into failure.
        assert not reactant.messageInProgress
        assert not reactant.rxDrained
        assert reactant.rxFailed  # Incomplete EOF is terminal, never a clean drain.
        assert isinstance(reactant.rxError, ShortageError)
        assert "buffered bytes remain" in str(reactant.rxError)
        assert not remoter.rxbs  # Discard the unusable suffix after recording failure.
        dog.close()


# False: attachments arrive later; True: receive EOF arrives before the attachments.
@pytest.mark.parametrize("cutoff", [False, True])
def test_reactant_tracks_consumed_partial_message(directHabs, cutoff):
    """An empty buffer is not drained while the parser still needs attachments.
    Supplying them completes and accepts the event; receive cutoff instead
    fails the partial message without accepting it.
    """
    alice, bob = directHabs
    message = alice.msgOwnEvent(sn=0)
    bodySize = SerderKERI(raw=bytes(message)).size
    remoter = makeRemoter(message[:bodySize])
    reactant = Reactant(hab=bob, remoter=remoter)
    dog = reactant.msgDo(tymth=lambda: 0.0, tock=0.0)
    try:
        next(dog)
        next(dog)  # Consume the body, then wait for its attachments.
        assert not remoter.rxbs
        assert reactant.messageInProgress
        assert not reactant.rxDrained
        assert not reactant.rxFailed

        if cutoff:
            remoter.cutoff = True  # EOF makes the missing attachments unrecoverable.
        else:
            remoter.rxbs.extend(message[bodySize:])  # Supply the rest of the event.
        next(dog)
        # Both paths end parsing; only the non-cutoff case accepts the event.
        assert not reactant.messageInProgress
        assert reactant.rxFailed == cutoff
        assert reactant.rxDrained == (not cutoff)
        assert (alice.pre in bob.kevers) == (not cutoff)
    finally:
        dog.close()


def test_reactant_tracks_active_response_iterator(directHabs, monkeypatch):
    """A popped cue can still owe responses after the cue queue becomes empty.
    Report response production complete only when its iterator finishes,
    even though the generated bytes remain queued for transport.
    """
    _, bob = directHabs
    remoter = makeRemoter()
    reactant = Reactant(hab=bob, remoter=remoter)

    # Exercise the documented multiple-message-per-cue producer contract.
    def responses(cues):
        assert cues.pull() == {"kin": "multi"}
        yield b"first"
        yield b"second"

    monkeypatch.setattr(bob, "processCuesIter", responses)
    dog = reactant.cueDo(tymth=lambda: 0.0, tock=0.0)
    try:
        next(dog)  # Prime cueDo at its initial yield; no cues processed yet.
        assert reactant.responseSettled
        reactant.kevery.cues.append({"kin": "multi"})
        assert not reactant.responseSettled

        next(dog)  # Pop the cue, queue the first response, and suspend cueDo.
        assert remoter.txbs == b"first"
        assert not reactant.kevery.cues
        assert not reactant.responseSettled  # The popped cue still owes output.
        next(dog)  # Resume the same producer and queue its second response.
        assert remoter.txbs == b"firstsecond"
        assert not reactant.responseSettled  # Producer exhaustion is not observed yet.
        next(dog)  # Observe producer exhaustion and clear cueInProgress.
        assert reactant.responseSettled  # Local production, not transport drain.
        assert remoter.txbs
    finally:
        dog.close()
    assert not reactant.cueInProgress


def answerOnce(reactant):
    """Parse a Reactant's buffered input and answer the cues it raises."""
    dogs = [reactant.msgDo(tymth=lambda: 0.0, tock=0.0),
            reactant.cueDo(tymth=lambda: 0.0, tock=0.0)]
    try:
        for dog in dogs:
            next(dog)  # enter
        next(dogs[0])
        while reactant.kevery.cues:
            next(dogs[1])
    finally:
        for dog in dogs:
            dog.close()


def test_reactant_survives_event_without_enough_witness_receipts(directHabs):
    """Bob escrows an event whose witnesses have not receipted it, and sends nothing.

    The escrow cues a query that names no one to ask."""
    alice, bob = directHabs
    witness = Signer(transferable=False).verfer.qb64  # not Bob, and has not receipted
    witnessed = incept(keys=[alice.kever.verfers[0].qb64], wits=[witness],
                       code=MtrDex.Blake3_256)
    sigers = alice.mgr.sign(ser=witnessed.raw, verfers=alice.kever.verfers)
    message = messagize(witnessed, sigers=sigers)
    reactant = Reactant(hab=bob, remoter=makeRemoter(message))

    answerOnce(reactant)

    assert bob.db.pwes.get(keys=witnessed.pre, on=0)
    assert not reactant.kevery.cues
    assert not reactant.remoter.txbs


def test_reactant_answers_key_state_query(directHabs):
    """Bob signs the key state Alice asks him for, but not one asked of someone else."""
    alice, bob = directHabs
    message = alice.msgOwnInception()
    message.extend(alice.query(pre=alice.pre, src=bob.pre, route="ksn"))
    reactant = Reactant(hab=bob, remoter=makeRemoter(message))
    answerOnce(reactant)

    revery = Revery(db=alice.db)
    kevery = Kevery(db=alice.db, lax=True, local=False, rvy=revery)
    kevery.registerReplyRoutes(router=revery.rtr)
    Parser(kvy=kevery, rvy=revery).parse(ims=bytearray(reactant.remoter.txbs))
    said = alice.db.knas.get(keys=(alice.pre, bob.pre))
    assert said is not None
    assert alice.db.ksns.get(keys=(said.qb64,)).d == alice.kever.serder.said

    message = alice.query(pre=alice.pre, src=alice.pre, route="ksn")
    reactant = Reactant(hab=bob, remoter=makeRemoter(message))
    answerOnce(reactant)
    assert not reactant.remoter.txbs


def test_cue_that_raises_does_not_stop_later_cues(directHabs):
    """A cue Bob cannot process is dropped, and he still answers the next one."""
    alice, bob = directHabs
    reactant = Reactant(hab=bob, remoter=makeRemoter())
    reactant.kevery.cues.extend([dict(kin="receipt"),
                                 dict(kin="replay", msgs=[b"one", b"two"])])
    answerOnce(reactant)
    assert reactant.remoter.txbs == b"onetwo"


def test_reactor_sends_replay_messages(directHabs):
    """A Reactor sends a replay, which is cued as a list of messages, as one stream."""
    alice, _ = directHabs
    with closing(clienting.Client(host="127.0.0.1", port=5631)) as client:
        reactor = Reactor(hab=alice, client=client)
        reactor.kevery.cues.append(dict(kin="replay", msgs=[b"one", b"two"]))
        dog = reactor.cueDo(tymth=lambda: 0.0, tock=0.0)
        try:
            next(dog)
            next(dog)
            assert client.txbs == b"onetwo"
        finally:
            dog.close()


def test_directant_drains_response_after_peer_half_close(directHabs):
    """EOF before Reactant creation must not discard Alice's buffered request.
    Bob drains its response before closing; Alice reads and accepts Bob's receipt.
    This proves delivery over this socket, not remote durable storage.
    """
    alice, bob = directHabs
    with (
        openTcpPair(tymeout=1.0) as (server, remoter, peerSocket),
        openDoist(
            doers=[
                directant := Directant(hab=bob, server=server),
                serving.ServerDoer(server=server),
            ],
            tock=0.03125, limit=1.0,
        ) as doist,
    ):
        ca = remoter.ca
        remoter.wind(doist.tymen())
        server.ixes[ca] = remoter  # Register after ServerDoer has reopened the server.

        peerSocket.sendall(alice.msgOwnEvent(sn=0))
        peerSocket.shutdown(socket.SHUT_WR)  # Send EOF but keep response reads open.
        # Exercise EOF arriving before Directant creates the per-connection parser.
        remoter.serviceReceives()
        assert remoter.cutoff and remoter.rxbs

        # Parse the request, drain its receipt, and then remove the connection.
        recurUntil(
            doist,
            condition=lambda: ca not in server.ixes,
            message="peer-half-closed connection did not drain its response",
        )

        assert alice.pre in bob.kevers  # should have processed request before close
        response = drainSocket(peerSocket)
        alice.psr.parse(ims=bytearray(response))  # Process Bob's inception and receipt.
        assert receiptedBy(alice, bob)
        assert not remoter.txbs  # should have drained the local response buffer
        assert ca not in directant.rants
        assert ca not in directant.drainStops


# Neither case has a Reactant: the second adds output with no application owner.
@pytest.mark.parametrize("queued", [b"", b"ownerless output"])
def test_directant_closes_receive_cutoff_without_buffered_input(directHabs, queued):
    """An EOF connection without input or a Reactant closes immediately.
    Both an empty send buffer and unexpected ownerless output avoid a speculative
    drain deadline; neither case has application work to supervise.
    """
    _, bob = directHabs

    remoter = makeRemoter(cutoff=True)
    remoter.txbs.extend(queued)
    ca = remoter.ca
    server = serving.Server()
    server.ixes[ca] = remoter
    directant = Directant(hab=bob, server=server)
    directant.wind(lambda: 0.0)
    dog = directant.serviceDo(tymth=lambda: 0.0, tock=0.0)

    next(dog)  # Prime serviceDo at its enter-context yield.
    next(dog)  # Remove the EOF connection without creating a Reactant or deadline.
    assert ca not in server.ixes
    assert ca not in directant.rants
    assert ca not in directant.drainStops  # should remove deadline bookkeeping

    dog.close()
    server.close()


# Removal leaves the address vacant; replacement reuses it with a different Remoter.
@pytest.mark.parametrize("replace", [False, True])
def test_directant_reconciles_transport_removed_reactant(directHabs, monkeypatch, replace):
    """Remove a stale Reactant and deadline before it can parse more buffered input.
    Model HIO removal during a drain; optionally reuse the same address and prove
    that the replacement socket survives and receives its own Reactant.
    """
    alice, bob = directHabs
    replacementSocket, replacementPeer = socket.socketpair()
    with (
        replacementSocket, replacementPeer,
        openTcpPair(tymeout=1.0) as (server, remoter, peerSocket),
        openDoist(
            doers=[directant := Directant(hab=bob, server=server)],
            tock=0.03125, limit=1.0,
        ) as doist,
    ):
        ca = remoter.ca
        remoter.wind(doist.tymen())
        server.ixes[ca] = remoter
        errors = []
        monkeypatch.setattr(directing.logger, "error",
                            lambda msg, *args: errors.append(msg % args))

        doist.recur()  # Create the original Reactant while the transport is open.
        oldRant = directant.rants[ca]
        pending = b"pending response"
        oldRant.sendMessage(pending)
        remoter.cutoff = True
        doist.recur()  # Retain the queued output under an absolute drain deadline.
        assert ca in directant.drainStops

        # Accepted input remains buffered when HIO removes the failed transport.
        message = alice.msgOwnEvent(sn=0)
        remoter.rxbs.extend(message)
        server.removeIx(ca)  # HIO's removal path does not notify Directant.
        if replace:
            replacement = makeRemoter(cs=replacementSocket, tymeout=1.0)
            replacement.wind(doist.tymen())
            server.ixes[ca] = replacement  # Same address, different connection owner.

        doist.recur()  # Reconcile before either serviceDo or the stale child runs.
        assert oldRant not in directant.doers
        assert all(doer is not oldRant for _, _, doer in directant.deeds)
        assert not oldRant.deeds  # The child's generators were closed, not just unlisted.
        assert ca not in directant.drainStops
        assert alice.pre not in bob.kevers  # Stale input must not reach the KERI parser.
        assert remoter.rxbs == message
        assert any("after transport removed connection" in error for error in errors)
        assert any(f"rxbs={len(message)}" in error and f"txbs={len(pending)}" in error for error in errors)
        if replace:
            assert server.ixes[ca] is replacement
            assert directant.rants[ca] is not oldRant
            assert directant.rants[ca].remoter is replacement
            assert replacement.cs.fileno() >= 0  # Cleanup must not close the new socket.
            assert not replacement.cutoff and not replacement.txCutoff
        else:
            assert ca not in server.ixes  # No replacement means no connection or child.
            assert ca not in directant.rants


def test_directant_requires_finite_positive_drain_timeout(directHabs):
    """Reject zero, negative, infinite and NaN drain durations.
    Every retained EOF connection must have a finite positive lifetime bound.
    """
    _, bob = directHabs
    server = serving.Server()

    # A bounded drain deadline must be positive and finite.
    for drainTymeout in (0.0, -1.0, float("nan"), float("inf")):
        with pytest.raises(ValueError):
            Directant(hab=bob, server=server,
                                drainTymeout=drainTymeout)

    server.close()


def test_directant_timeout_services_boundary_input_before_drain(directHabs):
    """Input waiting at idle expiry refreshes the timer before local shutdown.
    Complete a split request at that boundary, then let idle expiry close normally;
    Alice must still be able to read and accept Bob's receipt after cleanup.
    """
    alice, bob = directHabs
    message = alice.msgOwnEvent(sn=0)

    # split message into two so it arrives across two ticks to test receive of second half refreshes remoter.tymer
    split = len(message) // 2
    msgFirstHalf = message[:split]
    msgSecondHalf = message[split:]

    # Two scheduler ticks until idle expiry.
    with (
        openTcpPair(msgFirstHalf, tymeout=0.0625) as (server, remoter, peerSocket),
        openDoist(
            doers=[
                directant := Directant(hab=bob, server=server),
                serving.ServerDoer(server=server),
            ],
            tock=0.03125, limit=1.0,
        ) as doist,
    ):
        ca = remoter.ca
        remoter.wind(doist.tymen())  # bind the remoter timer to the Doist scheduler timer
        server.ixes[ca] = remoter  # Register connection after ServerDoer has reopened the server.

        # First recurrence creates the Reactant.
        doist.recur()  # time accumulated = 1 tick or 0.03125
        assert ca in directant.rants
        rant = directant.rants[ca]

        # Second recurrence advances its parser to wait at the idle boundary.
        doist.recur()  # time accumulated = 2 ticks or 0.0625 - timeout/expiry occurs
        assert remoter.tymer.expired  # Establish that final receive runs at expiry.
        assert rant.messageInProgress

        # Final receive refreshes HIO's timer instead of closing at the boundary.
        peerSocket.sendall(msgSecondHalf)
        doist.recur()
        assert not remoter.cutoff  # Boundary input refreshed the timer before shutdown.
        assert not remoter.tymer.expired
        assert ca not in directant.drainStops  # No drain starts on a refreshed connection.

        # No further input: the next idle expiry initiates the bounded local drain.
        recurUntil(
            doist,
            condition=lambda: ca not in server.ixes,
            message="timed-out connection did not finish draining",
        )

        assert alice.pre in bob.kevers  # should have completed the split request
        assert rant.rxDrained
        assert not rant.rxFailed
        response = drainSocket(peerSocket)
        alice.psr.parse(ims=bytearray(response))  # Accept Bob's inception and receipt.
        assert receiptedBy(alice, bob)
        assert not remoter.txbs
        assert ca not in directant.rants
        assert ca not in directant.drainStops


def test_directant_tx_cutoff_accounts_for_unsent_response(
        directHabs, monkeypatch):
    """Terminal sending must still admit input waiting on the open receive side.
    Directant takes a final receive pass, then Bob parses the request during drain;
    its rejected response is logged separately from bytes queued before failure.
    """
    alice, bob = directHabs
    # Only Directant is scheduled: it must perform the final receive itself.
    with (
        openTcpPair(tymeout=1.0) as (server, remoter, peerSocket),
        openDoist(
            doers=[directant := Directant(hab=bob, server=server, drainTymeout=0.25)],
            tock=0.03125, limit=1.0,
        ) as doist,
    ):
        ca = remoter.ca
        remoter.tx(b"previously queued response")  # Admitted before the send side failed.
        remoter.txCutoff = True  # Send is terminal; receive still needs final service.
        remoter.wind(doist.tymen())  # bind the remoter timer to the Doist scheduler timer
        server.ixes[ca] = remoter  # Register connection after ServerDoer has reopened the server.

        # monkeypatch logging so we can make easy assertions on log messages later
        errors = []
        monkeypatch.setattr(directing.logger, "error",
                            lambda msg, *args: errors.append(msg % args))

        # Leave input in the kernel buffer for Directant's txCutoff receive pass.
        peerSocket.sendall(alice.msgOwnEvent(sn=0))
        assert not remoter.cutoff
        assert not remoter.rxbs

        recurUntil(
            doist,
            condition=lambda: ca not in server.ixes,
            message="transmit-cutoff connection did not terminate",
        )

        assert alice.pre in bob.kevers  # Final receive must still process the request.
        assert remoter.cutoff  # Directant initiated receive shutdown without peer EOF.
        assert remoter.txbs == b"previously queued response"  # New output was rejected.
        assert any("rejected=" in error and "rejected=0" not in error for error in errors)
        assert any("after transmit cutoff" in error for error in errors)  # expose terminal reason
        assert any(f"txbs={len(remoter.txbs)}" in error for error in errors)  # account for unsent bytes
        assert ca not in directant.rants
        assert ca not in directant.drainStops


def test_directant_idle_expiry_ends_incomplete_request(directHabs):
    """Idle expiry with no new input must end an incomplete request as a shortage.
    The active parser reaches receive failure before its Reactant is removed;
    no event or receipt is accepted for the truncated request.
    """
    alice, bob = directHabs
    message = alice.msgOwnEvent(sn=0)
    bodySize = SerderKERI(raw=bytes(message)).size
    partialMsg = message[:bodySize]  # will only send the body, no attachments, causing shortage error

    shortTimeout = 0.0625  # two-tick timeout to cause remoter.tymer expiry after two doist.recur() calls
    with (
        openTcpPair(partialMsg, tymeout=shortTimeout) as (server, remoter, peerSocket),
        openDoist(
            doers=[directant := Directant(hab=bob, server=server)],
            tock=0.03125, limit=1.0,
        ) as doist,
    ):
        ca = remoter.ca
        remoter.wind(doist.tymen())  # bind the remoter timer to the Doist scheduler timer
        server.ixes[ca] = remoter  # Register connection after ServerDoer has reopened the server.

        doist.recur()  # Create the Reactant while the idle timer is still running.
        rant = directant.rants[ca]
        doist.recur()  # Consume the body and wait for attachments at idle expiry.
        assert remoter.tymer.expired  # timeout occurs after two .recurs due to short timeout
        assert rant.messageInProgress
        assert not remoter.rxbs  # An empty buffer does not mean parsing is complete - missing attachments

        doist.recur()  # No boundary input: shut down receive but retain the active parser.
        assert remoter.cutoff
        assert directant.rants[ca] is rant
        # The parser has its own cadence; let it observe EOF before supervisor cleanup.
        recurUntil(doist, lambda: rant.rxFailed,
                   "idle-expired parser did not report its incomplete request")
        assert rant.rxFailed
        assert isinstance(rant.rxError, ShortageError)
        assert not rant.rxDrained

        recurUntil(doist, lambda: ca not in server.ixes,
                   "idle-expired partial request did not terminate")
        assert alice.pre not in bob.kevers
        assert not remoter.txbs
        # alice should not have received anything because bob errored on idle expiry prior to response
        assert not drainSocket(peerSocket)
        assert ca not in directant.rants
        assert ca not in directant.drainStops


def test_directant_response_drain_stops_at_absolute_deadline(
        directHabs, monkeypatch):
    """Partial send progress may refresh idle time but must not extend the drain deadline.
    Simulated one-byte sends leave output pending when the absolute deadline wins;
    removal must log the abandoned bytes and release the Reactant.
    """
    alice, bob = directHabs
    with (
        openTcpPair(alice.msgOwnEvent(sn=0), tymeout=1.0) as (server, remoter, peerSocket),
        openDoist(
            doers=[
                directant := Directant(hab=bob, server=server, drainTymeout=0.125),
                serving.ServerDoer(server=server),
            ],
            tock=0.03125, limit=1.0,
        ) as doist,
    ):
        ca = remoter.ca
        remoter.cutoff = True  # Begin with receive EOF and a buffered request.
        remoter.wind(doist.tymen())  # bind the remoter timer to the Doist scheduler timer
        server.ixes[ca] = remoter  # Register after ServerDoer has reopened the server.

        # Simulate one-byte writes that continually refresh HIO's idle timer.
        def serviceOneByteAndRefreshTimer():
            if remoter.txbs:
                del remoter.txbs[:1]
                remoter.refresh()

        monkeypatch.setattr(remoter, "serviceSends",
                            serviceOneByteAndRefreshTimer)
        errors = []
        monkeypatch.setattr(directing.logger, "error",
                            lambda msg, *args: errors.append(msg % args))

        # First recurrence fixes Directant's non-refreshing drain deadline.
        doist.recur()
        drainStop = directant.drainStops[ca]
        transportStop = doist.tyme + remoter.tymer.remaining
        transportRemaining = remoter.tymer.remaining

        # Second recurrence advances output and refreshes only HIO's timer.
        doist.recur()
        assert directant.drainStops[ca] == drainStop  # Partial sends cannot extend drain.
        assert doist.tyme + remoter.tymer.remaining > transportStop  # hio restarts idle time from now.
        assert remoter.tymer.remaining == transportRemaining  # Same duration after each tick.

        recurUntil(
            doist,
            condition=lambda: ca not in server.ixes,
            message="blocked response did not reach its drain deadline",
        )

        assert alice.pre in bob.kevers
        assert remoter.txbs  # Absolute deadline wins before the trickle can drain output.
        assert any("after drain deadline expired" in error for error in errors)  # expose deadline reason
        assert any(f"txbs={len(remoter.txbs)}" in error for error in errors)
        assert any("txCutoff=False" in error for error in errors)
        assert ca not in directant.rants
        assert ca not in directant.drainStops


def test_directant_peer_eof_stops_on_transmit_cutoff(directHabs, monkeypatch):
    """After receive EOF, reject new responses and account for previously queued bytes.
    Buffered input still parses; terminal sending ends the drain with diagnostics.
    Transmit failure initiating receive shutdown is covered separately.
    """
    alice, bob = directHabs
    remoter = makeRemoter(alice.msgOwnEvent(sn=0), cutoff=True)
    remoter.tx(b"previously queued response")  # Preserve admitted output across failure.
    remoter.txCutoff = True  # Model a terminal send side after receive has ended.
    server = serving.Server()
    server.ixes[remoter.ca] = remoter
    directant = Directant(hab=bob, server=server)
    errors = []
    monkeypatch.setattr(directing.logger, "error", lambda msg, *args: errors.append(msg % args))
    with (
        closing(server),
        openDoist(doers=[directant], tock=0.03125, limit=1.0) as doist,
    ):
        recurUntil(doist, lambda: remoter.ca not in server.ixes,
                   "transmit cutoff did not terminate the peer-EOF drain")
        assert alice.pre in bob.kevers
        assert remoter.txbs == b"previously queued response"  # Receipt admission was rejected.
        assert any("rejected=" in error and "rejected=0" not in error for error in errors)
        assert any("after transmit cutoff" in error for error in errors)
        assert any(f"txbs={len(remoter.txbs)}" in error for error in errors)
        assert remoter.ca not in directant.rants
        assert not directant.drainStops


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
