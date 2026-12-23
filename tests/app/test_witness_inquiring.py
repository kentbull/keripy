# -*- encoding: utf-8 -*-
"""
tests.app.test_witness_inquiring module

Outcomes of WitnessInquisitor queries over real HTTP and TCP connections
"""
from contextlib import contextmanager
import select
import socket
import struct
import time
from types import SimpleNamespace

import falcon
import pytest

from hio.core import http
from hio.core.tcp import serving

from keri.app import (Mailboxer, WitnessInquisitor, agenting, indirecting,
                      openHab, openHby, setupWitness)
from keri.core import SerderKERI
from keri.db import openLMDB
from keri.kering import Roles, Schemes
from keri.recording import LocationRecord
from tests.support.scheduling import openDoist


class QueryHttpPeer:
    """Controlled HTTP endpoint for query rejection and timeout tests.

    Attributes:
        wit (str): peer AID used for endpoint registration and query addressing.
        firstResponse (str): first-query behavior: "rejected" sends 503;
            "unanswered" starts a response whose body never completes.
        queries (int): number of received qry messages, excluding introductions.
    """

    def __init__(self, wit, firstResponse):
        """Set the peer AID and first-query behavior; later requests receive 204."""
        self.wit = wit
        self.firstResponse = firstResponse
        self.queries = 0

    def on_post(self, req, rep):
        """Read Falcon's request and set its response, applying the first-query fault."""
        serder = SerderKERI(raw=req.bounded_stream.read())
        rep.status = falcon.HTTP_204
        if serder.ilk != "qry":
            return  # Introductions succeed; only the first query is rejected or stalled.
        self.queries += 1
        if self.queries == 1:
            if self.firstResponse == "rejected":
                rep.status = falcon.HTTP_503
            elif self.firstResponse == "unanswered":
                # A stalled server response producer exercises real hio HTTP I/O.
                rep.status = falcon.HTTP_200
                rep.stream = self.stalledResponse()

    @staticmethod
    def stalledResponse():
        """Yield no body data indefinitely so hio keeps the HTTP response incomplete."""
        while True:
            yield b""


@contextmanager
def openQueryHttpPeer(*, firstResponse):
    """Own temporary habitats, endpoint registration, and HTTP/scheduler resources.

    Tests queue their own queries and advance the scheduler explicitly. The peer
    acknowledges CESR requests without running witness query-processing logic.
    """
    with openHab(name="query-peer", temp=True, transferable=False) as (_, peerHab), \
            openHby(name="query-sender", temp=True) as hby:
        hab = hby.makeHab(name="query-sender")
        peer = QueryHttpPeer(peerHab.pre, firstResponse=firstResponse)
        app = falcon.App()
        app.add_route("/", peer)
        servant = serving.Server(host="127.0.0.1", port=0)
        server = http.Server(app=app, servant=servant)
        try:
            assert server.reopen()  # Allocate a loopback port before registering the endpoint.
            servant.eha = servant.ha
            hby.db.locs.pin(keys=(peer.wit, Schemes.http),
                            val=LocationRecord(url=f"http://127.0.0.1:{servant.ha[1]}"))
            inquisitor = WitnessInquisitor(hby=hby)
            with openDoist(doers=[http.ServerDoer(server=server), inquisitor],
                           tock=0.03125, limit=60.0) as doist:
                yield hab, inquisitor, peer, doist
        finally:
            server.close()


def advanceQueryUntil(doist, condition, message):
    """Progress real client/server I/O with a wall-clock guard, not an attempt deadline."""
    deadline = time.monotonic() + 3.0
    while not condition():
        assert time.monotonic() < deadline, message
        doist.recur()
        time.sleep(0.001)  # Allow OS progress while the logical scheduler runs quickly.


@contextmanager
def openQueryWitness(*, ownWitness=False):
    """Own a real HTTP witness, its mailbox, a target KEL, and a separate querier.

    Seed only the witness with the target's events. Query submission, introduction
    delivery, and scheduler progress remain explicit in the test.
    """
    with (
        openHby(name="query-witness", temp=True) as witnessHby,
        openHby(name="query-controller", temp=True) as controllerHby,
        openHby(name="query-target", temp=True) as targetHby,
        openLMDB(cls=Mailboxer, name="query-witness", temp=True) as mailbox,
    ):
        # setupWitness's HTTP server maps port zero to 80, so supply an ephemeral port.
        with socket.socket() as probe:
            probe.bind(("127.0.0.1", 0))
            port = probe.getsockname()[1]
        doers = setupWitness(hby=witnessHby, alias="query-witness",
                                        mbx=mailbox, tcpPort=None, httpPort=port)
        witness = witnessHby.habByName("query-witness")
        target = targetHby.makeHab(name="query-target", wits=[witness.pre])
        start = next(doer for doer in doers if isinstance(doer, indirecting.WitnessStart))
        hab = controllerHby.makeHab(name="querier", wits=[witness.pre] if ownWitness else [])
        # Signed endpoint records let the witness route the eventual replay to its mailbox.
        controllerHby.psr.parse(ims=witness.msgOwnInception())
        controllerHby.psr.parse(ims=witness.makeLocScheme(
            url=f"http://127.0.0.1:{port}", scheme=Schemes.http))
        controllerHby.psr.parse(ims=hab.makeEndRole(eid=witness.pre, role=Roles.mailbox))
        target.rotate()
        start.parser.ims.extend(target.replay())
        inquisitor = WitnessInquisitor(hby=controllerHby)
        with openDoist(doers=[*doers, inquisitor], tock=0.03125, limit=60.0) as doist:
            yield SimpleNamespace(hab=hab, target=target, witness=witness, mailbox=mailbox,
                                  inbound=start.parser.ims, inquisitor=inquisitor, doist=doist)


@pytest.mark.parametrize("ownWitness", [False, True], ids=["with-introduction", "without-introduction"])
def test_witness_inquisitor_queries_real_http_witness(ownWitness):
    """A real witness processes the query and stores the requested replay after dispatch."""
    with openQueryWitness(ownWitness=ownWitness) as session:
        hab, witness, inquisitor, doist = session.hab, session.witness, session.inquisitor, session.doist
        if ownWitness:
            # An existing witness already knows its controller and authorized mailbox role.
            session.inbound.extend(hab.replyEndRole(cid=hab.pre))
            advanceQueryUntil(doist, lambda: hab.pre in witness.kevers,
                              "witness did not learn its controller")
        else:
            hab.rotate()  # The automatically sent introduction contains several CESR messages.
            assert hab.pre not in witness.kevers
        assert session.target.pre not in hab.kevers
        inquisitor.query(pre=session.target.pre, src=hab.pre, wits=[witness.pre])
        advanceQueryUntil(doist, lambda: inquisitor.sent or inquisitor.failures,
                          "witness query dispatch did not finish")
        assert not inquisitor.failures
        response = inquisitor.sent.popleft()
        assert response.status == 204
        # hio retains the originating request, identifying the query without a test-only response header.
        assert SerderKERI(raw=response.request["body"]).ilk == "qry"
        topic = f"{hab.pre}/replay"
        advanceQueryUntil(doist, lambda: len(session.mailbox.getTopicMsgs(topic)) == 2,
                          "witness did not store the target KEL replay")
        assert witness.kevers[hab.pre].sn == hab.kever.sn
        # Replay through the querier's real parser proves the returned KEL is usable.
        for msg in session.mailbox.getTopicMsgs(topic):
            hab.psr.parse(ims=bytearray(msg))
        assert hab.kevers[session.target.pre].serder.said == session.target.kever.serder.said


def test_witness_inquisitor_reports_tcp_query_after_introduction():
    """The TCP cue contains the query bytes rather than the preceding introduction."""
    with openHab(name="query-tcp-peer", temp=True, transferable=False) as (_, peerHab), \
            openHby(name="query-tcp-sender", temp=True) as hby:
        hab = hby.makeHab(name="query-tcp-sender")
        server = serving.Server(host="127.0.0.1", port=0)
        assert server.reopen()
        server.eha = server.ha
        hby.db.locs.pin(keys=(peerHab.pre, Schemes.tcp),
                        val=LocationRecord(url=f"tcp://127.0.0.1:{server.ha[1]}"))
        inquisitor = WitnessInquisitor(hby=hby)
        inquisitor.query(pre=hab.pre, src=hab.pre, wits=[peerHab.pre])
        # The real TCP peer permits transmission without imposing a response policy.
        with openDoist(doers=[serving.ServerDoer(server=server), inquisitor],
                       tock=0.03125, limit=5.0) as doist:
            advanceQueryUntil(doist, lambda: inquisitor.sent, "query transmission did not complete")
            assert SerderKERI(raw=inquisitor.sent.popleft()).ilk == "qry"


def test_witness_inquisitor_continues_after_rejected_query():
    """An HTTP rejection is retained and cleaned up without blocking the next query."""
    with openQueryHttpPeer(firstResponse="rejected") as (hab, inquisitor, peer, doist):
        for sn in ("0", "1"):
            inquisitor.query(pre=hab.pre, src=hab.pre, sn=sn, wits=[peer.wit])
        firstRequest = inquisitor.msgs[0]
        doist.recur()  # The owner creates and schedules the first messenger.
        first = next(child for child in inquisitor.doers if isinstance(child, agenting.HTTPMessenger))
        advanceQueryUntil(doist, lambda: inquisitor.sent, "rejection blocked the next query")
        assert peer.queries == 2 and len(inquisitor.sent) == 1
        assert inquisitor.sent.popleft().status == 204
        assert len(inquisitor.failures) == 1
        failure = inquisitor.failures.popleft()
        assert failure == dict(query=firstRequest, wit=peer.wit, error=first.error)
        assert first.failedResponse.status == 503
        assert first not in inquisitor.doers and not first.deeds
        assert not first.client.connector.opened


def test_witness_inquisitor_continues_after_query_timeout():
    """Owner expiry closes an unanswered request and lets the next query complete."""
    with openQueryHttpPeer(firstResponse="unanswered") as (hab, inquisitor, peer, doist):
        for sn in ("0", "1"):
            inquisitor.query(pre=hab.pre, src=hab.pre, sn=sn, wits=[peer.wit])
        firstRequest = inquisitor.msgs[0]
        doist.recur()  # Capture the active messenger before its attempt expires.
        first = next(child for child in inquisitor.doers if isinstance(child, agenting.HTTPMessenger))
        advanceQueryUntil(doist, lambda: peer.queries == 1, "peer did not receive the first query")
        assert not inquisitor.sent and not inquisitor.failures
        # The query reached the server; expire the owner's scheduler-time budget.
        doist.tyme += inquisitor.queryTimeout + doist.tock
        advanceQueryUntil(doist, lambda: inquisitor.sent, "timeout blocked the next query")
        assert peer.queries == 2 and len(inquisitor.sent) == 1
        assert inquisitor.sent.popleft().status == 204
        assert len(inquisitor.failures) == 1
        failure = inquisitor.failures.popleft()
        assert failure["query"] is firstRequest and failure["wit"] == peer.wit
        assert isinstance(failure["error"], TimeoutError)
        assert first.client.connector.error is None  # Owner expiry is not an hio socket failure.
        assert first not in inquisitor.doers and not first.deeds
        assert not first.client.connector.opened


@pytest.mark.parametrize("scheme", ["http", "tcp"])
def test_witness_inquisitor_retains_endpoint_errors(scheme):
    """Malformed endpoints are reported per attempt without stopping the inquisitor."""
    with openHab(name="query-invalid-peer", temp=True, transferable=False) as (_, peer), \
            openHby(name="query-invalid-sender", temp=True) as hby:
        hab = hby.makeHab(name="query-invalid-sender")
        hby.db.locs.pin(keys=(peer.pre, scheme),
                        val=LocationRecord(url=f"{scheme}://127.0.0.1:invalid"))
        inquisitor = WitnessInquisitor(hby=hby)
        for sn in ("0", "1"):
            inquisitor.query(pre=hab.pre, src=hab.pre, sn=sn, wits=[peer.pre])
        with openDoist(doers=[inquisitor], tock=0.03125, limit=1.0) as doist:
            while len(inquisitor.failures) < 2:
                assert doist.tyme < doist.limit, "endpoint failure stopped queue progress"
                previous = len(inquisitor.failures)
                doist.recur()
                # Even synchronous HTTP setup failures give the scheduler a turn between attempts.
                assert len(inquisitor.failures) <= previous + 1
            assert all(isinstance(failure["error"], ValueError) for failure in inquisitor.failures)
            assert not inquisitor.sent and not inquisitor.msgs
            assert not any(isinstance(child, (agenting.HTTPMessenger, agenting.TCPMessenger))
                           for child in inquisitor.doers)


@pytest.mark.parametrize("timeout", [0, -1, float("inf"), float("nan")])
def test_witness_inquisitor_requires_finite_positive_timeout(timeout):
    """Reject budgets that cannot bound a query attempt."""
    with openHby(name="query-timeout", temp=True) as hby:
        with pytest.raises(ValueError, match="queryTimeout must be finite and positive"):
            WitnessInquisitor(hby=hby, queryTimeout=timeout)


def test_witness_inquisitor_closes_successful_http_queries():
    """Repeated successful queries release their messenger and live socket."""
    with openQueryHttpPeer(firstResponse="accepted") as (hab, inquisitor, peer, doist):
        for sn in ("0", "1"):
            inquisitor.query(pre=hab.pre, src=hab.pre, sn=sn, wits=[peer.wit])
            advanceQueryUntil(doist,
                              lambda: any(isinstance(child, agenting.HTTPMessenger)
                                          for child in inquisitor.doers),
                              "query messenger was not scheduled")
            messenger = next(child for child in inquisitor.doers
                             if isinstance(child, agenting.HTTPMessenger))
            advanceQueryUntil(doist, lambda: inquisitor.sent or inquisitor.failures,
                              "query did not finish")
            assert not inquisitor.failures
            assert inquisitor.sent.popleft().status == 204
            assert messenger not in inquisitor.doers
            assert not messenger.deeds
            assert messenger.client.connector.cs is None
        assert peer.queries == 2


@contextmanager
def openQueryTcpPeer():
    """Open a real inquisitor and a TCP peer with test-controlled replay timing.

    Yield the inquisitor, requesting habitat, target habitat, witness habitat,
    TCP server, and scheduler. Their context managers own resource cleanup.
    """
    with openHab(name="attempt-peer", temp=True, transferable=False) as (_, peer), \
            openHby(name="attempt-controller", temp=True) as hby, \
            openHab(name="attempt-target", temp=True) as (_, target):
        hab = hby.makeHab(name="controller")
        server = serving.Server(host="127.0.0.1", port=0)
        assert server.reopen()
        server.eha = server.ha
        hby.db.locs.pin(keys=(peer.pre, Schemes.tcp),
                        val=LocationRecord(url=f"tcp://127.0.0.1:{server.ha[1]}"))
        inquisitor = WitnessInquisitor(hby=hby)
        with openDoist(doers=[serving.ServerDoer(server=server), inquisitor],
                       tock=0.03125, limit=60.0) as doist:
            yield inquisitor, hab, target, peer, server, doist


def test_tcp_query_release_preserves_fragmented_replay_and_other_requests():
    """Owners release only their query, after their existing state check succeeds."""
    with openQueryTcpPeer() as (iq, hab, target, peer, server, doist):
        first = iq.query(pre=target.pre, src=hab.pre, wits=[peer.pre])
        second = iq.query(pre=target.pre, src=hab.pre, wits=[peer.pre])
        advanceQueryUntil(doist, lambda: len(iq.receiving) == 2, "queries did not dispatch")
        messenger = iq.receiving[id(first)][1]
        other = iq.receiving[id(second)][1]
        # Match the peer socket to this request rather than relying on accept order.
        remote = server.ixes[messenger.client.ca]
        replay = bytearray(target.replay())
        remote.tx(replay[:30])
        advanceQueryUntil(doist, lambda: bool(messenger.client.rxbs), "fragment not received")
        for _ in range(5):
            doist.recur()
        assert messenger.client.cs is not None
        assert target.pre not in iq.hby.kevers

        remote.tx(replay[30:])
        advanceQueryUntil(doist, lambda: target.pre in iq.hby.kevers, "replay not accepted")
        assert iq.hby.kevers[target.pre].serder.said == target.kever.serder.said
        iq.release(first)
        iq.release(first)  # Completion paths may converge on the same cleanup.
        assert messenger.client.cs is None and not messenger.deeds
        assert other.client.cs is not None
        assert not iq.failures
        iq.release(second)
        assert not iq.receiving


def test_tcp_query_deadline_closes_receiver_and_reports_timeout():
    """An unanswered replay expires even after the query was transmitted."""
    with openQueryTcpPeer() as (iq, hab, target, peer, server, doist):
        request = iq.query(pre=target.pre, src=hab.pre, wits=[peer.pre])
        advanceQueryUntil(doist, lambda: bool(iq.receiving), "query did not dispatch")
        messenger = iq.receiving[id(request)][1]
        assert iq.sent  # Sending does not establish replay completion.

        doist.tyme += iq.queryTimeout + doist.tock
        advanceQueryUntil(doist, lambda: not iq.receiving, "expired receiver was retained")
        assert messenger.client.cs is None and not messenger.deeds
        failure = iq.failures.popleft()
        assert failure["query"] is request
        assert isinstance(failure["error"], TimeoutError)


def test_tcp_query_peer_reset_closes_receiver_and_reports_failure():
    """A real peer reset releases the receiver and retains the request's error."""
    with openQueryTcpPeer() as (iq, hab, target, peer, server, doist):
        request = iq.query(pre=target.pre, src=hab.pre, wits=[peer.pre])
        advanceQueryUntil(doist, lambda: bool(iq.receiving), "query did not dispatch")
        messenger = iq.receiving[id(request)][1]
        assert iq.sent

        # Abort the peer socket with RST, then let real hio service observe it.
        remote = server.ixes[messenger.client.ca]
        remote.cs.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
        remote.cs.close()
        remote.cs = None
        del server.ixes[messenger.client.ca]
        assert select.select([messenger.client.cs], [], [], 1.0)[0]

        advanceQueryUntil(doist, lambda: not iq.receiving, "failed receiver was retained")
        assert messenger.client.cs is None and not messenger.deeds
        failure = iq.failures.popleft()
        assert failure["query"] is request
        assert isinstance(failure["error"], OSError)


def test_inquisitor_shutdown_closes_receiver_without_reporting_failure():
    """Owner shutdown cancels retained receive work without inventing a failure."""
    with openQueryTcpPeer() as (iq, hab, target, peer, server, doist):
        request = iq.query(pre=target.pre, src=hab.pre, wits=[peer.pre])
        advanceQueryUntil(doist, lambda: bool(iq.receiving), "query did not dispatch")
        messenger = iq.receiving[id(request)][1]
        assert iq.sent

        doist.remove([iq])
        assert not iq.receiving
        assert messenger.client.cs is None and not messenger.deeds
        assert not iq.failures
