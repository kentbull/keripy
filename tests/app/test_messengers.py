# -*- encoding: utf-8 -*-
"""
tests.app.test_messengers module

Outcomes of the recurring TCP and HTTP messengers over real loopback sockets
"""
from contextlib import closing
import select
import socket
import ssl
import struct
import time

import falcon
import pytest

from hio.base import doing
from hio.core import http
from hio.core.tcp import serving
from hio.help import decking

from keri.app import agenting, indirecting, openHab, openHby
from tests.support.scheduling import openDoist
from tests.support.transport import witnessTlsFiles


@pytest.fixture
def connectedTcpMessenger():
    """Connect a real messenger to a loopback server without sending application data.
    The hio server stands in for a witness transport; tests control its peer socket.
    """
    with (
        openHab(name="tcp-outcome", temp=True) as (_, hab),
        closing(serving.Server(host="127.0.0.1", port=0, tymeout=0.0)) as server,
    ):
        assert server.reopen()
        server.eha = server.ha  # Advertise the port assigned by the OS.
        messenger = agenting.TCPMessenger(
            hab=hab, wit=hab.pre, url=f"tcp://127.0.0.1:{server.ha[1]}",
        )
        with openDoist(doers=[messenger], tock=0.03125, limit=1.0) as doist:
            setupDeadline = time.monotonic() + 1.0  # Wall-clock fixture guard, not connectTimeout.
            while (messenger.client is None or not messenger.client.connected or not server.ixes):
                if time.monotonic() >= setupDeadline:
                    pytest.fail("TCP fixture connection setup timed out")
                doist.recur()  # The scheduler drives the client's connection attempt.
                server.serviceConnects()  # hio accepts the server side.
                time.sleep(0.001)  # Let the OS progress the real TCP handshake.
            assert messenger.client.connected and len(server.ixes) == 1
            yield messenger, next(iter(server.ixes.values())), doist


def test_tcp_messenger_fails_on_invalid_endpoint():
    """An invalid endpoint fails before client creation, retaining the error and queued bytes."""
    with openHab(name="tcp-startup", temp=True) as (_, hab):
        payload = hab.msgOwnInception()
        messenger = agenting.TCPMessenger(
            hab=hab, wit=hab.pre, url="tcp://127.0.0.1:invalid",
            msgs=decking.Deck([payload]))
        with openDoist(doers=[messenger], tock=0.03125, limit=1.0) as doist:
            doist.recur()  # Client setup parses the invalid port on its first turn.
            assert messenger.done and isinstance(messenger.error, ValueError)
            assert messenger.client is None and messenger.unsent == len(payload)
            assert list(messenger.msgs) == [payload] and not messenger.sent
            assert not messenger.idle and not messenger.deeds


def test_tcp_messenger_bounds_refused_connection():
    """Stop refused connection attempts after four ticks of logical scheduler time.
    hio socket reopens do not reset the deadline; failure retains outstanding work
    without producing a sent notification.
    """
    with (
        openHab(name="tcp-refused", temp=True) as (_, hab),
        socket.socket() as endpoint,
    ):
        # Port 0 asks the OS for a free port. Bind reserves it, but without listen()
        # there is no listener to establish and queue connections for accept().
        endpoint.bind(("127.0.0.1", 0))
        tock = 0.03125  # Each recur() advances logical time by 1/32 second.
        first, second = b"first", b"second"
        messenger = agenting.TCPMessenger(
            hab=hab, wit=hab.pre, url=f"tcp://127.0.0.1:{endpoint.getsockname()[1]}",
            msgs=decking.Deck([first, second]), connectTimeout=4 * tock,
        )
        with openDoist(doers=[messenger], tock=tock, limit=1.0) as doist:
            # Capture the shared logical clock before recur() runs the messenger
            # and advances time. This is not a wall-clock timestamp.
            started = doist.tyme
            connectionDeadline = started + messenger.connectTimeout
            # Eight ticks is only a test-loop guard against a broken implementation.
            guardDeadline = started + 2 * messenger.connectTimeout
            doist.recur()  # Start the connection deadline and admit the first message.
            while not messenger.done and doist.tyme <= guardDeadline:
                doist.recur()  # Each retry consumes the same absolute time budget.
            # Prove termination by timeout, not merely that the loop guard expired.
            assert messenger.done and messenger.failed
            assert isinstance(messenger.error, TimeoutError)
            # The messenger times out at tick 4 (0.125); recur() then advances the
            # clock to tick 5 (0.15625) before returning to this assertion.
            assert doist.tyme <= connectionDeadline + doist.tock
            assert messenger.unsent == len(first) + len(second)
            assert messenger.messageInProgress and list(messenger.msgs) == [second]
            assert not messenger.idle and not messenger.sent
            assert messenger.client.cs is None and not messenger.deeds


@pytest.mark.parametrize("timeout", [0, -1, float("inf"), float("nan")])
def test_tcp_messenger_requires_finite_positive_connection_deadline(timeout):
    """Reject values that would disable or make the initial connection bound invalid."""
    with pytest.raises(ValueError, match="finite and positive"):
        agenting.TCPMessenger(hab=None, wit="wit", url="tcp://127.0.0.1:1",
                             connectTimeout=timeout)


def test_tcp_messenger_receive_eof_still_sends(connectedTcpMessenger):
    """A peer closing only its send direction can still receive our queued message.
    Verify the bytes at the peer, not just the messenger's local completion cue.
    """
    messenger, remoter, doist = connectedTcpMessenger
    remoter.cs.shutdown(socket.SHUT_WR)  # Server stops sending but keeps reading.
    eofDeadline = time.monotonic() + 1.0
    while not messenger.client.cutoff:
        if time.monotonic() >= eofDeadline:
            pytest.fail("TCP client did not observe peer EOF")
        doist.recur()  # Client observes receive EOF without closing its send direction.
        time.sleep(0.001)
    assert messenger.client.cutoff and not messenger.client.txCutoff

    # The initial-connect deadline no longer applies to this established connection.
    doist.tyme += messenger.connectTimeout + 1.0
    msg = b"output after receive EOF"
    messenger.msgs.append(msg)
    deliveryDeadline = time.monotonic() + 1.0
    while not messenger.sent or remoter.rxbs != msg:
        if time.monotonic() >= deliveryDeadline:
            pytest.fail("TCP message was not delivered after receive EOF")
        doist.recur()  # Client admits and flushes output despite receive EOF.
        remoter.serviceReceives()  # Server reads the actual bytes from the socket.
        time.sleep(0.001)
    assert remoter.rxbs == msg
    assert list(messenger.sent) == [msg]
    assert messenger.idle and not messenger.failed


def test_tcp_messenger_retains_transmit_failure(connectedTcpMessenger):
    """A send failure preserves its cause and all unsent bytes, then closes the child.
    Shut down the socket's send direction so hio observes a real broken pipe.
    """
    messenger, _, doist = connectedTcpMessenger
    first, second = b"not sent", b"still queued"
    messenger.msgs.extend([first, second])
    # receiptDo services sends before admitting new messages. This turn therefore
    # buffers first via client.tx(), then yields without attempting its socket send.
    doist.recur()
    assert messenger.messageInProgress and messenger.client.txbs == first

    # Shut down between admission and transmission, without setting hio's flags.
    messenger.client.cs.shutdown(socket.SHUT_WR)
    # receiptDo resumes, loops back to serviceSends(), and discovers the broken pipe.
    doist.recur()
    assert messenger.done and messenger.failed
    cause = messenger.error
    assert isinstance(cause, BrokenPipeError)
    assert messenger.unsent == len(first) + len(second)
    assert messenger.client.txbs == first and list(messenger.msgs) == [second]
    assert not messenger.sent and not messenger.idle
    assert messenger.client.cs is None and not messenger.deeds
    messenger._fail(ConnectionError("later cleanup"))
    assert messenger.error is cause  # A later report cannot overwrite the first cause.



def test_tcp_messenger_keeps_sent_before_receive_failure(connectedTcpMessenger):
    """Account for a drained send before hio reports a real peer reset on receive.
    Control the socket-service order to make this boundary deterministic; no hio
    errors or flags are injected. The second message must remain outstanding.
    """
    messenger, remoter, doist = connectedTcpMessenger
    first, second = b"sent before failure", b"not admitted"
    messenger.msgs.extend([first, second])
    doist.recur()  # Admit first into txbs; receiptDo has not attempted its send yet.
    client = messenger.client
    assert messenger.messageInProgress and client.txbs == first

    # Drain through real hio socket service without advancing the messenger.
    # This holds it at the boundary between sending bytes and recording completion.
    client.serviceSends()
    assert not client.txbs and not messenger.sent
    # Wait up to one wall-clock second for readiness; normally returns immediately.
    # This bounds the test wait without advancing the scheduler's logical clock.
    assert select.select(
        [remoter.cs],  # Sockets to watch for read readiness.
        [],           # No sockets watched for write readiness.
        [],           # No sockets watched for exceptional conditions.
        1.0,          # Maximum wall-clock wait in seconds.
    )[0]  # Assert that the returned list of readable sockets is nonempty.
    remoter.serviceReceives()
    assert remoter.rxbs == first  # Prove delivery before provoking the receive failure.

    # Abort the peer socket: zero-time SO_LINGER makes close send RST, not FIN.
    # Bypass Remoter.close(), whose graceful shutdown would change that scenario.
    remoter.cs.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
    remoter.cs.close()
    remoter.cs = None  # The fixture still owns the Remoter, but its socket is closed.
    assert select.select([client.cs], [], [], 1.0)[0]  # Wait for OS readiness, not scheduler time.
    assert client.error is None and not client.cutoff and not client.txCutoff

    # serviceSends sees no buffered bytes. receiptDo records first as sent, then
    # real hio receive observes ECONNRESET and sets error/cutoff/txCutoff itself.
    doist.recur()
    assert list(messenger.sent) == [first]
    assert messenger.done and isinstance(messenger.error, ConnectionResetError)
    assert messenger.error is client.error and client.cutoff and client.txCutoff
    assert messenger.unsent == len(second) and list(messenger.msgs) == [second]
    assert not messenger.messageInProgress and not messenger.idle
    assert client.cs is None and not messenger.deeds


def test_tcp_messenger_retains_failure_before_admission(connectedTcpMessenger):
    """A peer reset observed before admission leaves all queued messages unsent.
    Let real hio receive service set the error and closure flags; the messenger
    must retain that cause and clean up without popping either message.
    """
    messenger, remoter, doist = connectedTcpMessenger
    client = messenger.client
    first, second = b"not admitted", b"still queued"
    messenger.msgs.extend([first, second])

    # Abort the connected peer before the messenger gets a turn to admit output.
    # SO_LINGER with zero timeout produces RST; graceful shutdown would send FIN.
    remoter.cs.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
    remoter.cs.close()
    remoter.cs = None  # Prevent fixture cleanup from closing this socket again.
    # Wait for the OS to expose the reset without servicing hio or advancing time.
    assert select.select([client.cs], [], [], 1.0)[0]
    assert client.error is None and not client.cutoff and not client.txCutoff
    assert not client.txbs and not messenger.messageInProgress

    # receiptDo services receives before admission. hio observes ECONNRESET, and
    # the messenger's closure check exits before msgs.popleft() or client.tx().
    doist.recur()
    assert messenger.done and isinstance(messenger.error, ConnectionResetError)
    assert messenger.error is client.error and client.cutoff and client.txCutoff
    assert list(messenger.msgs) == [first, second]
    assert messenger.unsent == len(first) + len(second)
    assert not client.txbs and not messenger.sent
    assert not messenger.messageInProgress and not messenger.idle
    assert client.cs is None and not messenger.deeds


def test_http_messenger_accounts_for_real_delivery():
    with openHby(name="http-sender", temp=True) as senderHby, \
            openHby(name="http-receiver", temp=True) as receiverHby:
        senderHab = senderHby.makeHab(name="sender")
        receiverHab = receiverHby.makeHab(name="receiver",
                                          transferable=False)
        endpoint = indirecting.HttpEnd(rxbs=receiverHab.psr.ims)
        app = falcon.App()
        app.add_route("/", endpoint)
        servant = serving.Server(host="127.0.0.1", port=0)
        server = http.Server(app=app, servant=servant)
        assert server.reopen()
        servant.eha = servant.ha

        messenger = agenting.HTTPMessenger(
            hab=senderHab,
            wit=receiverHab.pre,
            url=f"http://127.0.0.1:{servant.ha[1]}",
        )
        msg = bytearray(senderHab.msgOwnEvent(sn=0))

        # The queued inception keeps the messenger active until its response arrives.
        messenger.msgs.append(bytearray(msg))
        assert not messenger.idle

        doist = doing.Doist(tock=0.01,
                            limit=1.0,
                            doers=[http.ServerDoer(server=server), messenger])
        doist.enter()
        try:
            deadline = doist.tyme + doist.limit

            # Drive the real HTTP exchange until the pending response is accounted for.
            while (not messenger.idle and doist.tyme < deadline):
                doist.recur()
                time.sleep(doist.tock)

            # Verify transport success and application-layer delivery to the receiver.
            response = messenger.sent.popleft()
            assert response.status == 204
            receiverHab.psr.parse()
            assert senderHab.pre in receiverHby.kevers

            # Removing the response cue does not erase completed lifecycle state.
            assert messenger.idle
        finally:
            doist.exit()


@pytest.fixture
def connectedHttpMessenger(request, witnessTlsFiles):
    """Connect to a real peer, optionally using TLS 1.2 to exercise reciprocal closure.

    The peer socket stands in for a witness's HTTP server. Tests supply response
    bytes and closure timing directly, without running witness application logic.

    Args:
        request: pytest's built-in fixture context, not an HTTP request. Indirect
            parametrization supplies request.param=True for TLS; omission or
            False selects plain HTTP.
        witnessTlsFiles: shared fixture. Supplies temporary key/certificate paths for the TLS server and a CA
            path for the client to trust that certificate; unused for plain HTTP.
    """
    useTls = getattr(request, "param", False)
    scheme = "https" if useTls else "http"
    if useTls:
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.maximum_version = context.minimum_version = ssl.TLSVersion.TLSv1_2
        context.load_cert_chain(witnessTlsFiles["certpath"], witnessTlsFiles["keypath"])
    with openHab(name="http-outcome", temp=True) as (_, hab), socket.socket() as server:
        server.bind(("127.0.0.1", 0))
        server.listen(1)
        server.setblocking(False)
        messenger = agenting.HTTPMessenger(
            hab=hab, wit=hab.pre, url=f"{scheme}://127.0.0.1:{server.getsockname()[1]}")
        if useTls:
            messenger.client.connector.context.load_verify_locations(witnessTlsFiles["cafilepath"])
        # Scheduler entry primes the children, opens the client socket, and starts its deadline.
        with openDoist(doers=[messenger], tock=0.03125, limit=1.0) as doist:
            peer = None
            try:
                setupDeadline = time.monotonic() + 1.0  # Wall-clock fixture guard, not connectTimeout.
                # iterate until both sides of the TCP connection are established, including TLS socket wrapping
                while peer is None or not messenger.client.connector.connected:
                    if time.monotonic() >= setupDeadline:
                        pytest.fail("HTTP fixture connection setup timed out")
                    # First turn starts TCP connect; later turns advance client TCP/TLS setup.
                    # No messages are queued yet, so msgDo does not create HTTP requests.
                    doist.recur()
                    if peer is None:
                        try:
                            peer, _ = server.accept()  # Obtain the server side of the client's attempt.
                            peer.setblocking(False)
                            if useTls:
                                peer = context.wrap_socket(peer, server_side=True,
                                                           do_handshake_on_connect=False)
                        except BlockingIOError:
                            pass
                    if useTls and peer is not None:
                        try:
                            peer.do_handshake()  # Advance server TLS; recur() advances client TLS.
                        except (ssl.SSLWantReadError, ssl.SSLWantWriteError):
                            pass
                    time.sleep(0.001)  # Let the OS progress the loopback handshake.
                yield messenger, peer, doist, hab
            finally:
                if peer is not None:
                    peer.close()


def sendHttpRequests(messenger, peer, doist, hab, count=1):
    """Queue CESR requests and verify the first complete HTTP request at the peer.
    hio waits for its response before transmitting any later queued request.
    """
    for _ in range(count):
        messenger.msgs.append(bytearray(hab.msgOwnInception()))
    sendDeadline = time.monotonic() + 1.0
    while messenger.pending != count or messenger.client.connector.txbs:
        if time.monotonic() >= sendDeadline:
            pytest.fail("HTTP request admission and transmission timed out")
        doist.recur()  # msgDo queues HTTP requests; responseDo services the client.
        time.sleep(0.001)  # Allow OS progress within the wall-clock test guard.
    assert messenger.pending == count and messenger.client.waited
    assert not messenger.client.connector.txbs
    assert len(messenger.client.requests) == count - 1

    # Empty txbs proves local drain only. Read the exact built HTTP request at
    # the peer before it responds; a one-second wall-clock guard tolerates CI load.
    expected = messenger.client.requester.msg
    assert expected
    received = bytearray()
    deadline = time.monotonic() + 1.0
    while len(received) < len(expected):
        assert select.select(
            [peer],  # Watch for read readiness without consuming bytes.
            [],     # No write-readiness interest.
            [],     # No exceptional-condition interest.
            max(0.0, deadline - time.monotonic()),  # Remaining wall-clock budget.
        )[0]  # An empty readable list means the test guard expired.
        chunk = peer.recv(len(expected) - len(received))
        assert chunk  # EOF before the full request is not successful delivery.
        received.extend(chunk)
    assert received == expected


@pytest.mark.parametrize("scheme", ["http", "https"])
def test_http_messenger_bounds_refused_connection(scheme):
    """Refusal terminates at an absolute scheduler deadline and retains pending work.
    Reserving an unlistened port allows real hio reopen attempts without a server.
    """
    with openHab(name="http-refused", temp=True) as (_, hab), socket.socket() as endpoint:
        # Reserve an OS-selected port without listen(): TCP connections are refused.
        endpoint.bind(("127.0.0.1", 0))
        tock = 0.03125  # One tick is 1/32 of a logical scheduler second.
        messenger = agenting.HTTPMessenger(
            hab=hab, wit=hab.pre, url=f"{scheme}://127.0.0.1:{endpoint.getsockname()[1]}",
            connectTimeout=4 * tock)
        messenger.msgs.append(bytearray(hab.msgOwnInception()))
        with openDoist(doers=[messenger], tock=tock, limit=1.0) as doist:
            # responseDo starts its budget during scheduler entry, at this time.
            started = doist.tyme
            connectionDeadline = started + messenger.connectTimeout
            guardDeadline = started + 2 * messenger.connectTimeout  # Eight-tick test guard.
            while not messenger.done and doist.tyme <= guardDeadline:
                doist.recur()  # hio retries consume the same absolute connection budget.
            assert messenger.done and isinstance(messenger.error, TimeoutError)
            # Timeout is observed at tick 4; recur() advances to tick 5 before returning.
            assert doist.tyme <= connectionDeadline + doist.tock
            assert messenger.pending == 1 and not messenger.idle and not messenger.sent
            assert messenger.client.connector.cs is None and not messenger.deeds


def test_http_messenger_bounds_tls_handshake():
    """A TCP peer that never answers TLS cannot bypass the initial connection budget."""
    with socket.socket() as server:
        server.bind(("127.0.0.1", 0))
        server.listen(1)  # The OS can complete TCP even without an application accept().
        tock = 0.03125
        messenger = agenting.HTTPMessenger(
            hab=None, wit="wit", url=f"https://127.0.0.1:{server.getsockname()[1]}",
            connectTimeout=8 * tock)
        with openDoist(doers=[messenger], tock=tock, limit=1.0) as doist:
            started = doist.tyme  # Shared logical clock, not elapsed wall-clock time.
            connectionDeadline = started + messenger.connectTimeout
            guardDeadline = started + 2 * messenger.connectTimeout  # Sixteen-tick test guard.
            tcpConnected = False
            while not messenger.done and doist.tyme <= guardDeadline:
                doist.recur()  # TCP connects, but this raw listener never speaks TLS.
                tcpConnected = tcpConnected or messenger.client.connector.accepted
                time.sleep(0.001)  # Let the OS progress TCP; this is not the TLS deadline.
            assert tcpConnected and messenger.done
            assert isinstance(messenger.error, TimeoutError)
            # The eighth-tick timeout is observed after recur() advances to tick 9.
            assert doist.tyme <= connectionDeadline + doist.tock
            assert messenger.client.connector.cs is None and not messenger.deeds


@pytest.mark.parametrize("timeout", [0, -1, float("inf"), float("nan")])
def test_http_messenger_requires_finite_positive_connection_deadline(timeout):
    """Reject connection budgets that cannot bound initial establishment."""
    with pytest.raises(ValueError, match="finite and positive"):
        agenting.HTTPMessenger(hab=None, wit="wit", url="http://127.0.0.1:1",
                               connectTimeout=timeout)


def test_http_messenger_connection_deadline_ends_after_connect(connectedHttpMessenger):
    """The initial connection budget does not time out an established request."""
    messenger, peer, doist, hab = connectedHttpMessenger
    sendHttpRequests(messenger, peer, doist, hab)  # Peer receives the request but never responds.
    doist.tyme += messenger.connectTimeout + 1.0  # Advance logical time beyond the initial budget.
    doist.recur()
    assert messenger.pending == 1 and messenger.client.waited
    assert not messenger.done and not messenger.failed and not messenger.sent


def test_http_messenger_records_successful_response(connectedHttpMessenger):
    """A complete 2xx response clears pending work and leaves the messenger active."""
    messenger, peer, doist, hab = connectedHttpMessenger
    sendHttpRequests(messenger, peer, doist, hab)
    # The stand-in server acknowledges the request and keeps the connection open.
    peer.sendall(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n")
    responseDeadline = time.monotonic() + 1.0
    while not messenger.sent:
        if time.monotonic() >= responseDeadline:
            pytest.fail("HTTP success was not recorded")
        doist.recur()  # Receive and account for the successful response.
        time.sleep(0.001)
    assert messenger.sent.popleft().status == 204
    assert messenger.pending == 0 and messenger.idle
    assert not messenger.done and not messenger.failed


@pytest.mark.parametrize("status", [302, 503], ids=["redirect", "server-error"])
def test_http_messenger_rejects_unsuccessful_response(connectedHttpMessenger, status):
    """A non-2xx response ends the messenger with pending work retained and no replay."""
    messenger, peer, doist, hab = connectedHttpMessenger
    sendHttpRequests(messenger, peer, doist, hab)
    # A Location header makes the redirect case exercise the no-replay policy.
    peer.sendall(f"HTTP/1.1 {status} Test\r\nContent-Length: 0\r\nLocation: /elsewhere\r\n\r\n".encode())
    responseDeadline = time.monotonic() + 1.0
    while not messenger.done:
        if time.monotonic() >= responseDeadline:
            pytest.fail("HTTP rejection did not finish the messenger")
        doist.recur()  # Receive the rejected response and perform terminal cleanup.
        time.sleep(0.001)
    assert messenger.failedResponse.status == status
    assert messenger.done and messenger.failed and not messenger.sent
    assert messenger.pending == 1 and not messenger.idle
    assert messenger.client.connector.cs is None and not messenger.deeds
    assert not messenger.client.redirects


@pytest.mark.parametrize("response", [
    b"HTTP/1.1 200 OK\r\nContent-Length: 20\r\n\r\nshort",
    b"",
], ids=["truncated-body", "absent-response"])
def test_http_messenger_fails_incomplete_response_at_eof(connectedHttpMessenger, response):
    """EOF fails an incomplete or absent response and leaves the request pending."""
    messenger, peer, doist, hab = connectedHttpMessenger
    sendHttpRequests(messenger, peer, doist, hab)
    # Make the stand-in server end its output before a complete response arrives.
    peer.sendall(response)
    peer.shutdown(socket.SHUT_WR)  # End the response while leaving the peer's read side open.
    eofDeadline = time.monotonic() + 1.0
    while not messenger.done:
        if time.monotonic() >= eofDeadline:
            pytest.fail("Incomplete HTTP response did not settle after EOF")
        doist.recur()
        time.sleep(0.001)
    assert messenger.done and messenger.failed
    assert messenger.pending == 1 and not messenger.idle
    assert not messenger.sent and messenger.failedResponse.errored
    assert messenger.client.connector.cs is None and not messenger.deeds


def sendHttpResponseAndClose(messenger, peer, doist, response):
    """Send a fixture-server response and drive the messenger through server closure."""
    peer.sendall(response)
    # The fixture peer stands in for the witness's HTTP server. Close its output
    # explicitly to test the messenger's response to real TLS close_notify or TCP EOF.
    if isinstance(peer, ssl.SSLSocket):
        assert peer.version() == "TLSv1.2"
        try:
            peer.unwrap()  # Send close_notify; hio will answer on its receive turn.
        except ssl.SSLWantReadError:
            pass
    else:
        peer.shutdown(socket.SHUT_WR)  # TCP EOF ends receive only, unlike TLS 1.2.
    # Let the messenger observe the server's closure through its normal service loop.
    deadline = time.monotonic() + 1.0
    while not messenger.done:
        if time.monotonic() >= deadline:
            pytest.fail("HTTP messenger did not finish after server closure")
        doist.recur()
        time.sleep(0.001)


# Indirect parametrization supplies request.param to the fixture (False=HTTP, True=TLS).
# The test receives its yielded tuple; closeFramed passes directly to the test.
@pytest.mark.parametrize("connectedHttpMessenger, closeFramed", [
    pytest.param(True, False, id="tls12-complete"),
    pytest.param(False, True, id="http-eof-complete"),
], indirect=["connectedHttpMessenger"])
def test_http_messenger_finishes_cleanly_after_successful_response(connectedHttpMessenger, closeFramed):
    """Server closure after the only successful response finishes without failure."""
    messenger, peer, doist, hab = connectedHttpMessenger
    sendHttpRequests(messenger, peer, doist, hab, count=1)
    response = (b"HTTP/1.1 200 OK\r\n\r\nclose framed body" if closeFramed else
                b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n")
    sendHttpResponseAndClose(messenger, peer, doist, response)

    rep = messenger.sent.popleft()
    assert rep.status == (200 if closeFramed else 204) and not rep.errored
    assert rep.body == (b"close framed body" if closeFramed else b"")
    assert not messenger.sent and messenger.failedResponse is None
    assert messenger.pending == 0 and not messenger.client.requests
    assert messenger.idle and not messenger.failed and messenger.error is None
    assert messenger.done and messenger.client.connector.error is None
    assert messenger.client.connector.cs is None and not messenger.deeds


# Each value selects the fixture's transport; both cases strand the second request.
@pytest.mark.parametrize("connectedHttpMessenger", [
    pytest.param(False, id="http-eof-queued-request"),
    pytest.param(True, id="tls12-eof-queued-request"),
], indirect=True)
def test_http_messenger_retains_queued_request_after_server_closure(connectedHttpMessenger):
    """The first response succeeds, but server closure fails the second queued request."""
    messenger, peer, doist, hab = connectedHttpMessenger
    sendHttpRequests(messenger, peer, doist, hab, count=2)
    # EOF framing keeps the first response open until closure, holding the second request.
    response = b"HTTP/1.1 200 OK\r\n\r\nclose framed body"
    sendHttpResponseAndClose(messenger, peer, doist, response)

    rep = messenger.sent.popleft()
    assert rep.status == 200 and not rep.errored and rep.body == b"close framed body"
    assert not messenger.sent and messenger.failedResponse is None
    # A successful first response does not clear the request stranded in hio's queue.
    assert messenger.pending == 1 and len(messenger.client.requests) == 1
    assert not messenger.idle and messenger.failed
    assert messenger.done and messenger.client.connector.error is None
    assert messenger.client.connector.cs is None and not messenger.deeds


def test_http_messenger_finishes_response_after_send_close(connectedHttpMessenger):
    """Contract: finish the active response after send closure, then fail queued work.
    HTTPMessenger does not initiate this half-close during ordinary processing;
    the test exercises its supported response-only behavior after external shutdown.
    """
    messenger, peer, doist, hab = connectedHttpMessenger
    sendHttpRequests(messenger, peer, doist, hab, count=2)
    connector = messenger.client.connector
    connector.shutdownSend()  # Real TCP half-close; hio records txCutoff without an error.
    assert connector.txCutoff and not connector.cutoff and connector.error is None
    # Split the stand-in server's response so the test can observe the incomplete body.
    peer.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nab")
    partialDeadline = time.monotonic() + 1.0
    while connector.rxbs != b"ab":
        if time.monotonic() >= partialDeadline:
            pytest.fail("Partial HTTP response did not arrive after send closure")
        doist.recur()  # A partial response must not trigger failure or another admission.
        assert not messenger.done and not messenger.failed and messenger.client.waited
        time.sleep(0.001)
    # hio buffers a fixed-length body until all Content-Length bytes arrive.
    assert messenger.client.respondent.status == 200 and connector.rxbs == b"ab"
    assert messenger.pending == 2 and len(messenger.client.requests) == 1
    assert connector.cs is not None and not connector.txbs

    peer.sendall(b"cd")
    responseDeadline = time.monotonic() + 1.0
    while not messenger.done:
        if time.monotonic() >= responseDeadline:
            pytest.fail("HTTP response did not finish after send closure")
        doist.recur()  # Response-only service finishes the first request despite txCutoff.
        time.sleep(0.001)
    assert messenger.done and connector.error is None
    rep = messenger.sent.popleft()
    assert rep.status == 200 and rep.body == b"abcd"
    assert messenger.pending == 1 and len(messenger.client.requests) == 1
    assert messenger.failed and not messenger.idle
    assert connector.cs is None and not messenger.deeds


def test_http_messenger_retains_send_failure(connectedHttpMessenger):
    """A real broken pipe retains its hio cause and outstanding request accounting."""
    messenger, _, doist, hab = connectedHttpMessenger
    connector = messenger.client.connector
    # Local shutdown induces a real broken pipe deterministically; it does not
    # reproduce the usual peer-failure sequence. Bypass hio flags so send discovers it.
    connector.cs.shutdown(socket.SHUT_WR)
    messenger.msgs.append(bytearray(hab.msgOwnInception()))
    doist.recur()  # msgDo queues the request; HTTP service admits it and attempts sending.
    assert messenger.done and isinstance(messenger.error, BrokenPipeError)
    assert messenger.error is connector.error and connector.txCutoff
    assert messenger.pending == 1 and not messenger.idle and not messenger.sent
    assert connector.cs is None and not messenger.deeds
    first = messenger.error
    messenger._fail(ConnectionError("later error"))
    assert messenger.error is first


@pytest.mark.parametrize("count", [
    pytest.param(1, id="all-responses-complete"),
    pytest.param(2, id="queued-request-remains"),
])
def test_http_messenger_keeps_response_before_receive_reset(connectedHttpMessenger, count):
    """A complete buffered HTTP response remains successful when hio observes RST.
    Control real socket-service ordering to expose the boundary deterministically;
    no service method, error, or closure flag is patched.
    """
    messenger, peer, doist, hab = connectedHttpMessenger
    sendHttpRequests(messenger, peer, doist, hab, count=count)
    client = messenger.client
    connector = client.connector
    response = b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n"
    peer.sendall(response)

    # Receive the response through hio without parsing or advancing the messenger.
    # This preserves waited=True, so the next request cannot be transmitted yet.
    deadline = time.monotonic() + 1.0
    while len(connector.rxbs) < len(response):
        assert select.select([connector.cs], [], [], max(0.0, deadline - time.monotonic()))[0]
        connector.serviceReceives()
    assert connector.rxbs == response and client.waited and not client.responses
    assert not messenger.sent

    # Make the stand-in server abort after responding. Wait until the response is
    # buffered before causing the real reset, avoiding a packet-arrival race.
    peer.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
    peer.close()
    assert select.select([connector.cs], [], [], 1.0)[0]
    assert connector.error is None and not connector.cutoff and not connector.txCutoff

    # hio observes the real reset, then parses the already-buffered response.
    # The messenger accounts for that success before retaining the transport failure.
    doist.recur()
    assert messenger.done and isinstance(messenger.error, ConnectionResetError)
    assert messenger.error is connector.error and connector.cutoff and connector.txCutoff
    assert messenger.sent.popleft().status == 204 and messenger.failedResponse is None
    assert messenger.pending == count - 1 and len(client.requests) == count - 1
    # With no requests left, idle is true even though the later reset remains a failure.
    assert messenger.idle == (count == 1)
    assert connector.cs is None and not messenger.deeds
