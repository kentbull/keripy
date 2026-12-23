# -*- encoding: utf-8 -*-
"""
KERI
keri.app.agenting module
"""
import math
import random
from urllib.parse import urlparse, urljoin

from hio import hioing
from hio.base import doing
from hio.core import http
from hio.core.tcp import clienting
from hio.help import decking, Hict, ogler

from socket import gaierror

from .httping import Clienter, streamCESRRequests, CESR_DESTINATION_HEADER

from ..kering import (Schemes, Roles,
                      MissingEntryError, ConfigurationError, Colds, sniff)
from ..core import eventing, parsing, coring, serdering


logger = ogler.getLogger()


class Receiptor(doing.DoDoer):
    """
    Receiptor is a parent task orchestrating both initial receipt retrieval of KEL events and
    subsequent retrieval of receipts for specific events based on queries."""

    def __init__(self, hby, msgs=None, gets=None, cues=None):
        """
        Initialize the Receiptor and create doers for processing and retrieving witness receipts.

        Parameters:
            hby (Habery): Habery to pull identifiers and witnesses for those identifiers from
            msgs (Deck): KEL event messages to publish to witnesses for receipting
                Messages should have {"pre": <str>, "sn": <int>, "auths": <dict>}
            gets (Deck): query messages of KEL events to retrieve receipts from witnesses for
                Messages should have {"pre": <str>, "sn": <int>}
            cues (Deck): outgoing cues of successful messages; currently the messages placed here are not used"""
        self.msgs = msgs if msgs is not None else decking.Deck()
        self.gets = gets if gets is not None else decking.Deck()
        self.cues = cues if cues is not None else decking.Deck()
        self.clienter = Clienter()

        self.hby = hby
        doers = [self.clienter,
                 doing.doify(self.witDo, tock=hby.tocks["receiptor"]),
                 doing.doify(self.gitDo, tock=hby.tocks["receiptor"])]

        super(Receiptor, self).__init__(doers=doers)

    def receipt(self, pre, sn=None, auths=None, tock=0.0):
        """Returns a generator performing witness receipting of KEL events.

        This returns a generator that will submit the designated event to witnesses for receipts using
        the synchronous witness API, then propagate the receipts to each of the other witnesses.
        Delegates to .catchup to catch up any new witnesses to the current state of the KEL.

        Parameters:
            pre (str): qualified base64 identifier to gather receipts for
            sn: (Optiona[int]): sequence number of event to gather receipts for, latest is used if not provided
            auths: (Options[dict]): map of witness AIDs to (time,auth) tuples for providing TOTP auth for witnessing

        Returns:
            list: identifiers of witnesses that returned receipts."""
        auths = auths if auths is not None else dict()
        if pre not in self.hby.prefixes:
            raise MissingEntryError(f"{pre} not a valid AID")

        hab = self.hby.habs[pre]
        sn = sn if sn is not None else hab.kever.sner.num

        # Match attachment genus to the event body so v1-only witnesses can parse.
        serder, _, _ = hab.getOwnEvent(sn=sn)
        msg = hab.msgOwnEvent(sn=sn, framed=True, gvrsn=serder.pvrsn)
        ser = serdering.SerderKERI(raw=msg)
        wits = [wit.qb64 for wit in hab.kvy.fetchWitnessState(ser.pre, ser.sn)]

        if len(wits) == 0:
            return

        # If we are a rotation event, may need to catch new witnesses up to current key state
        if ser.ked['t'] in (coring.Ilks.rot,):
            adds = ser.ked["ba"]
            for wit in adds:
                yield from self.catchup(ser.pre, wit, tock=tock)

        clients = dict()
        doers = []
        try:
            for wit in wits:
                try:
                    client, clientDoer = httpClient(hab, wit)
                    clients[wit] = client
                    doers.append(clientDoer)
                    self.extend([clientDoer])
                except (MissingEntryError, gaierror) as e:
                    logger.error(f"unable to create http client for witness {wit}: {e}")

            rcts = yield from self._collectReceipts(hab, clients, msg, auths, tock=tock)

            wigers = hab.db.wigs.get(keys=(ser.preb, ser.saidb))
            wigerByWit = {wits[wiger.index]: wiger for wiger in wigers}

            # send retrieved receipts to all other witnesses
            for wit in rcts:
                ewits = [w for w in wits if w != wit and w in wigerByWit]
                wigers = [wigerByWit[w] for w in ewits]
                if not wigers:
                    continue

                msg = bytearray()
                if ser.ked['t'] in (coring.Ilks.icp, coring.Ilks.dip):  # introduce new witnesses
                    msg.extend(schemes(self.hby.db, eids=ewits))
                elif ser.ked['t'] in (coring.Ilks.rot, coring.Ilks.drt) and \
                        ("ba" in ser.ked and wit in ser.ked["ba"]):  # Newly added witness, introduce to all
                    msg.extend(schemes(self.hby.db, eids=ewits))

                rserder = eventing.receipt(pre=hab.pre,
                                           sn=sn,
                                           said=ser.said,
                                           version=ser.pvrsn,
                                           kind=ser.kind)
                msg.extend(eventing.messagize(serder=rserder, wigers=wigers,
                                              framed=True, gvrsn=ser.pvrsn))

                client = clients[wit]

                sent = streamCESRRequests(client=client, dest=wit, ims=bytearray(msg))
                while len(client.responses) < sent:
                    yield tock

        finally:
            self.remove(doers)

        return rcts.keys()

    def _collectReceipts(self, hab, clients, msg, auths, tock=0.0):
        """Collect and verify receipt replies using the supplied live clients.

        Args:
            hab: Local controller habitat whose parser verifies each receipt.
            clients: Witness-prefix to owned HTTP-client mapping.
            msg: Exact controller event with matching attachment genus.
            auths: Optional witness-prefix to authorization-header mapping.

        Yields:
            float: Cooperative network progress; no accepted rows are written here.

        Returns:
            dict: Witnesses returning HTTP 200. Only the habitat parser may retain
                verified signatures; an HTTP response alone is not a valid receipt.

        Extracted from Receiptor.receipt at 325f2507. Dispatch is concurrent;
        client lifecycle and receipt propagation remain with receipt. The caller
        retains its existing quorum and deadline policy.
        """
        # Dispatch to every witness before waiting. A stalled first endpoint
        # must not prevent later authenticated receipts from reaching the parser.
        for wit, client in clients.items():
            headers = {"Authorization": auths[wit]} if wit in auths else {}
            streamCESRRequests(client=client, dest=wit, ims=bytearray(msg),
                               path="/receipts", headers=headers)
        pending, rcts = dict(clients), {}
        while pending:
            for wit, client in list(pending.items()):
                if not client.responses:
                    continue
                rep = client.respond()
                del pending[wit]
                if rep.status == 200:
                    hab.psr.parseOne(bytearray(rep.body))
                    rcts[wit] = None
                else:
                    logger.error(f"invalid response {rep.status} from witness {wit}")
            if pending:
                yield tock

        return rcts

    def get(self, pre, sn=None, tock=0.0):
        """
        Queries a random witness for the receipt of the event at the sequence number for a prefix.

        Returns:
            a generator requesting receipts for event identified by pre and sn

        Parameters:
            pre (str): qualified base64 identifier to gather a receipt for
            sn: (Optiona[int]): sequence number of event to gather receipts for, latest is used if not provided"""
        if pre not in self.hby.prefixes:
            raise MissingEntryError(f"{pre} not a valid AID")

        hab = self.hby.habs[pre]
        sn = sn if sn is not None else hab.kever.sner.num
        wits = hab.kever.wits

        if len(wits) == 0:
            return

        wit = random.choice(hab.kever.wits)
        urls = hab.fetchUrls(eid=wit, scheme=Schemes.https) or hab.fetchUrls(eid=wit, scheme=Schemes.http)
        if not urls:
            raise MissingEntryError(f"unable to query witness {wit}, no http endpoint")

        base = urls[Schemes.https] if Schemes.https in urls else urls[Schemes.http]
        url = urljoin(base, f"/receipts?pre={pre}&sn={sn}")

        client = self.clienter.request("GET", url)
        while not client.responses:
            yield tock

        rep = client.respond()
        if rep.status == 200:
            rct = bytearray(rep.body)
            hab.psr.parseOne(bytearray(rct))

        self.clienter.remove(client)
        return rep.status == 200

    def catchup(self, pre, wit, tock=0.0):
        """
        A generator that catches up a target witness with the latest KEL state of a prefix.
        When adding a new Witness use this method to catch the witness up to the current state of the KEL

        Returns:
            a generator that sends the KEL to the witness

        Parameters:
            pre (str): qualified base64 AID of the KEL to send
            wit (str): qualified base64 AID of the witness to send the KEL to"""
        if pre not in self.hby.prefixes:
            raise MissingEntryError(f"{pre} not a valid AID")

        hab = self.hby.habs[pre]

        client, clientDoer = httpClient(hab, wit)
        self.extend([clientDoer])

        for fmsg in hab.db.clonePreIter(pre=pre, version=hab.kever.serder.pvrsn):
            streamCESRRequests(client=client, dest=wit, ims=bytearray(fmsg))
            while not client.responses:
                yield tock
            client.respond()

        self.remove([clientDoer])

    def witDo(self, tymth=None, tock=0.0, **kwa):
        """
        A generator that obtains witness receipts for one key event message at a tyme by processing all messages in
        the .msgs buffer and adds processed messages to cues. Catches up any new witnesses in "adds"
        to the current state of the KEL using self.catchup.
        Intended to be used with doify to create a generator Doer.
        Delegates to the internal receipt generator function.

        Returns:
            a Hio generator function to be used as a Doer.

        Parameters:
            tymth (function): function returning cycle time for configuring this Doer's cycle time.
            tock (float): cycle time for this Doer, default is 0.0 seconds.

        Usage:
            add result of doify on this method to doers list"""
        self.wind(tymth)
        _ = (yield tock)

        while True:
            while self.msgs:
                msg = self.msgs.popleft()
                pre = msg["pre"]
                sn = msg["sn"] if "sn" in msg else None
                auths = msg["auths"] if "auths" in msg else None

                yield from self.receipt(pre, sn, auths, tock=tock)
                self.cues.push(msg)

            yield tock

    def gitDo(self, tymth=None, tock=0.0, **kwa):
        """
        A generator that obtains a witness receipts for key event messages specified in the query messages in the
        .gets buffer
        Intended to be used with doify to create a generator Doer.

        Returns:
            a Hio generator function to be used as a Doer.

        Parameters:
            tymth (function): function returning cycle time for configuring this Doer's cycle time.
            tock (float): cycle time for this Doer, default is 0.0 seconds.

        Usage:
            add result of doify on this method to doers list"""
        self.wind(tymth)
        _ = (yield tock)

        while True:
            while self.gets:
                msg = self.gets.popleft()
                pre = msg["pre"]
                sn = msg["sn"] if "sn" in msg else None

                yield from self.get(pre, sn, tock=tock)

            yield tock


class WitnessReceiptor(doing.DoDoer):
    """
    Sends receipt messages to all current witnesses of given identifier (from hab), waits
    for receipts from each of those witnesses, and propagates those receipts to each
    of the other witnesses after receiving the complete set.

    Removes all Doers and exits as Done once all witnesses have been sent the entire
    receipt set.  Could be enhanced to have a `once` method that runs once and cleans up
    and an `all` method that runs and waits for more messages to receipt."""

    def __init__(self, hby, msgs=None, cues=None, force=False, auths=None, **kwa):
        """
        For the current event, gather the current set of witnesses, send the event,
        gather all receipts and send them to all other witnesses

        Parameters:
            hby (Habery): Habitat of the identifier to receipt witnesses
            msgs (Deck): events to send the event and receipt to all witnesses
                Messages should have {"pre": <str>, "sn": <int>, "auths": <dict>}
            cues (Deck): outgoing cues of events confirmed as fully receipted
                Messages have {"pre": <str>, "sn": <int>, "auths": <dict>}
            force (bool): True means to send witnesses all receipts even if we have a full complement.
            auths (dict): map of witness AIDs to (time,auth) tuples for providing TOTP auth for witnessing"""
        self.hby = hby
        self.force = force
        self.msgs = msgs if msgs is not None else decking.Deck()
        self.cues = cues if cues is not None else decking.Deck()
        self.auths = auths if auths is not None else dict()

        self.idleTock = hby.tocks["witnessReceiptorIdle"]

        super(WitnessReceiptor, self).__init__(
            doers=[doing.doify(self.receiptDo,
                               tock=hby.tocks["witnessReceiptor"])], **kwa)

    def receiptDo(self, tymth=None, tock=0.0, **kwa):
        """
        Sends events, their receipts, receipt signatures, delegation chain, and location record
         URLs between witnesses in the set of current witnesses.

        Returns:
            a doifiable Hio generator to perform event and receipt sending.

        Usage:
            add result of doify on this method to doers list

        Parameters:
            tymth (function): function returning cycle time for configuring this Doer's cycle time.
            tock (float): cycle time for this Doer, default is 0.0 seconds."""
        self.wind(tymth)
        _ = (yield tock)

        while True:
            while self.msgs:
                evt = self.msgs.popleft()
                pre = evt["pre"]

                if pre not in self.hby.habs:
                    continue

                hab = self.hby.habs[pre]

                sn = evt["sn"] if "sn" in evt else hab.kever.sner.num
                wits = hab.kever.wits

                if len(wits) == 0:
                    continue

                # Match attachment genus to the event body so v1-only witnesses can parse.
                serder, _, _ = hab.getOwnEvent(sn=sn)
                msg = hab.msgOwnEvent(sn=sn, framed=True, gvrsn=serder.pvrsn)
                ser = serdering.SerderKERI(raw=msg)

                witers = []
                for wit in wits:
                    auth = self.auths[wit] if wit in self.auths else None
                    witer = messenger(hab, wit, auth=auth)
                    witers.append(witer)
                    self.extend([witer])

                # Check to see if we already have all the receipts we need for this event
                wigers = hab.db.wigs.get(keys=(ser.preb, ser.saidb))
                completed = len(wigers) == len(wits)
                if len(wigers) != len(wits):  # We have all the receipts, skip
                    for idx, witer in enumerate(witers):
                        wit = wits[idx]

                        for dmsg in hab.db.cloneDelegation(hab.kever):
                            witer.msgs.append(bytearray(dmsg))

                        if ser.ked['t'] in (coring.Ilks.icp, coring.Ilks.dip) or \
                                "ba" in ser.ked and wit in ser.ked["ba"]:  # Newly added witness, must send full KEL to catch up
                            for fmsg in hab.db.clonePreIter(pre=pre, version=ser.pvrsn):
                                witer.msgs.append(bytearray(fmsg))

                        witer.msgs.append(bytearray(msg))  # make a copy
                        _ = (yield tock)

                    while True:
                        wigers = hab.db.wigs.get(keys=(ser.preb, ser.saidb))
                        if len(wigers) == len(wits):
                            break
                        _ = yield tock

                # If we started with all our receipts, exit unless told to force resubmit of all receipts
                if completed and not self.force:
                    self.cues.push(evt)
                    continue

                # generate all rct msgs to send to all witnesses
                awigers = wigers

                # make sure all witnesses have fully receipted KERL and know about each other
                for witer in witers:
                    ewits = []
                    wigers = []
                    for i, wit in enumerate(wits):
                        if wit == witer.wit:
                            continue
                        ewits.append(wit)
                        wigers.append(awigers[i])

                    if len(wigers) == 0:
                        continue

                    rctMsg = bytearray()

                    # Now that the witnesses have not met each other, send them each other's receipts
                    if ser.ked['t'] in (coring.Ilks.icp, coring.Ilks.dip):  # introduce new witnesses
                        rctMsg.extend(schemes(self.hby.db, eids=ewits))
                    elif ser.ked['t'] in (coring.Ilks.rot, coring.Ilks.drt) and \
                            ("ba" in ser.ked and witer.wit in ser.ked["ba"]):  # Newly added witness, introduce to all
                        rctMsg.extend(schemes(self.hby.db, eids=ewits))

                    rserder = eventing.receipt(pre=ser.pre,
                                               sn=sn,
                                               said=ser.said,
                                               version=ser.pvrsn,
                                               kind=ser.kind)
                    rctMsg.extend(eventing.messagize(serder=rserder, wigers=wigers,
                                                     framed=True, gvrsn=ser.pvrsn))

                    witer.msgs.append(rctMsg)
                    _ = (yield tock)

                while True:
                    done = True
                    for witer in witers:
                        if not witer.idle and not witer.failed:
                            yield self.idleTock
                            done = False
                            break
                    if done:
                        break

                self.remove(witers)

                self.cues.push(evt)
                yield tock

            yield tock


class WitnessInquisitor(doing.DoDoer):
    """
    Sends KEL and TEL query messages to different types of targets whether witnesses, controllers, or agents
    based on the locally available endpoint role records for the query target.
    Queries are performed by sending query messages either to a random witness or to the controller or agent that is the target of the query.

    Each attempt includes any introduction and the query. Success in ``sent`` is the
    query bytes for TCP or its HTTP response. Neither proves that the requested KEL or
    TEL has arrived; response processing happens elsewhere. A failed attempt is logged
    and retained, then the next queued query runs. Nothing is retried.

    TODO: possibly rename based on the fact that multiple types of targets are supported (controller, agent, witness)"""

    def __init__(self, hby, msgs=None, klas=None, queryTimeout=30.0, **kwa):
        """
        Initialize the WitnessInquisitor with the given parameters.

        Parameters:
            hby (Habery): Habery context to use to retrieve the source Hab for reading endpoint role records
            klas (class): Type of messenger to use to send messages; defaults to HTTPMessenger; currently unused
            msgs (decking.Deck): query message buffer to be sent to the target or a random witness
            queryTimeout (float): finite positive scheduler seconds for one attempt, from
                scheduling its messenger to the end of its TCP receiving

        Attributes:
            hby (Habery): Habery context to use to retrieve the source Hab for reading endpoint role records
            klas (class): Type of messenger to use to send messages; defaults to HTTPMessenger; currently unused
            msgs (decking.Deck): query message buffer to be sent to the target or a random witness
            sent (decking.Deck): buffer for sent messages to track sent queries
            failures (decking.Deck): dicts with the original query request, the selected
                wit and the typed error of each failed attempt
            receiving (dict): open TCP queries by request identity, as
                (request, messenger, deadline)"""
        self.queryTimeout = float(queryTimeout)
        if not math.isfinite(self.queryTimeout) or self.queryTimeout <= 0.0:
            raise ValueError("queryTimeout must be finite and positive")
        self.failures = decking.Deck()
        self.receiving = {}
        self.hby = hby
        self.klas = klas if klas is not None else HTTPMessenger
        self.msgs = msgs if msgs is not None else decking.Deck()
        self.sent = decking.Deck()

        super(WitnessInquisitor, self).__init__(
            doers=[doing.doify(self.msgDo, tock=hby.tocks["witnessInquisitor"]),
                   doing.doify(self.receiveDo, tock=hby.tocks["witnessInquisitor"])], **kwa)

    def msgDo(self, tymth=None, tock=1.0, **opts):
        """
        Signs and sends provided KEL and TEL query messages to query targets using HTTPMessenger or
        TCPMessenger. Uses  a randomly selected witness if the query target is a witness, or uses
        the specified controller or agent when a controller or agent is specified.

        Returns a Hio generator function that runs until all messages in .msgs are processed.

        Usage:
            add result of doify on this method to doers list"""
        from .forwarding import introduce

        self.wind(tymth)
        _ = (yield tock)

        while True:
            while not self.msgs:
                yield tock

            evt = self.msgs.popleft()
            pre = evt["pre"]
            target = evt["target"]
            src = evt["src"]
            r = evt["r"]
            q = evt["q"]
            wits = evt["wits"] if "wits" in evt else None
            kwa = evt["kwa"] if "kwa" in evt else dict()

            if "hab" in evt:
                hab = evt["hab"]
            elif (hab := self.hby.habByPre(src)) is None:
                continue

            if not wits and pre not in self.hby.kevers:
                logger.error(f"must have KEL for identifier to query {pre}")
                continue

            if not wits:
                ends = hab.endsFor(pre=pre)
                if Roles.controller in ends:
                    end = ends[Roles.controller]
                elif Roles.agent in ends:
                    end = ends[Roles.agent]
                elif Roles.witness in ends:
                    end = ends[Roles.witness]
                else:
                    logger.error(f"unable query: can not find a valid role for {pre}")
                    continue

                if len(end.items()) == 0:
                    logger.error(f"must have endpoint to query for pre={pre}")
                    continue

                ctrl, locs = random.choice(list(end.items()))
                if len(locs.items()) == 0:
                    logger.error(f"must have location in endpoint to query for pre={pre}")
                    continue

                wit, urls = ctrl, locs
            else:
                wit = random.choice(wits)
                urls = hab.fetchUrls(eid=wit)

            try:
                witer = messengerFrom(hab=hab, pre=wit, urls=urls)
            except (OSError, ValueError, ConfigurationError) as ex:
                # OSError: address lookup or client setup failed.
                # ValueError: invalid endpoint options.
                # ConfigurationError: no usable endpoint scheme.
                self._recordFailure(evt, wit, ex)
                yield tock  # give other doers a turn before the next queued attempt
                continue

            stop = self.tyme + self.queryTimeout
            self.extend([witer])

            msg = hab.query(target, src=witer.wit, route=r, query=q, **kwa)  # Query for remote pre Event

            kel = introduce(hab, witer.wit, gvrsn=self.hby.version)
            if kel:
                witer.msgs.append(bytearray(kel))

            witer.msgs.append(bytearray(msg))

            # The introduction may produce several responses, so wait for the whole batch.
            while not witer.idle:
                if witer.failed:
                    self._recordFailure(evt, wit, witer.error)
                    self.remove([witer])
                    break
                if self.tyme >= stop:
                    self._recordFailure(evt, wit, TimeoutError(
                        "witness query dispatch deadline expired"))
                    self.remove([witer])  # closes the client and its parser child
                    break
                yield tock
            else:
                # Successful completion takes precedence over a later transport close.
                self.sent.append(witer.sent.pop())  # the query was queued last
                if isinstance(witer, HTTPMessenger):
                    self.remove([witer])  # HTTP has completed its response
                else:
                    # TCP may still receive the queried KEL. Distinguish equal requests
                    # by object identity; keeping evt prevents reuse of its id.
                    self.receiving[id(evt)] = (evt, witer, stop)

            yield tock

    def receiveDo(self, tymth=None, tock=0.0, **opts):
        """Bound TCP receive retention independently of later query dispatches.

        Sending is not replay completion. Keep the parser alive until the caller
        releases its request, transport fails, or the original deadline expires.
        Track the original request dictionaries returned by query()/telquery(),
        alongside their messengers and absolute scheduler-time deadlines.
        Finalization releases all remaining receivers without declaring success.

        Parameters:
            tymth (callable | None): scheduler clock supplied by the doer runner;
                the owning inquisitor is wound by msgDo().
            tock (float): requested interval between checks, in seconds.
            **opts: additional scheduler options, unused."""
        yield tock
        try:
            while True:
                for request, messenger, stop in list(self.receiving.values()):
                    error = messenger.error if messenger.failed else None
                    if error is None and self.tyme >= stop:
                        error = TimeoutError("witness query receive lifetime expired")
                    if error is not None:
                        self._recordFailure(request, messenger.wit, error)
                        self.release(request)
                yield tock
        finally:
            for request, _, _ in list(self.receiving.values()):
                self.release(request)

    def release(self, request):
        """Release a dispatched TCP query after the owner's completion check.

        Remove the request's retained messenger and its parser children, closing
        the TCP socket. The caller decides when its required state is satisfied;
        this method neither checks that state nor emits a success notification.

        Parameters:
            request (dict): the exact object returned by this inquisitor's
                query() or telquery(), not a copy or a reconstructed dictionary.
                It is the queued request description, not the serialized CESR
                message, an HTTP response, or an entry from the sent queue.

        Matching uses id(request), Python's identity for this object during its
        lifetime, rather than dictionary equality or a protocol identifier.
        Separate requests with identical contents therefore release independently.
        The receiving table retains the original object until cleanup.

        Only dispatched TCP requests in the receiving table are affected.
        Queued/sending requests, HTTP requests, unknown objects, and requests
        already released are no-ops. An early call does not schedule a future
        release; callers must release after dispatch or remove the owning
        inquisitor to shut down all its work."""
        retained = self.receiving.pop(id(request), None)
        if retained is not None:
            self.remove([retained[1]])

    def _recordFailure(self, query, wit, error):
        """Retain one attempt failure and log enough context to identify its query."""
        self.failures.append(dict(query=query, wit=wit, error=error))
        logger.error("Witness query failed: src=%s target=%s route=%s wit=%s: %s: %s",
                     query["src"], query["target"], query["r"], wit, type(error).__name__, error)

    def query(self, pre, r="logs", sn='0', fn='0', src=None, hab=None, anchor=None, wits=None, **kwa):
        """
        Create a KEL query (`qry`) message against the attester for the prefix (`pre`) and place on the internal .msgs
        queue for processing by the .msgDo doer. May also contain an anchor to use to locate a key event.
        May specify the hab to use for signing and retrieving endpoint role records.

        Parameters:
            pre (str): qb64 identifier prefix being queried for
            r (str): query route
            sn (str): optional specific hex str of sequence number to query for
            fn (str): optional specific hex str of sequence number to start with
            src (str): qb64 identifier prefix of source of query
            hab (Hab): Hab to use instead of src, if provided, to retrieve endpoint role records from and to perform signing
            anchor (Seal): anchored Seal to search for in the query target
            wits (list): witnesses to query

        Returns:
            dict: the queued request. Pass this exact object, not a copy, to release()
                once its TCP reply has been processed; callers may ignore it."""
        qry = dict(s=sn, fn=fn)
        if anchor is not None:
            qry["a"] = anchor

        msg = dict(src=src, pre=pre, target=pre, r=r, q=qry, wits=wits, kwa=kwa)
        if hab is not None:
            msg["hab"] = hab

        self.msgs.append(msg)
        return msg

    def telquery(self, ri, src=None, i=None, r="tels", hab=None, pre=None, wits=None, **kwa):
        """
        Create a TEL Query message to search against a given registry, issuer, route, in the target
        prefixe's (`pre`) records, and add that query message on the internal .msgs queue.
        May specify the hab to use for signing and retrieving endpoint role records.

        Parameters:
            ri (str): qb64 identifier prefix of the registry being queried
            src (str): qb64 identifier prefix of source of query
            i (str): qb64 identifier prefix of the issuer of the registry being queried
            r (str): query route
            hab (Hab): Hab to use instead of src, if provided, to retrieve endpoint role records from and to perform signing
            pre (str): qb64 identifier prefix of the target being queried
            wits (list): witnesses to query

        Returns:
            dict: the queued request. Pass this exact object, not a copy, to release()
                once its TCP reply has been processed; callers may ignore it."""
        qry = dict(ri=ri)
        msg = dict(src=src, pre=pre, target=i, r=r, wits=wits, q=qry, kwa=kwa)
        if hab is not None:
            msg["hab"] = hab

        self.msgs.append(msg)
        return msg


class WitnessPublisher(doing.DoDoer):
    """
    Sends messages to all current witnesses of given identifier (from hab) and exits.

    Removes all Doers and exits as Done once all witnesses have been sent the message.
    An event that could not be sent to every witness gets no completion cue; it is
    kept in .failures instead, with the error of each witness that failed.

    Could be enhanced to have a `once` method that runs once and cleans up
    and an `all` method that runs and waits for more messages to receipt."""

    def __init__(self, hby, msgs=None, cues=None, **kwa):
        """Initialize with publish queue (msgs) and completion cues.

        Parameters:
            hby (Habery): Habitat of the identifier to populate witnesses
            msgs (Deck): incoming messages to publish to witnesses
            cues (Deck): outgoing cues of successful messages"""
        self.hby = hby
        self.msgs = msgs if msgs is not None else decking.Deck()
        self.cues = cues if cues is not None else decking.Deck()
        self.witers = []
        self.failures = decking.Deck()
        super(WitnessPublisher, self).__init__(
            doers=[doing.doify(self.sendDo,
                               tock=hby.tocks["witnessPublisher"])], **kwa)

    def sendDo(self, tymth=None, tock=0.0, **opts):
        """Doer loop that sends queued messages to each witness.

        Pushes the original request to self.cues to signal completion"""
        self.wind(tymth)
        _ = (yield tock)

        while True:
            while self.msgs:
                evt = self.msgs.popleft()
                pre = evt["pre"]
                msg = evt["msg"]

                if pre not in self.hby.habs:
                    continue

                hab = self.hby.habs[pre]
                wits = hab.kever.wits

                for wit in wits:
                    witer = messenger(hab, wit)
                    self.witers.append(witer)
                    witer.msgs.append(bytearray(msg))  # make a copy so everyone munges their own
                    self.extend([witer])

                    _ = (yield tock)

                errors = dict()
                while self.witers:
                    for witer in self.witers.copy():
                        if witer.idle or witer.failed:
                            if not witer.idle:
                                errors[witer.wit] = witer.error
                            self.remove([witer])
                            self.witers.remove(witer)
                    if self.witers:
                        yield tock

                if errors:
                    self.failures.append(dict(evt=evt, errors=errors))
                else:
                    self.cues.push(evt)

                yield tock

            yield tock

    def sent(self, said):
        """ Check if message with given SAID was sent

        Parameters:
            said (str): qb64 SAID of message to check for

        Returns:
            bool: True if the message SAID has been sent"""

        for cue in self.cues:
            if cue["said"] == said:
                return True

        return False

    def published(self, tock=0.0):
        """Generator that waits for the next publication to finish.

        Raises:
            ConfigurationError: a witness could not be sent the event."""
        while not self.cues:
            if self.failures:
                errors = self.failures.popleft()["errors"]
                raise ConfigurationError("publication failed: " + "; ".join(
                    f"witness {wit}: {error}" for wit, error in errors.items()))
            yield tock

    @property
    def idle(self):
        """Whether every queued event has finished publishing."""
        return not self.msgs and not self.witers


class TCPMessenger(doing.DoDoer):
    """Supervise outbound TCP messages and inbound receipt parsing.

    Own the hio client and parser child, coordinating transport progress with
    message completion and terminal failure. This messenger performs the client
    scheduling and resource-lifecycle role otherwise supplied by ClientDoer.
    hio retains responsibility for socket operations and transport state.

    A sent notification means the message drained from the local transmit
    buffer, not that a witness receipt was verified. Terminal failure retains
    its cause and unsent-byte count without clearing outstanding work into
    apparent success.

    ``sent`` is a consumable notification queue; lifecycle accounting remains
    in ``msgs`` and ``messageInProgress``. Owners must consume failure explicitly
    rather than infer success from scheduler completion. No failed message is
    replayed.

    Attributes:
        connectTimeout (float): finite positive initial connection budget in
            scheduler seconds, default 30.0; not reset when hio reopens a socket.
            Stops applying once the first connection is established.
        client (clienting.Client | None): owned TCP transport, created when
            receiptDo starts. Retained for inspection after its socket closes.
            Its cutoff and txCutoff describe receive and send closure separately.
        error (Exception | None): first terminal transport error, initially None;
            retained after cleanup, including an initial-connection TimeoutError.
        unsent (int): byte-count snapshot at failure, initially zero. Includes
            buffered output and queued messages; excludes
            bytes already locally sent. Not a remote-delivery measurement.
        failed (bool): read-only property indicating whether error is retained."""

    def __init__(self, hab, wit, url, msgs=None, sent=None, doers=None,
                 connectTimeout=30.0, **kwa):
        """Initialize TCP messenger with queues and parser wiring.

        Parameters:
            hab (Hab): habitat for KEL parsing and db access.
            wit (str): qb64 witness identifier.
            url (str): tcp endpoint URL for the witness.
            msgs (Deck | None): outbound message queue.
            sent (Deck | None): sent message queue.
            connectTimeout (float): finite positive initial connection deadline
                in scheduler seconds; not a response or established-send timeout."""
        self.connectTimeout = float(connectTimeout)
        if not math.isfinite(self.connectTimeout) or self.connectTimeout <= 0.0:
            raise ValueError("connectTimeout must be finite and positive")
        self.client = None
        self.error = None
        self.unsent = 0
        self.hab = hab
        self.wit = wit
        self.url = url
        self.version = self.hab.psr.version
        self.messageInProgress = False
        self.msgs = msgs if msgs is not None else decking.Deck()
        self.sent = sent if sent is not None else decking.Deck()
        self.parser = None
        doers = doers if doers is not None else []
        doers.extend([doing.doify(self.receiptDo)])

        self.kevery = eventing.Kevery(db=self.hab.db,
                                      **kwa)

        super(TCPMessenger, self).__init__(doers=doers)

    def receiptDo(self, tymth=None, tock=0.0, **kwa):
        """Service the client and coordinate outbound message outcomes.

        Call hio's connection, send, and receive services explicitly so the messenger
        can enforce its initial connection deadline, retain transport failures, and
        record a completed send before a later receive failure in the same turn.
        Receive-only EOF does not prevent further sending.

        Own socket opening and closing and the parser child's scheduled lifetime."""
        self.wind(tymth)
        _ = (yield tock)

        try:
            up = urlparse(self.url)
            if up.scheme != Schemes.tcp:
                raise ValueError(f"invalid scheme {up.scheme} for TcpWitnesser")
            self.client = client = clienting.Client(host=up.hostname, port=up.port,
                                                    tymth=self.tymth)
        except (OSError, ValueError) as ex:
            # OSError: address resolution or transport setup failed.
            # ValueError: the endpoint or client options are invalid.
            self._fail(ex)
            return
        self.parser = parsing.Parser(ims=client.rxbs,
                                     framed=False,  # a message may span several reads
                                     kvy=self.kevery,
                                     version=self.version)
        parserDoer = doing.doify(self.msgDo)
        connected = False
        stop = self.tyme + self.connectTimeout
        msg = None
        try:
            self.extend([parserDoer])
            client.reopen()
            while True:
                # Own transport service so errors cannot escape a separate child
                # before we retain the cause and the outstanding byte count.
                if not connected:
                    client.serviceConnect()
                    connected = client.connected
                    if not connected and self.tyme >= stop:
                        raise TimeoutError("TCP messenger initial connection deadline expired")
                elif not client.connected:
                    raise ConnectionError("TCP messenger connection closed")

                if client.txCutoff:
                    raise client.error or hioing.TransmitClosedError(
                        "TCP messenger send direction is closed")

                client.serviceSends()
                if client.txCutoff:
                    raise client.error or hioing.TransmitClosedError(
                        "TCP messenger send direction is closed")

                # A locally drained message remains sent even if a later receive
                # reports failure. This does not establish receipt or durability.
                if msg is not None and not client.txbs:
                    self.sent.append(msg)
                    self.messageInProgress = False
                    msg = None

                client.serviceReceives()
                if client.txCutoff:
                    raise client.error or hioing.TransmitClosedError(
                        "TCP messenger send direction is closed")
                # Receive-only EOF leaves transmission usable, including new output.
                if msg is None and self.msgs:
                    msg = self.msgs.popleft()
                    self.messageInProgress = True
                    client.tx(msg)
                yield tock
        except (OSError, hioing.TransmitClosedError) as ex:
            self._fail(client.error or ex)
        finally:
            self.remove([parserDoer])
            client.close()

    @property
    def failed(self):
        """Whether this messenger retained a terminal transport failure."""
        return self.error is not None

    def _fail(self, error):
        """Retain the first cause and bytes not locally sent, without clearing work."""
        if not self.failed:
            self.error = error
            buffered = len(self.client.txbs) if self.client is not None else 0
            self.unsent = buffered + sum(map(len, self.msgs))
            logger.error("TCP messenger to %s failed with %d bytes unsent: %s: %s",
                         self.wit, self.unsent, type(error).__name__, error)

    def msgDo(self, tymth=None, tock=0.0, **opts):
        """Doer loop that parses inbound TCP messages into the Kevery."""
        parser = self.parser.parsator(local=True)
        while True:
            try:
                next(parser)
            except StopIteration as ex:
                return ex.value
            yield tock

    @property
    def idle(self):
        """Whether all queued messages have finished sending."""
        return not self.msgs and not self.messageInProgress


class TCPStreamMessenger(doing.DoDoer):
    """Send one immutable CESR stream and close after its TCP buffer drains.

    This is the finite counterpart to TCPMessenger's persistent queue service.
    Completion describes local transport only: it proves neither peer parsing,
    receipt authentication, credential acceptance, nor durable remote storage.
    """

    def __init__(self, hab, wit, url, msg, **kwa):
        """Own one TCP client and its scheduler child for the exact supplied bytes.

        Args:
            hab: Sending habitat, retained for the stream-messenger contract.
            wit: Destination AID, retained for caller correlation.
            url: TCP endpoint with host and explicit port.
            msg: Bytes-like CESR stream, copied before enqueueing.
            **kwa: hio DoDoer scheduling options.

        Raises:
            ValueError: The endpoint is not a plain TCP host/port URL.
        """
        self.hab, self.wit = hab, wit
        up = urlparse(url)
        if (up.scheme != Schemes.tcp or not up.hostname or not up.port
                or up.username or up.password or up.path not in ('', '/')
                or up.query or up.fragment):
            raise ValueError('TCP stream delivery requires tcp://host:port')
        self.client = clienting.Client(host=up.hostname, port=up.port)
        self.client.tx(bytes(msg))
        self.clientDoer = clienting.ClientDoer(client=self.client)
        super().__init__(doers=[self.clientDoer], **kwa)

    def recur(self, tyme, deeds=None):
        """Finish only after connection and send-buffer drain; unwind owned I/O.

        tyme/deeds follow hio's cooperative scheduler. A send failure before
        completion raises ConnectionError; a peer that only stops sending does
        not prevent the stream from draining. The enclosing command supplies its timeout; its
        cancellation closes this messenger's child through normal DoDoer exit.
        """
        if self.client.connected and not self.client.txbs:
            return True
        if self.client.txCutoff:
            raise ConnectionError('TCP peer closed before stream delivery completed') from self.client.error
        return super().recur(tyme, deeds)


class HTTPMessenger(doing.DoDoer):
    """Supervise CESR HTTP requests and retain their terminal outcomes.

    hio owns connection mechanics and HTTP framing. This messenger performs the
    scheduling and socket-lifecycle role otherwise supplied by ClientDoer, so it
    can account for complete responses before acting on connection failure and
    stop request production during cleanup. A complete 2xx response is an HTTP
    success, not proof of a verified witness receipt or remote durable storage.

    ``sent`` is a consumable success queue. Outstanding requests remain tracked
    in ``pending`` after failure; owners must consume failure explicitly rather
    than infer success from scheduler completion. Normal closure after all work
    succeeds finishes without error; a finished messenger cannot accept more work.
    No request is replayed.

    Attributes:
        connectTimeout (float): finite positive initial connection budget in
            scheduler seconds, default 30.0; includes TLS establishment and does
            not reset when hio reopens a socket. Ends on the first connection.
        error (Exception | None): first terminal connection, send, or response
            error, retained after cleanup; initially None.
        failedResponse (Response | None): first non-2xx or errored HTTP response,
            retained for inspection; None when no failed response was produced.
        failed (bool): read-only property indicating whether error is retained."""

    def __init__(self, hab, wit, url, msgs=None, sent=None, doers=None, auth=None,
                 connectTimeout=30.0, **kwa):
        """Initialize HTTP messenger with queues and optional auth.

        Parameters:
            hab (Hab): habitat for KEL parsing and db access.
            wit (str): qb64 witness identifier.
            url (str): http/https endpoint URL for the witness.
            msgs (Deck | None): outbound message queue.
            sent (Deck | None): response queue.
            auth (str | None): optional 2FA auth codes for witnesses.
            connectTimeout (float): initial connection budget, not a send or
                response deadline."""
        self.connectTimeout = float(connectTimeout)
        if not math.isfinite(self.connectTimeout) or self.connectTimeout <= 0.0:
            raise ValueError("connectTimeout must be finite and positive")
        self.error = None
        self.failedResponse = None
        self.hab = hab
        self.wit = wit
        self.pending = 0
        self.msgs = msgs if msgs is not None else decking.Deck()
        self.sent = sent if sent is not None else decking.Deck()
        self.parser = None
        self.auth = auth
        doers = doers if doers is not None else []

        up = urlparse(url)
        if up.scheme != Schemes.http and up.scheme != Schemes.https:
            raise ValueError(f"invalid scheme {up.scheme} for HTTPMessenger")

        self.client = http.clienting.Client(scheme=up.scheme, hostname=up.hostname,
                                           port=up.port, redirectable=False,
                                           reconnectable=False)
        self._msgDo = doing.doify(self.msgDo)
        # Admit queued work before servicing HTTP and inspecting current outcomes.
        doers.extend([self._msgDo, doing.doify(self.responseDo)])

        super(HTTPMessenger, self).__init__(doers=doers, **kwa)

    def msgDo(self, tymth=None, tock=0.0, **kwa):
        """Doer loop that sends queued messages over HTTP."""
        self.wind(tymth)
        _ = (yield tock)

        while True:
            while not self.msgs:
                yield tock

            msg = self.msgs.popleft()
            headers = dict()
            if self.auth is not None:
                headers["Authorization"] = self.auth

            if sniff(msg) in (Colds.txt, Colds.bny):
                headers.update({"Content-Type": "application/cesr",
                                "Content-Length": len(msg),
                                CESR_DESTINATION_HEADER: self.wit})
                self.client.request(method="PUT", path="/", headers=headers, body=bytes(msg))
                self.pending += 1
            else:
                self.pending += streamCESRRequests(client=self.client, dest=self.wit, ims=msg, headers=headers)
            while self.client.requests:
                yield tock

            yield tock

    def responseDo(self, tymth=None, tock=0.0, **kwa):
        """Own HTTP service and cleanup, accounting for responses before failure.

        Keep hio's request/response service order and EOF framing. A completed
        response takes precedence over a later transport failure in the same turn.
        Clean send closure permits a fully sent request to finish receiving;
        normal transport closure fails only work left outstanding. All exits clean up."""
        self.wind(tymth)
        self.client.wind(tymth)
        connector = self.client.connector
        everConnected = False  # Used to enforce initial connect deadline
        stop = self.tyme + self.connectTimeout
        try:
            self.client.reopen()
            _ = (yield tock)
            while True:
                error = None
                try:
                    if connector.txCutoff:
                        # Sending is closed: receive the active response without admitting requests.
                        self.client.serviceResponse()
                    else:
                        # hio connects, admits requests, sends, and parses responses in order.
                        self.client.service()
                    # EOF may finish a close-delimited response or expose an
                    # incomplete one. Let hio settle it before classifying closure.
                    if connector.cutoff and self.client.waited:
                        self.client.respondent.close()
                        self.client.serviceResponse()
                except OSError as ex:
                    error = connector.error or ex

                # Account for completed responses before handling terminal transport state.
                while self.client.responses:
                    rep = self.client.respond()
                    if rep.errored or rep.error or not 200 <= rep.status < 300:
                        self.failedResponse = rep
                        self._fail(connector.error or http.httping.HTTPException(
                            rep.error or f"HTTP response status {rep.status} {rep.reason}"))
                        return
                    self.sent.append(rep)
                    self.pending -= 1

                # A recorded transport error is distinct from a normal directional close.
                cause = error or connector.error
                if cause is not None:
                    self._fail(cause)
                    return

                connectionEnded = everConnected and not connector.connected
                transportClosed = (
                    connector.txCutoff or connector.cutoff or connectionEnded
                )
                if transportClosed:
                    receiveOpen = connector.connected and not connector.cutoff
                    if connector.txCutoff and receiveOpen and self.client.waited and not connector.txbs:
                        # Finish receiving the fully sent request's response before judging queued work.
                        yield tock
                        continue
                    if not self.idle:
                        # Closure is a failure only when it leaves work unable to complete.
                        if connector.txCutoff:
                            cause = hioing.TransmitClosedError(
                                "HTTP messenger send direction closed with outstanding work")
                        else:
                            cause = ConnectionError(
                                "HTTP messenger connection closed with outstanding work")
                        self._fail(cause)
                    return  # Completed work permits a clean finish; both outcomes run finally.
                if not everConnected:
                    everConnected = connector.connected
                    if not everConnected and self.tyme >= stop:
                        self._fail(TimeoutError("HTTP messenger initial connection deadline expired"))
                        return
                yield tock
        except OSError as ex:
            self._fail(connector.error or ex)
        finally:
            self.remove([self._msgDo])
            self.client.close()

    @property
    def failed(self):
        """Whether this messenger retained a terminal failure."""
        return self.error is not None

    def _fail(self, error):
        """Retain the first error without clearing outstanding request accounting."""
        if not self.failed:
            self.error = error
            logger.error("HTTP messenger to %s failed with %d requests outstanding: %s: %s",
                         self.wit, self.pending, type(error).__name__, error)

    @property
    def idle(self):
        """Whether all queued requests have received responses."""
        return not self.msgs and self.pending == 0


class HTTPStreamMessenger(doing.DoDoer):
    """Supervise one CESR HTTP PUT and retain its response and terminal failure.

    hio owns socket mechanics, TLS and HTTP framing. This messenger performs
    ClientDoer's scheduling and resource-lifecycle role so response accounting
    precedes failure classification and every exit closes the client. Unlike
    HTTPMessenger, it finishes after its single response rather than accepting
    more requests. Completion alone does not establish successful delivery.

    Attributes:
        rep (Response | None): captured HTTP response, including a rejected or
            incomplete response; None until one is produced. A complete 2xx
            response succeeds despite a later transport error on the connector.
        connectTimeout (float): finite positive initial connection budget in
            scheduler seconds, default 30.0; includes TLS and ignores reopen attempts.
            Ends once connected; no send or response deadline is imposed.
        error (Exception | None): first error preventing successful HTTP completion;
            initially None. Later transport errors remain on client.connector.error.
            HTTP success is not proof of remote durable storage.
        failed (bool): read-only property indicating whether error is retained."""

    def __init__(self, hab, wit, url, msg=b'', headers=None, connectTimeout=30.0, **kwa):
        """Initialize a single-request HTTP messenger.

        Parameters:
            hab (Hab): habitat for KEL parsing and db access.
            wit (str): qb64 witness identifier.
            url (str): http/https endpoint URL for the witness.
            msg (bytes): CESR message body to send.
            headers (dict | None): extra HTTP headers.
            connectTimeout (float): initial TCP/TLS connection budget, not a
                deadline for receiving the response."""
        self.connectTimeout = float(connectTimeout)
        if not math.isfinite(self.connectTimeout) or self.connectTimeout <= 0.0:
            raise ValueError("connectTimeout must be finite and positive")
        self.error = None
        self.hab = hab
        self.wit = wit
        self.rep = None
        headers = headers if headers is not None else {}

        up = urlparse(url)
        if up.scheme != Schemes.http and up.scheme != Schemes.https:
            raise ValueError(f"invalid scheme {up.scheme} for HTTPStreamMessenger")

        self.client = http.clienting.Client(scheme=up.scheme, hostname=up.hostname,
                                           port=up.port, redirectable=False,
                                           reconnectable=False)

        headers = Hict([
            ("Content-Type", "application/cesr"),
            ("Content-Length", len(msg)),
            (CESR_DESTINATION_HEADER, self.wit),
        ] + list(headers.items()))

        self.client.request(
            method="PUT",
            path="/",
            headers=headers,
            body=bytes(msg)
        )

        doers = [doing.doify(self.responseDo)]
        super(HTTPStreamMessenger, self).__init__(doers=doers, **kwa)

    def responseDo(self, tymth=None, tock=0.0, **kwa):
        """Service the PUT, retain its outcome, and close on completion or cancellation.

        Let hio settle EOF framing before classifying the response. A fully sent
        request may finish receiving after clean send closure; no request is replayed.
        A complete 2xx response takes precedence over a later transport error."""
        self.wind(tymth)
        self.client.wind(tymth)
        connector = self.client.connector
        everConnected = False
        stop = self.tyme + self.connectTimeout
        try:
            self.client.reopen()
            _ = (yield tock)
            while True:
                error = None
                try:
                    if connector.txCutoff:
                        # Receive the active response without admitting another send.
                        self.client.serviceResponse()
                    else:
                        self.client.service()  # Connect, admit the PUT, send, then receive/parse.
                    if connector.cutoff and self.client.waited:
                        # EOF completes close-delimited bodies or exposes incomplete responses.
                        self.client.respondent.close()
                        self.client.serviceResponse()
                except (OSError, ValueError) as ex:
                    # OSError: retain socket/TLS failures as terminal outcomes.
                    # ValueError: retain malformed header/chunk failures escaping hio.
                    error = connector.error or ex

                # A complete successful response settles this single-PUT attempt.
                if self.client.responses:
                    self.rep = self.client.respond()
                    if self.rep.errored or self.rep.error or not 200 <= self.rep.status < 300:
                        self._fail(error or connector.error or http.httping.HTTPException(
                            self.rep.error or f"HTTP response status {self.rep.status} {self.rep.reason}"))
                        return
                    return  # Later transport errors remain diagnostic on the connector.

                cause = error or connector.error
                if cause is not None:
                    self._fail(cause)
                    return

                connectionEnded = everConnected and not connector.connected
                transportClosed = connector.txCutoff or connector.cutoff or connectionEnded
                if transportClosed:
                    receiveOpen = connector.connected and not connector.cutoff
                    if connector.txCutoff and receiveOpen and self.client.waited and not connector.txbs:
                        # The PUT was fully sent; its response may still complete.
                        yield tock
                        continue
                    cause = (hioing.TransmitClosedError("HTTP stream messenger send direction closed")
                             if connector.txCutoff else
                             ConnectionError("HTTP stream messenger closed before its response completed"))
                    self._fail(cause)
                    return
                if not everConnected:
                    everConnected = connector.connected
                    if not everConnected and self.tyme >= stop:
                        self._fail(TimeoutError("HTTP stream messenger initial connection deadline expired"))
                        return
                yield tock
        except OSError as ex:
            self._fail(ex)
        finally:
            self.client.close()

    @property
    def failed(self):
        """Whether this messenger retained a terminal failure."""
        return self.error is not None

    def _fail(self, error):
        """Retain the first error independently of any captured response."""
        if not self.failed:
            self.error = error
            logger.error("HTTP stream messenger to %s failed: %s: %s",
                         self.wit, type(error).__name__, error)


def mailbox(hab, cid):
    """
    Finds and returns a mailbox, if any, based on the provided Mab and controller AID (cid).

    Returns:
        str | None: qb64 identifier prefix of the mailbox to use for the controller, or None if no mailbox found.

    Parameters:
        hab (Hab): Hab to use to look up witness URLs
        cid (str): qb64 identifier prefix of controller to find mailbox for"""
    for (_, erole, eid), end in hab.db.ends.getTopItemIter(keys=(cid, Roles.mailbox)):
        if end.allowed:
            return eid

    if cid not in hab.kevers:
        return None

    kever = hab.kevers[cid]
    if not kever.wits:
        return None

    mbx = random.choice(kever.wits)
    return mbx


def messenger(hab, pre, auth=None):
    """ Create a Messenger (tcp or http) based on available endpoints

    Parameters:
        hab (Habitat): Environment to use to look up witness URLs
        pre (str): qb64 identifier prefix of recipient to create a messanger for
        auth (str): optional auth code to send with any request for messenger

    Returns:
        Optional (TcpWitnesser, HTTPMessenger): witnesser for ensuring full reciepts"""
    urls = hab.fetchUrls(eid=pre)
    return messengerFrom(hab, pre, urls, auth)


def messengerFrom(hab, pre, urls, auth=None):
    """ Create a Witnesser (tcp or http) based on provided endpoints

    Parameters:
        hab (Habitat): Environment to use to look up witness URLs
        pre (str): qb64 identifier prefix of recipient to create a messanger for
        urls (dict): map of schemes to urls of available endpoints
        auth (str): optional auth code to send with any request for messenger

    Returns:
        Optional (TcpWitnesser, HTTPMessenger): witnesser for ensuring full reciepts"""
    if Schemes.http in urls or Schemes.https in urls:
        url = urls[Schemes.https] if Schemes.https in urls else urls[Schemes.http]
        witer = HTTPMessenger(hab=hab, wit=pre, url=url, auth=auth)
    elif Schemes.tcp in urls:
        url = urls[Schemes.tcp]
        witer = TCPMessenger(hab=hab, wit=pre, url=url)
    else:
        raise ConfigurationError(f"unable to find a valid endpoint for witness {pre}")

    return witer


def streamMessengerFrom(hab, pre, urls, msg, headers=None):
    """Create a stream messenger (HTTP or TCP) for a single outbound message.

    Parameters:
        hab (Habitat): Environment to use to look up witness URLs
        pre (str): qb64 identifier prefix of recipient to create a messanger for
        urls (dict): map of schemes to urls of available endpoints
        msg (bytes): bytes of message to send
        headers (dict): optional headers to send with HTTP requests

    Returns:
        Optional (TcpWitnesser, HTTPMessenger): witnesser for ensuring full reciepts"""
    if Schemes.http in urls or Schemes.https in urls:
        url = urls[Schemes.https] if Schemes.https in urls else urls[Schemes.http]
        witer = HTTPStreamMessenger(hab=hab, wit=pre, url=url, msg=msg, headers=headers)
    elif Schemes.tcp in urls:
        url = urls[Schemes.tcp]
        witer = TCPStreamMessenger(hab=hab, wit=pre, url=url, msg=msg)
    else:
        raise ConfigurationError(f"unable to find a valid endpoint for witness {pre}")

    return witer


def httpClient(hab, wit):
    """ Create and return a http.client and http.ClientDoer for the witness

    Parameters:
        hab (Habitat): Environment to use to look up witness URLs
        wit (str): qb64 identifier prefix of witness for which to create a client

    Returns:
        Client: Http client for connecting to remote identifier
        ClientDoer: Doer for client"""
    urls = hab.fetchUrls(eid=wit, scheme=Schemes.https) or hab.fetchUrls(eid=wit, scheme=Schemes.http)
    if not urls:
        raise MissingEntryError(f"unable to query witness {wit}, no http endpoint")

    url = urls[Schemes.https] if Schemes.https in urls else urls[Schemes.http]
    up = urlparse(url)
    client = http.clienting.Client(scheme=up.scheme, hostname=up.hostname, port=up.port, path=up.path)
    clientDoer = http.clienting.ClientDoer(client=client)

    return client, clientDoer


def schemes(db, eids):
    """
    Creates a message bytearray of reply messages containing location records (URLs) and witness
    signatures, if any, for a given list of authorized endpoint role AIDs (eids).

    Returns:
        a bytearray of reply messages and their signatures

    Parameters:
        db (Baser): Hab database used to retrieve location records and witness signatures
        eids (list): list of endpoint role AIDs (eids) to retrieve location records and witness signatures for"""
    msgs = bytearray()
    for eid in eids:
        for scheme in Schemes:
            keys = (eid, scheme)
            said = db.lans.get(keys=keys)
            if said is not None:
                serder = db.rpys.get(keys=(said.qb64,))
                cigars = db.scgs.get(keys=(said.qb64,))

                if len(cigars) == 1:
                    (verfer, cigar) = cigars[0]
                    cigar.verfer = verfer
                else:
                    cigar = None
                msgs.extend(eventing.messagize(serder=serder,
                                               cigars=[cigar],
                                               framed=False,
                                               gvrsn=serder.pvrsn))
    return msgs
