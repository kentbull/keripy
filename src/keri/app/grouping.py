# -*- encoding: utf-8 -*-
"""
KERI
keri.app.grouping module

module for enveloping and forwarding KERI message
"""

from hio.base import doing
from hio.help import ogler

from ..kering import ValidationError, Version, Versionage, Vrsn_1_0, Vrsn_2_0, Kinds, Ilks
from ..core import (Number, Diger, Saider,
                    Prefixer, Kevery, Router,
                    Revery, Parser, SerderKERI, SerderACDC,
                    Serder, NumDex, SealSource, messagize, exchange)
from ..peer import Exchanger, specialExchange, cloneMessage
from ..peer.exchanging import serializeParsedSubstream

from .delegating import Anchorer
from .agenting import Receiptor, WitnessInquisitor

logger = ogler.getLogger()


class Counselor(doing.DoDoer):
    """
    Multisig event handling coordinator for group multisig events including delegation events.
    Handles escrows for partially signed multisig events, delegation events, and witness receipts.

    Doers:
        - swain (Anchorer): handles delegation anchoring
        - witq (WitnessInquisitor): queries witnesses for receipts
        - witDoer (Receiptor): sends witness receipts
        - escrowDo: processes escrows of group multisig identifiers waiting to be completed.
    """

    def __init__(self, hby, swain=None, proxy=None, version=None, kind=None, **kwa):
        """
        Initialize Counselor.

        Parameters:
            hby (Habery): database environment for local Habs
            swain (Anchorer): optional Anchorer for delegation anchoring
            proxy (Hab): optional proxy Hab to use for delegation anchoring if not using local Hab
            version (Versionage | None): optional explicit protocol version for
                delegation queries and the default Anchorer.
            kind (str | None): optional explicit serialization kind for
                delegation queries and the default Anchorer.
        """

        self.hby = hby
        self.version = version
        self.kind = kind if kind is not None else Kinds.json
        self.swain = swain if swain is not None else Anchorer(hby=self.hby,
                                                              version=self.version,
                                                              kind=self.kind)
        self.proxy = proxy
        self.witDoer = Receiptor(hby=self.hby)
        self.witq = WitnessInquisitor(hby=hby)
        self._witnessAuths = {}  # Ephemeral caller authorization for exact pending events.

        doers = [self.swain, self.witq, self.witDoer,
                 doing.doify(self.escrowDo,
                             tock=hby.tocks["counselorEscrow"])]

        super(Counselor, self).__init__(doers=doers, **kwa)

    def start(self, ghab, prefixer, number, diger, auths=None):
        """ Begin processing of escrowed group multisig identifier

        Escrow identifier for multisigs, witness receipts and delegation anchor

        Parameters:
            ghab (Hab): group Habitat
            prefixer (Prefixer): prefixer of group identifier
            number (Number): number of event of group identifier
            diger (Diger): diger of event of group identifier
            auths (dict | None): explicit witness headers for this exact event.
                None preserves previously supplied headers; a map replaces them.
                Headers remain in memory and are discarded on completion or exit.

        Returns:
            bool: True if the escrow record was added

        """
        # used just for the log message
        evt = ghab.msgOwnEvent(sn=number.sn, allowPartiallySigned=True, framed=True,
                               gvrsn=self.version if self.version is not None else Version)
        serder = SerderKERI(raw=evt)  # used just for the log message
        if auths is not None:
            if (serder.pre, serder.sn, serder.said) != (prefixer.qb64, number.sn, diger.qb64):
                raise ValidationError('witness authorization must name the exact local group event')
            headers = dict(auths)
            retained = self._witnessAuths.setdefault((prefixer.qb64, number.sn, diger.qb64), {})
            retained.clear()
            retained.update(headers)
        logger.info("Waiting for other signatures on %s for %s:%s...",
                    serder.ilk, prefixer.qb64, number.sn)
        return self.hby.db.gpse.add(keys=(prefixer.qb64,), val=(number, diger))

    def _clearWitnessAuths(self, pre, sn, dig):
        headers = self._witnessAuths.pop((pre, sn, dig), None)
        if headers is not None:
            headers.clear()  # Receipt queues/cues borrow this same dictionary.

    def exit(self, deeds=None):
        try:
            super().exit(deeds=deeds)
        finally:
            if deeds is None:
                for key in list(self._witnessAuths):
                    self._clearWitnessAuths(*key)

    def complete(self, prefixer, number, diger=None):
        """ Check for completed multsig protocol for the specific event

        Parameters:
            prefixer (Prefixer): qb64 identifier prefix of event to check
            number (Number): sequence number of event to check
            diger (Diger): optional digest of event to verify

        Returns:
            bool: True when the multisig protocol has completed for the event
            """
        cdiger = self.hby.db.cgms.get(keys=(prefixer.qb64, number.qb64))
        if not cdiger:
            return False
        else:
            if diger and (cdiger.qb64 != diger.qb64):
                raise ValidationError(f"invalid multisig protocol escrowed event {cdiger.qb64}-{diger.qb64}")

        self._clearWitnessAuths(prefixer.qb64, number.sn, cdiger.qb64)
        return True

    def _escrows(self):
        """Pair each counseling stage with the escrow that holds it, in order."""
        return (("signatures", self.hby.db.gpse),
                ("delegation", self.hby.db.gdee),
                ("witnesses", self.hby.db.gpwe))

    def pending(self, pre):
        """Return the group event still being counseled for ``pre``, or None.

        Public read-only accessor for the counseling escrows. The stage is
        ``signatures`` (waiting for other members' signatures), ``delegation``
        (waiting for delegator approval) or ``witnesses`` (waiting for witness
        receipts). Completion is reported by ``complete``. No stores change.

        Parameters:
            pre (str): qb64 group identifier prefix

        Returns:
            tuple | None: (stage, Number, Diger) of the escrowed event
        """
        for stage, escrow in self._escrows():
            for number, diger in escrow.get(keys=(pre,)):
                return stage, number, diger
        return None

    def pendingIter(self):
        """Yield (pre, stage, Number, Diger) for every counseled group event.

        Same contract as ``pending``, in stage order. No stores change.
        """
        for stage, escrow in self._escrows():
            for (pre,), (number, diger) in escrow.getTopItemIter():
                yield pre, stage, number, diger

    def abandon(self, pre):
        """Stop counseling ``pre`` and forget its completion markers.

        For a caller discarding a local group identifier: removes every
        counseling escrow entry and completion marker for ``pre`` and drops
        its in-memory witness authorizations. Accepted KEL events, signatures
        and Kevery escrows are untouched; the group Hab itself is the caller's
        to delete.

        Parameters:
            pre (str): qb64 group identifier prefix
        """
        for _, escrow in self._escrows():
            escrow.rem(keys=(pre,))
        for keys, _ in list(self.hby.db.cgms.getTopItemIter(keys=(pre,))):
            if keys[0] == pre:
                self.hby.db.cgms.rem(keys=keys)
        for key in [key for key in self._witnessAuths if key[0] == pre]:
            self._clearWitnessAuths(*key)

    def escrowDo(self, tymth, tock=0.0, **kwa):
        """ Process escrows of group multisig identifiers waiting to be completed.

        Steps involve:
           1. Sending local event with sig to other participants
           2. Waiting for signature threshold to be met.
           3. If elected and delegated identifier, send complete event to delegator
           4. If delegated, wait for delegator's anchored seal
           5. If elected, send event to witnesses and collect receipts.
           6. Otherwise, wait for fully receipted event

        Parameters:
            tymth (function): injected function wrapper closure returned by .tymen() of
                Tymist instance. Calling tymth() returns associated Tymist .tyme.
            tock (float): injected scheduler cadence

        """
        # enter context
        self.wind(tymth)
        _ = (yield tock)

        while True:
            self.processEscrows()
            yield tock

    def processEscrows(self):
        """Process group multisig event escrows."""
        self.processPartialSignedEscrow()
        self.processDelegateEscrow()
        self.processPartialWitnessEscrow()

    def processPartialSignedEscrow(self):
        """
        Process escrow of partially signed multisig group KEL events.  Message
        processing will send this local controllers signature to all other participants
        then this escrow waits for signatures from all other participants

        """
        for (pre,), (number, diger) in self.hby.db.gpse.getTopItemIter():  # group partially signed escrow
            sdig = self.hby.db.kels.getLast(keys=pre, on=number.sn)
            if sdig:
                sdig = sdig.encode("utf-8")
                self.hby.db.gpse.rem(keys=(pre,))
                ghab = self.hby.habs[pre]
                kever = ghab.kever
                sigers = self.hby.db.sigs.get(keys=(pre, sdig))
                if not sigers:  # otherwise its a list of sigs
                    continue

                # True if Elected to perform delegation and witnessing
                witered = ghab.witnesser(sn=number.sn, dig=diger.qb64)

                if kever.delegated and kever.ilk in (Ilks.dip, Ilks.drt):
                    # We are a delegated identifier, must wait for delegator approval for dip and drt
                    if witered:  # We are elected to perform delegation and witnessing messaging
                        logger.info("AID %s...%s: We are the witnesser, sending %s to delegator", pre[:4], pre[-4:], pre)
                        self.swain.delegation(pre=pre, sn=number.sn,
                            auths=self._witnessAuths.get((pre, number.sn, diger.qb64), {}))
                    else:
                        anchor = dict(i=pre, s=number.snh, d=diger.qb64)
                        kwa = dict(version=self.version, gvrsn=self.version, kind=self.kind) if self.version is not None else {}
                        if self.proxy:
                            self.witq.query(hab=self.proxy, pre=kever.delpre, anchor=anchor,
                                            **kwa)
                        else:
                            self.witq.query(src=ghab.mhab.pre, pre=kever.delpre, anchor=anchor,
                                            **kwa)

                    logger.info("AID %s...%s: Waiting for delegation approval...", pre[:4], pre[-4:])
                    self.hby.db.gdee.add(keys=(pre,), val=(number, diger))
                else:  # Non-delegation, move on to witnessing
                    if witered:  # We are elected witnesser, send off event to witnesses
                        logger.info(
                            "AID %s...%s: We are the fully signed witnesser %s, sending to witnesses",
                            pre[:4], pre[-4:], number.sn)
                        self.witDoer.msgs.append(dict(pre=pre, sn=number.sn,
                            auths=self._witnessAuths.get((pre, number.sn, diger.qb64))))

                    # Move to escrow waiting for witness receipts
                    logger.info("AID %s...%s: Waiting for fully signed witness receipts for %s",
                                pre[:4], pre[-4:], number.sn)
                    self.hby.db.gpwe.add(keys=(pre,), val=(number, diger))

    def processDelegateEscrow(self):
        """
        Process escrow of delegate group multisig identifiers that are
        waiting for delegator approval of a recent establishment event.

        """
        for (pre,), (number, diger) in self.hby.db.gdee.getTopItemIter():  # group delegatee escrow
            anchor = dict(i=pre, s=number.numh, d=diger.qb64)
            ghab = self.hby.habs[pre]
            kever = ghab.kevers[pre]

            witer = ghab.witnesser(sn=number.sn, dig=diger.qb64)

            if witer:  # We are elected witnesser, We've already done out part in Boatswain, we are done.
                if self.swain.complete(prefixer=kever.prefixer, number=Number(num=kever.sn, code=NumDex.Huge)):
                    self.hby.db.gdee.rem(keys=(pre,))
                    logger.info("AID %s...%s: Delegation approval for %s received.", pre[:4], pre[-4:], pre)

                    self.hby.db.cgms.put(keys=(pre, number.qb64), val=diger)
                    self._clearWitnessAuths(pre, number.sn, diger.qb64)

            else:  # Not witnesser, we need to look for the anchor and then wait for receipts
                if serder := self.hby.db.fetchLastSealingEventByEventSeal(kever.delpre,
                                                                          seal=anchor):
                    sner = Number(num=serder.sn, code=NumDex.Huge)
                    adiger = Diger(qb64b=serder.saidb)
                    self.hby.db.aess.pin(keys=(pre, diger.qb64b),
                                         val=(sner, adiger))  # authorizer event seal (delegator/issuer)
                    self.hby.db.gdee.rem(keys=(pre,))
                    logger.info("AID %s...%s: Delegation approval for %s received.", pre[:4], pre[-4:], pre)

                    # Move to escrow waiting for witness receipts
                    logger.info("AID %s...%s: Waiting for witness receipts for %s", pre[:4], pre[-4:], pre)
                    self.hby.db.gdee.rem(keys=(pre,))
                    self.hby.db.gpwe.add(keys=(pre,), val=(number, diger))

    def processPartialWitnessEscrow(self):
        """
        Process escrow of group multisig events that do not have a full complement of receipts
        from witnesses yet.  When receipting is complete, remove from escrow and cue up a message
        that the event is complete.

        """
        for (pre,), (number, diger) in self.hby.db.gpwe.getTopItemIter():  # group partial witness escrow
            kever = self.hby.kevers[pre]

            # Load all the witness receipts we have so far
            wigers = self.hby.db.wigs.get(keys=(pre, diger.qb64))
            ghab = self.hby.habs[pre]
            witer = ghab.witnesser(sn=number.sn, dig=diger.qb64)
            if len(wigers) == len(kever.wits):  # We have all of them, this event is finished
                if witer and len(kever.wits) > 0:
                    witnessed = False
                    for cue in self.witDoer.cues:
                        if cue["pre"] == ghab.pre and cue["sn"] == number.sn:
                            witnessed = True
                    if not witnessed:
                        continue
                logger.info("AID %s...%s: Witness receipts complete, %s confirmed.", pre[:4], pre[-4:], pre)
                self.hby.db.gpwe.rem(keys=(pre,))
                self.hby.db.cgms.put(keys=(pre, number.qb64), val=diger)
                self._clearWitnessAuths(pre, number.sn, diger.qb64)
            elif not witer:
                self.witDoer.gets.append(dict(pre=pre, sn=number.sn))


class MultisigNotificationHandler:
    """
    Handler for multisig coordination EXN messages

    """

    def __init__(self, resource, mux):
        """ Create an exn handler for multisig messages

        Parameters:
            resource:
            mux:
        """
        self.resource = resource
        self.mux = mux

    def verify(self, serder, attachments=None, nests=None):
        """Validate a multisig EXN before the exchanger saves it.

        A child handler registered with ``Multiplexor.addChildHandler`` for this
        wrapper route and the nested child's route owns verification instead.
        """
        if (delegate := self.mux.childHandlerFor(serder, nests)) is not None:
            return delegate.verify(serder, attachments=attachments, nests=nests)
        try:
            return self.mux.validate(serder=serder, nests=nests) is not None
        except (ValidationError, ValueError, KeyError, TypeError, AttributeError):
            return False

    def handle(self, serder, attachments=None, nests=None):
        """  Do route specific processing of multisig exn messages

        Parameters:
            serder (Serder): Serder of the exn multisig message
            attachments (list): list of tuples of pather, CESR SAD path attachments to the exn event
            nests (list | None): parsed V2 nested substreams for routes that
                use the single-child V2 multisig envelope

        """
        if (delegate := self.mux.childHandlerFor(serder, nests)) is not None:
            return delegate.handle(serder, attachments=attachments, nests=nests)
        logger.info("Notification for %s event SAID=%s", self.resource, serder.said)
        logger.debug("EXN Body=\n%s\n", serder.pretty())
        self.mux.add(serder=serder, nests=nests)


def loadHandlers(exc, mux):
    """ Load handlers for the peer-to-peer distributed group multisig protocol

    Parameters:
        exc (Exchanger): Peer-to-peer message router
        mux (Multiplexor): Multisig communication coordinator

    """
    exc.addHandler(MultisigNotificationHandler(resource="/multisig/icp", mux=mux))
    exc.addHandler(MultisigNotificationHandler(resource="/multisig/rot", mux=mux))
    exc.addHandler(MultisigNotificationHandler(resource="/multisig/ixn", mux=mux))
    exc.addHandler(MultisigNotificationHandler(resource="/multisig/rip", mux=mux))
    exc.addHandler(MultisigNotificationHandler(resource="/multisig/bup", mux=mux))
    exc.addHandler(MultisigNotificationHandler(resource="/multisig/vcp", mux=mux))
    exc.addHandler(MultisigNotificationHandler(resource="/multisig/iss", mux=mux))
    exc.addHandler(MultisigNotificationHandler(resource="/multisig/rev", mux=mux))
    exc.addHandler(MultisigNotificationHandler(resource="/multisig/exn", mux=mux))
    exc.addHandler(MultisigNotificationHandler(resource="/multisig/rpy", mux=mux))
    # Local v2 coordination profile routes; not upstream KERI or #1740 routes.
    exc.addHandler(MultisigNotificationHandler(resource="/multisig/qry", mux=mux))
    exc.addHandler(MultisigNotificationHandler(resource="/multisig/ipex-proof", mux=mux))


def multisigInceptExn(hab, smids, rmids, icp, delegator=None, version=None, gvrsn=None, kind=None):
    """

    Parameters:
        hab (Hab): habitat of local multisig member AID
        smids (list): list of qb64 AIDs of members with signing authority
        rmids (list): list of qb64 AIDs of members with rotation authority
        icp (bytes): serialized inception event with CESR streamed attachments
        delegator (str): qb64 AID of Delegator is group multisig is a delegated AID
        version(Versionage | None): optional explicit wrapper/framing version
        gvrsn(Versionage | None): optional explicit wrapped child attachment genus version
        kind (str | None): optional explicit serialization kind

    Returns:
        tuple: (Serder, bytes): Serder of exn message and CESR attachments

    """
    rmids = rmids if rmids is not None else smids
    serder = SerderKERI(raw=icp)
    data = dict(
        gid=serder.pre,
        smids=smids,
        rmids=rmids,
    )

    embeds = dict(icp=icp)

    if delegator is not None:
        data |= dict(delegator=delegator)

    version = version if version is not None else Version
    kind = kind if kind is not None else Kinds.json
    child = Serder(raw=icp)
    childGvrsn = (gvrsn if gvrsn is not None
                  else child.gvrsn if child.gvrsn else child.pvrsn)

    if version.major == Vrsn_1_0.major:
        if child.gvrsn is None and childGvrsn != child.pvrsn:
            data["cgvrsn"] = [childGvrsn.major, childGvrsn.minor]
        exn, end = specialExchange(sender=hab.pre,
                                   route="/multisig/icp",
                                   modifiers=dict(),
                                   attributes=data,
                                   embeds=embeds,
                                   version=version,
                                   kind=kind)
        ims = hab.endorse(serder=exn, last=False, framed=True, gvrsn=version)
        del ims[:exn.size]
        ims.extend(end)

        return exn, ims

    # Sign the wrapped child by SAID directly in the outer payload
    data = dict(data)

    # Add the child SAID under the route-specific attribute name
    data["icp"] = child.said

    # Parse the child event without processing it to recover body and attachments
    parsed = Parser(version=childGvrsn).parse(ims=bytearray(icp),
                                              framed=True,
                                              processive=False)
    if not parsed:
        raise ValueError(f"Unable to parse multisig payload stream with attachment genus {childGvrsn.major}.{childGvrsn.minor}")
    if len(parsed) != 1:
        raise ValueError("Expected one multisig payload stream")

    # Re-encode the child as one nested V2 substream
    nests = serializeParsedSubstream(parsed[0], gvrsn=childGvrsn)

    # Build the outer body multisig exn
    exn = exchange(sender=hab.pre,
                   route="/multisig/icp",
                   modifiers=dict(),
                   attributes=data,
                   version=version,
                   gvrsn=version,
                   kind=kind)

    # Endorse the outer body exn and attach the one nested child stream
    ims = hab.endorse(serder=exn,
                      last=False,
                      framed=False,
                      gvrsn=version,
                      nests=[nests])

    exn = SerderKERI(raw=ims)

    return exn, bytearray(ims[exn.size:])


def multisigRotateExn(ghab, smids, rmids, rot, version=None, gvrsn=None, kind=None):
    """

    Parameters:
        ghab (GroupHab): habitat of group multisig AID
        smids (list): list of qb64 AIDs of members with signing authority
        rmids (list): list of qb64 AIDs of members with rotation authority
        rot (bytes): serialized rotation event with CESR streamed attachments
        version(Versionage | None): optional explicit wrapper/framing version
        gvrsn(Versionage | None): optional explicit wrapped child attachment genus version
        kind (str | None): optional explicit serialization kind

    Returns:
        tuple: (Serder, bytes): Serder of exn message and CESR attachments

    """
    embeds = dict(
        rot=rot,
    )

    data = dict(gid=ghab.pre,
                smids=smids,
                rmids=rmids)
    version = version if version is not None else Version
    kind = kind if kind is not None else Kinds.json
    child = Serder(raw=rot)
    childGvrsn = (gvrsn if gvrsn is not None
                  else child.gvrsn if child.gvrsn else child.pvrsn)
    if version.major == Vrsn_1_0.major:
        if child.gvrsn is None and childGvrsn != child.pvrsn:
            data["cgvrsn"] = [childGvrsn.major, childGvrsn.minor]
        exn, end = specialExchange(sender=ghab.mhab.pre,
                                   route="/multisig/rot", modifiers=dict(),
                                   attributes=data,
                                   embeds=embeds,
                                   version=version,
                                   kind=kind)
        ims = ghab.mhab.endorse(serder=exn, last=False, framed=True, gvrsn=version)
        atc = bytearray(ims[exn.size:])
        atc.extend(end)

        return exn, atc

    # Sign the wrapped child by SAID directly in the outer payload
    data = dict(data)
    data["rot"] = child.said
    parsed = Parser(version=childGvrsn).parse(ims=bytearray(rot),
                                              framed=True,
                                              processive=False)
    if not parsed:
        raise ValueError(f"Unable to parse multisig payload stream with attachment genus {childGvrsn.major}.{childGvrsn.minor}")
    if len(parsed) != 1:
        raise ValueError("Expected one multisig payload stream")

    # Re-encode the child as one nested V2 substream
    nests = serializeParsedSubstream(parsed[0], gvrsn=childGvrsn)

    # Build the outer multisig exn
    exn = exchange(sender=ghab.mhab.pre,
                   route="/multisig/rot",
                   modifiers=dict(),
                   attributes=data,
                   version=version,
                   gvrsn=version,
                   kind=kind)

    # Endorse the outer exn and attach the one nested child stream
    ims = ghab.mhab.endorse(serder=exn,
                            last=False,
                            framed=False,
                            gvrsn=version,
                            nests=[nests])

    exn = SerderKERI(raw=ims)

    return exn, bytearray(ims[exn.size:])


def multisigInteractExn(ghab, aids, ixn, version=None, gvrsn=None, kind=None):
    """ Create a peer to peer message to propose a multisig group interaction event

    Parameters:
        ghab (GroupHab): group Hab to endorse the message
        aids (list): qb64 identifier prefixes to include in the interaction event
        ixn (bytes): serialized interaction event with CESR streamed attachments
        version(Versionage | None): optional explicit wrapper/framing version
        gvrsn(Versionage | None): optional explicit wrapped child attachment genus version
        kind (str | None): optional explicit serialization kind

    Returns:
        tuple: (Serder, bytes): Serder of exn message and CESR attachments
    """

    embeds = dict(
        ixn=ixn,
    )

    data = dict(gid=ghab.pre,
                smids=aids)

    version = version if version is not None else Version
    kind = kind if kind is not None else Kinds.json
    child = Serder(raw=ixn)
    childGvrsn = (gvrsn if gvrsn is not None
                  else child.gvrsn if child.gvrsn else child.pvrsn)
    if version.major == Vrsn_1_0.major:
        if child.gvrsn is None and childGvrsn != child.pvrsn:
            data["cgvrsn"] = [childGvrsn.major, childGvrsn.minor]
        exn, end = specialExchange(sender=ghab.mhab.pre,
                                   route="/multisig/ixn",
                                   modifiers=dict(),
                                   attributes=data,
                                   embeds=embeds,
                                   version=version,
                                   kind=kind)
        ims = ghab.mhab.endorse(serder=exn, last=False, framed=True, gvrsn=version)
        atc = bytearray(ims[exn.size:])
        atc.extend(end)

        return exn, atc

    # Sign the wrapped child by SAID directly in the outer payload
    data = dict(data)
    data["ixn"] = child.said
    parsed = Parser(version=childGvrsn).parse(ims=bytearray(ixn),
                                              framed=True,
                                              processive=False)
    if not parsed:
        raise ValueError(f"Unable to parse multisig payload stream with attachment genus {childGvrsn.major}.{childGvrsn.minor}")
    if len(parsed) != 1:
        raise ValueError("Expected one multisig payload stream")

    nests = serializeParsedSubstream(parsed[0], gvrsn=childGvrsn)

    exn = exchange(sender=ghab.mhab.pre,
                   route="/multisig/ixn",
                   modifiers=dict(),
                   attributes=data,
                   version=version,
                   gvrsn=version,
                   kind=kind)

    ims = ghab.mhab.endorse(serder=exn,
                            last=False,
                            framed=False,
                            gvrsn=version,
                            nests=[nests])

    exn = SerderKERI(raw=ims)

    return exn, bytearray(ims[exn.size:])


def _validateRegistryAnchor(event, anchor, gid, regid, *, sscs=(), ssts=()):
    """Bind exact v2 ACDC TEL bodies and source coordinates to their group anchor."""
    if (not isinstance(event, SerderACDC) or event.pvrsn != Vrsn_2_0 or not event.verify()
            or anchor.pvrsn != Vrsn_2_0 or not anchor.verify()
            or anchor.pre != gid or anchor.ilk not in (Ilks.ixn, Ilks.rot, Ilks.drt)
            or dict(i=regid, s=event.sad['n'], d=event.said) not in anchor.seals):
        raise ValidationError("registry proposal does not match its controlling group anchor")
    locators = [(gid, number, diger) for number, diger in sscs]
    locators.extend((prefixer.qb64, number, diger) for prefixer, number, diger in ssts)
    if any(controller != gid or number.sn != anchor.sn or diger.qb64 != anchor.said
           for controller, number, diger in locators):
        raise ValidationError("registry source locator does not match the proposed group anchor")


def validateRipProposal(rip, anchor, gid, *, sscs=(), ssts=()):
    """Check a v2 ACDC RIP and the existing full registry event seal before consent."""
    from ..acdc.regeventing import _validateRip

    _validateRegistryAnchor(rip, anchor, gid, rip.said, sscs=sscs, ssts=ssts)
    _validateRip(rip, issuer=gid)


def validateBupProposal(bup, anchor, gid, *, rgy, sscs=(), ssts=()):
    """Require accepted issuer/RIP and exact next TEL linkage, or identical replay.

    This checks public commitments, never deriving state or openings from b.
    Existing accepted events may replay after the head advances; new proposals
    must extend the accepted head. The v2 ACDC Regery alone accepts the TEL.
    """
    from ..acdc.regeventing import _validateRip, _validateUpdate

    if not isinstance(bup, SerderACDC) or bup.ilk != Ilks.bup or rgy is None:
        raise ValidationError("BUP proposal requires a v2 ACDC registry owner and update")
    rip = rgy.store.seqEvent(bup.sad['rd'], 0)
    if rip is None:
        raise ValidationError("BUP proposal requires accepted registry inception evidence")
    _validateRip(rip, issuer=gid)
    event = _validateUpdate(bup, regid=rip.said)
    accepted = rgy.store.seqEvent(rip.said, event.sn)
    if accepted is not None:
        if accepted.raw != bup.raw:
            raise ValidationError("BUP proposal conflicts with the accepted event")
    else:
        head = rgy.store.headEvent(rip.said)
        if head is None or event.sn != Number(numh=head.sad['n']).num + 1:
            raise ValidationError("BUP proposal must be the exact next registry ordinal")
        _validateUpdate(bup, regid=rip.said, prior=head.said)
    _validateRegistryAnchor(bup, anchor, gid, rip.said, sscs=sscs, ssts=ssts)


def sameRegistryProposal(left, right):
    """Match explicit v2 registry consent without treating an anchor bucket as consent."""
    return (left.route in ('/multisig/rip', '/multisig/bup') and left.route == right.route
            and all(left.sad['a'].get(field) == right.sad['a'].get(field)
                    for field in ('gid', 'tel', 'anc')))


def multisigRipExn(ghab, rip, anc, *, usage=None):
    """Propose one exact v2 ACDC RIP stream and its signed group KEL anchor.

    Parameters:
        ghab (GroupHab): Existing group whose local member endorses the proposal.
        rip (bytes): One RIP with its attachments, including any source locator.
        anc (bytes): One exact group interaction/rotation with partial signatures.
        usage (str | None): Optional human-readable purpose displayed by join.

    Returns:
        tuple: Member-endorsed V2 wrapper and detached nested attachments.

    This wrapper signals a proposal; it neither signs the group anchor nor
    establishes local approval. Ordinary group threshold processing owns acceptance.
    """
    return _multisigRegistryExn(ghab, rip, anc, ilk=Ilks.rip, usage=usage)


def multisigBupExn(ghab, bup, anc, *, rgy, usage=None, salts=None):
    """Propose an exact BUP/anchor using the caller's accepted v2 ACDC registry.

    Parameters: ghab is the existing group; bup and anc are exact child streams;
        rgy is its v2 ACDC Regery; usage is an optional human-readable purpose;
        salts is an optional list of qb64 strings carried unchanged and unchecked.
    Returns: member-endorsed wrapper and detached attachments. No root, opening,
        target or state is inferred from the blind commitment or added here.
    """
    return _multisigRegistryExn(ghab, bup, anc, ilk=Ilks.bup, rgy=rgy, usage=usage, salts=salts)


def _multisigRegistryExn(ghab, tel, anc, *, ilk, rgy=None, usage=None, salts=None):
    children = []
    for stream in (tel, anc):
        ims = bytearray(stream)
        child = Parser(version=Vrsn_2_0).parseOneBare(ims=ims, processive=False)
        if ims or child.nests:
            raise ValidationError("registry proposal requires exactly two unnested child events")
        children.append(child)
    if children[0].serder.ilk != ilk:
        raise ValidationError("registry proposal route does not match its TEL event")
    kwa = dict(sscs=children[0].sscs, ssts=children[0].ssts)
    if ilk == Ilks.rip:
        validateRipProposal(children[0].serder, children[1].serder, ghab.pre, **kwa)
    else:
        validateBupProposal(children[0].serder, children[1].serder, ghab.pre, rgy=rgy, **kwa)
    payload = dict(gid=ghab.pre, tel=children[0].serder.said, anc=children[1].serder.said)
    if usage is not None:
        payload['usage'] = usage
    if salts is not None:
        payload['salts'] = salts
    wrapper = exchange(sender=ghab.mhab.pre, route=f'/multisig/{ilk}',
                       attributes=payload, version=Vrsn_2_0, kind=Kinds.json)
    stream = ghab.mhab.endorse(wrapper, last=False, framed=False, gvrsn=Vrsn_2_0,
                              nests=[serializeParsedSubstream(child) for child in children])
    return wrapper, bytearray(stream[wrapper.size:])


def multisigRegistryInceptExn(ghab, usage, vcp, anc, version=None, kind=None):
    """ Create a peer to peer message to propose a credential registry inception from a multisig group identifier

    Either rot or ixn are required but not both

    Parameters:
        ghab (GroupHab): identifier Hab for endorsing the message to send
        usage (str): human readable reason for creating the credential registry
        vcp (bytes): serialized Credentials registry inception event
        anc (bytes): CESR stream of serialized and signed event anchoring registry inception event
        version(Versionage | None): optional explicit outer framing version
        kind (str | None): optional explicit serialization kind

    Returns:
        tuple: (Serder, bytes): Serder of exn message and CESR attachments

    """

    embeds = dict(
        vcp=vcp,
        anc=anc
    )
    gvrsn = version if version is not None else Version
    kind = kind if kind is not None else Kinds.json

    exn, end = specialExchange(sender=ghab.mhab.pre,
                               route="/multisig/vcp",
                               attributes={'gid': ghab.pre, 'usage': usage},
                               embeds=embeds,
                               version=Vrsn_1_0,
                               kind=kind)
    evt = ghab.mhab.endorse(serder=exn, last=False, framed=True, gvrsn=gvrsn)
    atc = bytearray(evt[exn.size:])
    atc.extend(end)

    return exn, atc


def multisigIssueExn(ghab, acdc, iss, anc, version=None, kind=None):
    """ Create a peer to peer message to propose a credential creation from a multisig group identifier

    Either rot or ixn are required but not both

    Parameters:
        ghab (GroupHab): identifier Hab for endorsing the message to send
        acdc (bytes): serialized Credential
        iss (bytes): CESR stream of serialized and TEL issuance event
        anc (bytes): CESR stream of serialized and signed anchoring event anchoring creation
        version(Versionage | None): optional explicit outer framing version
        kind (str | None): optional explicit serialization kind

    Returns:
        tuple: (Serder, bytes): Serder of exn message and CESR attachments

    """

    embeds = dict(
        acdc=acdc,
        iss=iss,
        anc=anc
    )
    gvrsn = version if version is not None else Version
    kind = kind if kind is not None else Kinds.json

    exn, end = specialExchange(sender=ghab.mhab.pre,
                               route="/multisig/iss",
                               attributes={'gid': ghab.pre},
                               embeds=embeds,
                               version=Vrsn_1_0,
                               kind=kind)
    evt = ghab.mhab.endorse(serder=exn, last=False, framed=True, gvrsn=gvrsn)
    atc = bytearray(evt[exn.size:])
    atc.extend(end)

    return exn, atc


def multisigRevokeExn(ghab, said, rev, anc, version=None, kind=None):
    """ Create a peer to peer message to propose a credential revocation from a multisig group identifier

    Either rot or ixn are required but not both

    Parameters:
        ghab (GroupHab): identifier Hab for endorsing the message to send
        said (str): qb64 SAID of credential being revoked
        rev (bytes): CESR stream of serialized and TEL revocation event
        anc (bytes): CESR stream of serialized and signed anchoring event anchoring revocation
        version(Versionage | None): optional explicit outer framing version
        kind (str | None): optional explicit serialization kind

    Returns:
        tuple: (Serder, bytes): Serder of exn message and CESR attachments

    """

    embeds = dict(
        rev=rev,
        anc=anc
    )
    gvrsn = version if version is not None else Version
    kind = kind if kind is not None else Kinds.json

    exn, end = specialExchange(sender=ghab.mhab.pre,
                               route="/multisig/rev",
                               attributes={'gid': ghab.pre, 'said': said},
                               embeds=embeds,
                               version=Vrsn_1_0,
                               kind=kind)
    evt = ghab.mhab.endorse(serder=exn, last=False, framed=True, gvrsn=gvrsn)
    atc = bytearray(evt[exn.size:])
    atc.extend(end)

    return exn, atc


def multisigRpyExn(ghab, rpy, version=None, gvrsn=None, kind=None, *, salts=None):
    """ Create a peer to peer message to propose a credential revocation from a multisig group identifier

    Either rot or ixn are required but not both

    Parameters:
        ghab (GroupHab): identifier Hab for endorsing the message to send
        rpy (bytes): CESR stream of serialized and reply event
        version(Versionage | None): optional explicit wrapper/framing version
        gvrsn(Versionage | None): optional explicit wrapped child attachment genus version
        kind (str | None): optional explicit serialization kind
        salts (list | None): optional qb64 strings carried unchanged and unchecked

    Returns:
        tuple: (Serder, bytes): Serder of exn message and CESR attachments

    """

    embeds = dict(
        rpy=rpy
    )

    data = {'gid': ghab.pre}
    if salts is not None:
        data['salts'] = salts
    version = version if version is not None else Version
    kind = kind if kind is not None else Kinds.json
    child = Serder(raw=rpy)
    childGvrsn = (gvrsn if gvrsn is not None
                  else child.gvrsn if child.gvrsn else child.pvrsn)
    if version.major == Vrsn_1_0.major:
        if child.gvrsn is None and childGvrsn != child.pvrsn:
            data["cgvrsn"] = [childGvrsn.major, childGvrsn.minor]
        exn, end = specialExchange(sender=ghab.mhab.pre,
                                   route="/multisig/rpy",
                                   attributes=data,
                                   embeds=embeds,
                                   version=version,
                                   kind=kind)
        evt = ghab.mhab.endorse(serder=exn, last=False, framed=True, gvrsn=version)
        atc = bytearray(evt[exn.size:])
        atc.extend(end)

        return exn, atc

    data = dict(data)
    data["rpy"] = child.said
    parsed = Parser(version=childGvrsn).parse(ims=bytearray(rpy),
                                              framed=True,
                                              processive=False)
    if not parsed:
        raise ValueError(f"Unable to parse multisig payload stream with attachment genus {childGvrsn.major}.{childGvrsn.minor}")
    if len(parsed) != 1:
        raise ValueError("Expected one multisig payload stream")

    nests = serializeParsedSubstream(parsed[0], gvrsn=childGvrsn)

    exn = exchange(sender=ghab.mhab.pre,
                   route="/multisig/rpy",
                   modifiers=dict(),
                   attributes=data,
                   version=version,
                   gvrsn=version,
                   kind=kind)

    ims = ghab.mhab.endorse(serder=exn,
                            last=False,
                            framed=False,
                            gvrsn=version,
                            nests=[nests])

    exn = SerderKERI(raw=ims)

    return exn, bytearray(ims[exn.size:])


def _multisigV2Exn(ghab, route, field, raw, kind=None):
    """Endorse one v2 coordination wrapper committing to exactly one child stream."""
    ims = bytearray(raw)
    child = Parser(version=Vrsn_2_0).parseOneBare(ims=ims, framed=True, processive=False)
    if ims:
        raise ValidationError(f"{route} requires exactly one framed child")
    serder = child.serder
    wrapper = exchange(sender=ghab.mhab.pre, route=route,
                       attributes={'gid': ghab.pre, field: serder.said},
                       version=Vrsn_2_0, gvrsn=Vrsn_2_0,
                       kind=kind if kind is not None else Kinds.json)
    stream = ghab.mhab.endorse(wrapper, last=False, framed=False, gvrsn=Vrsn_2_0,
                               nests=[serializeParsedSubstream(child)])
    return wrapper, bytearray(stream[wrapper.size:])


def multisigQueryExn(ghab, qry, kind=None):
    """Propose one exact signed v2 query authored by the group to its members.

    Local v2 coordination profile route ``/multisig/qry``: ``a`` is
    ``{gid, qry}`` and the single nested substream is the query stream.

    Parameters:
        ghab (GroupHab): group Hab whose member endorses the wrapper
        qry (bytes): one framed v2 ``qry`` with its attachments
        kind (str | None): wrapper serialization kind

    Returns:
        tuple: (SerderKERI, bytearray) wrapper and its attachments
    """
    child = Parser(version=Vrsn_2_0).parseOneBare(ims=bytearray(qry), framed=True,
                                                  processive=False).serder
    if child.pvrsn != Vrsn_2_0 or child.ilk != Ilks.qry or child.pre != ghab.pre:
        raise ValidationError("multisig query requires a v2 query authored by the group")
    return _multisigV2Exn(ghab, '/multisig/qry', 'qry', qry, kind=kind)


def multisigIpexProofExn(ghab, grant, kind=None):
    """Share one exact accepted v2 IPEX Grant stream, with its proofs, with group members.

    Local v2 coordination profile route ``/multisig/ipex-proof``: ``a`` is
    ``{gid, grant}`` and the single nested substream is the complete Grant
    stream. The Grant is authored by the group or addressed to it.

    Parameters:
        ghab (GroupHab): group Hab whose member endorses the wrapper
        grant (bytes): one framed v2 Grant with its attachments and nests
        kind (str | None): wrapper serialization kind

    Returns:
        tuple: (SerderKERI, bytearray) wrapper and its attachments
    """
    child = Parser(version=Vrsn_2_0).parseOneBare(ims=bytearray(grant), framed=True,
                                                  processive=False).serder
    if (child.pvrsn != Vrsn_2_0 or child.ilk not in (Ilks.xip, Ilks.exn)
            or child.ked.get('r') != '/ipex/grant'
            or ghab.pre not in (child.pre, child.ked.get('ri'))):
        raise ValidationError("multisig IPEX proof requires a v2 Grant for the group")
    return _multisigV2Exn(ghab, '/multisig/ipex-proof', 'grant', grant, kind=kind)


def multisigExn(ghab, exn, version=None, kind=None):
    """Propose the exact signed exchange stream for ordinary group contribution.

    Parameters:
        ghab (GroupHab): identifier Hab for endorsing the message to send
        exn (bytes): CESR stream of serialized exchange message, with signatures
        version (Versionage | None): wrapper version; V2 requires v2 IPEX
        kind (str | None): wrapper serialization kind

    Returns:
        tuple: (Serder, bytes): Serder of exn message and CESR attachments

    """
    embeds = dict(
        exn=exn
    )
    gvrsn = version if version is not None else Version
    kind = kind if kind is not None else Kinds.json

    if gvrsn == Vrsn_2_0:
        ims = bytearray(exn)
        child = Parser(version=gvrsn).parseOneBare(ims=ims, framed=True, processive=False)
        if ims:
            raise ValidationError("multisig exchange requires exactly one framed child")
        serder = child.serder
        if (serder.pvrsn != Vrsn_2_0 or serder.ilk not in (Ilks.xip, Ilks.exn)
                or serder.ked.get('r') not in (f'/ipex/{verb}' for verb in
                                             ('apply', 'offer', 'agree', 'grant', 'admit', 'spurn'))
                or serder.pre != ghab.pre):
            raise ValidationError("multisig exchange requires a v2 IPEX child authored by the group")
        wrapper = exchange(sender=ghab.mhab.pre, route='/multisig/exn',
            attributes=dict(gid=ghab.pre, exn=serder.said), version=gvrsn, gvrsn=gvrsn, kind=kind)
        child = serializeParsedSubstream(child, gvrsn=serder.gvrsn or serder.pvrsn)
        stream = ghab.mhab.endorse(wrapper, last=False, framed=False, gvrsn=gvrsn, nests=[child])
        return wrapper, bytearray(stream[wrapper.size:])

    wexn, end = specialExchange(sender=ghab.mhab.pre,
                                route="/multisig/exn",
                                attributes={'gid': ghab.pre},
                                embeds=embeds,
                                version=Vrsn_1_0,
                                kind=kind)
    evt = ghab.mhab.endorse(serder=wexn, last=False, framed=True, gvrsn=gvrsn)
    atc = bytearray(evt[wexn.size:])
    atc.extend(end)

    return wexn, atc


def getEscrowedEvent(db, pre, sn):
    vals = db.pses.getLast(keys=pre, on=sn)
    dig = vals if vals else None
    if dig is None:
        dig = db.kels.getLast(keys=pre, on=sn)
    dig = dig.encode("utf-8")
    serder = db.evts.get(keys=(pre, dig))
    sigers = db.sigs.get(keys=(pre, dig))
    duple = db.aess.get(keys=(pre, dig))

    seal = None
    if duple is not None:
        number, diger = duple
        seal = SealSource(s=number.snh, d=diger.qb64)

    return messagize(serder, sigers=sigers, bonds=seal, framed=True,
                     gvrsn=Version)


class Multiplexor:
    """ Multiplexor (mux) is responsible for coordinating peer-to-peer messages between group multisig participants

    When new messages arrive the Mux associates the SAID of the wrapped child payload with the exn message SAID
    and sender. This lets the controller of the participant know who has sent matching proposals. If the local
    participant has already approved the wrapped payload, the wrapped child stream is replayed through the local
    parser so signatures can merge.

    Attributes:
        hby (habbing.Habery): database environment for local Habs
        rtr (Router): routes reply 'rpy' messages
        rvy (Revery): factory that processes reply 'rpy' messages
        exc (Exchanger): processor and router for peer-to-peer msgs
        kvy (Kevery): factory for local processing of local event msgs
        psr (Parser):  parses local messages for .kvy .rvy
        notifier (notifying.Notifier): stores notices for human consumption

        Parameters:
            hby (habbing.Habery): database environment for local Habs
            notifier (notifying.Notifier): stores notices for human consumption


    """

    # Single-child v2 wrapper routes and the child ilks each accepts.
    V2Children = {
        "/multisig/icp": (Ilks.icp, Ilks.dip),
        "/multisig/rot": (Ilks.rot,),
        "/multisig/ixn": (Ilks.ixn,),
        "/multisig/rpy": (Ilks.rpy,),
        "/multisig/exn": (Ilks.xip, Ilks.exn),
        # Local v2 coordination profile, not upstream KERI or #1740 routes.
        "/multisig/qry": (Ilks.qry,),
        "/multisig/ipex-proof": (Ilks.xip, Ilks.exn),
    }
    # Payload field carrying the child SAID when it is not the route's last segment.
    V2Fields = {"/multisig/ipex-proof": "grant"}
    # Children whose verification needs caller-owned processors, never this mux's private ones.
    Unreplayed = ("/multisig/qry", "/multisig/ipex-proof")

    def __init__(self, hby, notifier, rgy=None, replay=None):
        """ Create Multiplexor for local database and Habs

        Parameters:
            hby (habbing.Habery): database environment for local Habs
            notifier (notifying.Notifier): stores notices for human consumption
            rgy (acdc.Regery | None): v2 ACDC TEL owner for explicitly approved RIP/BUP replay
            replay (Parser | None): caller-owned live parser for v2 IPEX only,
                composed with this Habery's Kevery/KRAM, Revery and Regery, and
                an Exchanger with v2 IpexHandler routes. Caller owns scheduling
                and escrows; the legacy private processors never accept v2 IPEX.

        """
        self.hby = hby
        self.rtr = Router()
        self.rvy = Revery(db=self.hby.db, rtr=self.rtr)
        self.exc = Exchanger(hby=self.hby, handlers=[])
        self.kvy = Kevery(db=self.hby.db, lax=False, local=False, rvy=self.rvy)
        self.kvy.registerReplyRoutes(router=self.rtr)

        self.notifier = notifier
        self.rgy = rgy
        self.replay = replay
        self.childHandlers = {}

    def addChildHandler(self, route, child, handler):
        """Delegate one wrapper route's v2 children with route ``child`` to ``handler``.

        Lets several owners share one registered ``/multisig/*`` Exchanger route
        without replacing ``Exchanger.routes`` entries. The delegate supplies
        ``verify`` and ``handle`` with the Exchanger handler signature and owns
        all validation, indexing and notification for those children; the
        Multiplexor performs none of them. Registering a key twice is refused.

        Parameters:
            route (str): wrapper route, such as ``/multisig/qry``
            child (str): nested child ``r`` route, such as ``/ipex/dhke``
            handler (object): delegate with ``verify`` and ``handle`` methods
        """
        if (route, child) in self.childHandlers:
            raise ValidationError(f"child handler for {route} {child} already registered")
        self.childHandlers[(route, child)] = handler

    def childHandlerFor(self, serder, nests=None):
        """Return the delegate for this v2 wrapper's single child route, if any."""
        if not self.childHandlers or serder.pvrsn != Vrsn_2_0 or len(nests or []) != 1:
            return None
        nest = nests[0]
        try:
            child = nest["serder"] if isinstance(nest, dict) else nest.serder
            return self.childHandlers.get((serder.ked["r"], child.ked.get("r")))
        except (KeyError, TypeError, AttributeError):
            return None

    def _ipexV2Replay(self, child):
        """Require the v2 IPEX verifier owners before retaining a group proposal."""
        from ..acdc.ipexing import IpexHandler

        parser = self.replay
        handler = (parser.exc.routes.get(child.ked['r'])
                   if parser is not None and parser.exc is not None else None)
        if (not isinstance(handler, IpexHandler) or handler.resource != child.ked['r']
                or handler.hby is not self.hby or parser.version != Vrsn_2_0
                or self.rgy is None or handler.rgy is not self.rgy
                or parser.exc.hby is not self.hby or parser.rgy is not self.rgy
                or self.rgy.hby is not self.hby or parser.rvy is not self.hby.rvy
                or parser.kvy is None or parser.kvy.db is not self.hby.db
                or parser.kvy.rvy is not parser.rvy or parser.kvy.kramer is None
                or parser.kvy.kramer.db is not self.hby.db):
            raise ValidationError("v2 IPEX requires a caller-owned v2 verification parser")
        return parser

    def _replayApproved(self, said):
        """Replays a stored wrapped child event after local approval exists"""

        # Check for nested substreams saved under that EXN SAID
        stored = self.hby.db.enst.get(keys=(said,))
        if stored:
            ims = bytearray()
            for nest in stored:
                ims.extend(bytearray(nest.encode("utf-8") if isinstance(nest, str) else nest))

            wrapper = self.hby.db.exns.get(keys=(said,))
            if wrapper.ked['r'] == '/multisig/exn' and wrapper.pvrsn == Vrsn_2_0:
                child = Parser(version=Vrsn_2_0).parseOneBare(
                    ims=bytearray(ims), framed=True, processive=False)
                self._ipexV2Replay(child.serder).parse(ims=ims, local=True)
                return

            # Replay them through normal local event processing
            parser = Parser(framed=True, kvy=self.kvy, rvy=self.rvy,
                            exc=self.exc, rgy=self.rgy, version=Vrsn_2_0)
            parser.parse(ims=ims, local=True)
            return

        # If no nests, fall back to v1 cloneMessage
        exn, paths = cloneMessage(self.hby, said=said)
        payload = exn.ked["a"]
        for key, val in exn.ked['e'].items():
            if not isinstance(val, dict):
                continue

            cserder = Serder(sad=val)
            ims = bytearray(cserder.raw)
            if key in paths:
                atc = bytearray(paths[key])
                ims.extend(atc)

                # If v1 body had v2 attachments, parse replay with the recorded attachment version
                version = (Versionage(*payload["cgvrsn"])
                           if "cgvrsn" in payload and cserder.gvrsn is None
                           else cserder.gvrsn if cserder.gvrsn else cserder.pvrsn)
            else:
                version = cserder.gvrsn if cserder.gvrsn else cserder.pvrsn

            # Replay the child event locally
            parser = Parser(framed=True, kvy=self.kvy, rvy=self.rvy,
                            exc=self.exc, version=version)
            parser.parse(ims=ims, local=True)

    def validate(self, serder, nests=None):
        """Validate a /multisig exn without mutating local state."""
        ked = serder.ked
        embed = ked.get('e')
        nests = nests if nests is not None else []
        payload = ked['a']
        sender = ked['i']
        route = ked['r']
        ovrsn = serder.pvrsn
        exnSaid = serder.said

        if route in ('/multisig/rip', '/multisig/bup'):
            if ovrsn != Vrsn_2_0 or len(nests) != 2 or not isinstance(payload, dict):
                raise ValidationError("registry proposal requires a V2 wrapper and two children")
            children = [nest if isinstance(nest, dict) else vars(nest) for nest in nests]
            if any(child.get('nests') for child in children):
                raise ValidationError("registry proposal children must not contain nested events")
            tel, anchor = [child['serder'] for child in children]
            if tel.ilk != route.rsplit('/', 1)[-1]:
                raise ValidationError("registry proposal route does not match its TEL event")
            kwa = dict(sscs=children[0].get('sscs', ()), ssts=children[0].get('ssts', ()))
            if tel.ilk == Ilks.rip:
                validateRipProposal(tel, anchor, payload.get('gid'), **kwa)
            else:
                validateBupProposal(tel, anchor, payload.get('gid'), rgy=self.rgy, **kwa)
            if tel.said != payload.get('tel') or anchor.said != payload.get('anc'):
                raise ValidationError("registry proposal child commitments do not match")
            esaid = anchor.said
        elif ovrsn.major == Vrsn_1_0.major:
            if embed is None or "d" not in embed:
                return

            # Preserve the legacy V1 aggregation key for both single- and multi-child wrappers
            esaid = embed["d"]
        else:
            if len(nests) != 1:
                raise ValidationError(f"invalid multisig nested substreams count={len(nests)}, expected 1")

            # Allow only supported routes through v2 path
            if route not in self.V2Children:
                raise ValidationError(f"unsupported V2 multisig route {route}")

            field = self.V2Fields.get(route, route.rsplit("/", 1)[-1])

            # Retrieve the child SAID from the route-specific field in `a`
            signed = payload.get(field) if isinstance(payload, dict) else None
            if signed is None:
                raise ValidationError(f"invalid multisig payload missing signed {field} child SAID for route {route}")

            # Retrieve child event serder directly from nested substream
            nserder = nests[0]["serder"] if isinstance(nests[0], dict) else nests[0].serder

            # Validate child ilks
            if nserder.ilk not in self.V2Children[route]:
                raise ValidationError(f"invalid multisig nested substream ilk {nserder.ilk} for route {route}")

            # Make sure the child event is saidive before validating the signed child SAID
            saids = nserder.Fields[nserder.proto][nserder.pvrsn][nserder.ilk].saids
            if not saids:
                raise ValidationError(f"invalid multisig nested substream ilk {nserder.ilk} is not saidive")
            
            # Validate the nested child digest against the route-specific signed child SAID
            if not nserder.verify() or not nserder.compare(signed):
                raise ValidationError(f"invalid multisig nested substream digest for route {route}")

            if route == '/multisig/exn':
                if nserder.pvrsn != Vrsn_2_0 or nserder.pre != payload.get('gid'):
                    raise ValidationError("v2 IPEX child must be authored by the selected group")
                self._ipexV2Replay(nserder)
            elif route == '/multisig/qry':
                if nserder.pvrsn != Vrsn_2_0 or nserder.pre != payload.get('gid'):
                    raise ValidationError("v2 query child must be authored by the selected group")
            elif route == '/multisig/ipex-proof':
                if (nserder.pvrsn != Vrsn_2_0 or nserder.ked.get('r') != '/ipex/grant'
                        or payload.get('gid') not in (nserder.pre, nserder.ked.get('ri'))):
                    raise ValidationError("v2 IPEX proof child must be a Grant for the selected group")

            # Use the signed child SAID as the V2 proposal identity
            esaid = signed

        # Route specific logic to ensure this is a valid exn for a local participant.
        match route.split("/"):
            case ["", "multisig", "icp"]:
                mids = list(payload["smids"])
                if "rmids" in payload:
                    mids.extend(payload["rmids"])
                member = any([True for mid in mids if mid in self.hby.habs])
                if not member:
                    raise ValueError(f"invalid request to join group, not member in mids={mids}")

            case ["", "multisig", "rot"]:
                gid = payload["gid"]

                # Check if we know this group identifier locally
                if gid not in self.hby.habs:
                    mids = list(payload["smids"])
                    mids.extend(payload["rmids"])
                    member = any([True for mid in mids if mid in self.hby.habs])
                    if not member:
                        raise ValueError(f"invalid request to join group, not member in mids={mids}")

            case ["", "multisig", *_]:
                gid = payload["gid"]
                if gid not in self.hby.habs:
                    raise ValueError(f"invalid request to participate in group, not member of gid={gid}")
                if (route in ('/multisig/rip', '/multisig/bup', '/multisig/qry', '/multisig/ipex-proof') or
                        route == '/multisig/exn' and ovrsn == Vrsn_2_0):
                    if sender not in self.hby.db.signingMembers(pre=gid):
                        raise ValidationError("proposal sender is not a group signing member")

            case _:
                raise ValueError(f"invalid route {route} for multiplexed exn={ked}")

        return esaid, sender, route, exnSaid

    def add(self, serder, nests=None):
        """Process a /multisig exn by associating it with its wrapped event payload.

        Adds the exn message contained in `serder` to the set of messages received
        for a given wrapped event payload. Ensures this is a /multisig message with
        the correct properties and then stores the SAID of the exn message and the
        prefix of the sender associated with the wrapped event payload. Also sends
        the controller of the local participant a notice.

        This method will extract and parse the wrapped events if the local
        participant has already approved them so any additional signatures can be
        processed.

        Parameters:
            serder (SerderKERI): peer-to-peer exn "/multisig" message to coordinate
                from other participants
            nests (list | None): parsed nested substreams for single-child V2
                exchanges

        Returns:

        """
        result = self.validate(serder=serder, nests=nests)
        if result is None:
            return

        esaid, sender, route, exnSaid = result

        # A local v2 proposal is its member's explicit contribution, not a rebuilt child.
        if route == '/multisig/exn' and serder.pvrsn == Vrsn_2_0 and sender in self.hby.habs:
            self._replayApproved(exnSaid)

        # Retrieve all EXN SAIDs for this child event
        digers = list(self.hby.db.meids.get(keys=(esaid,)))

        if route in ('/multisig/rip', '/multisig/bup'):
            # A shared multi-seal anchor is an index, not consent to every TEL
            # wrapper. Keep the index but use only exact authenticated proposals.
            matching, submitters = [], []
            for diger in digers:
                retained = self.hby.db.exns.get(keys=(diger.qb64,))
                if retained is None or not sameRegistryProposal(retained, serder):
                    continue
                try:
                    cloneMessage(self.hby, diger.qb64)
                except ValidationError:
                    continue
                matching.append(diger)
                submitters.append(Prefixer(qb64=retained.pre))
            digers = matching
        else:
            submitters = self.hby.db.maids.get(keys=(esaid,))
        firstSeen = len(digers) == 0
        if sender not in self.hby.habs:  # We are not sending this one, need to parse if already approved

            # Only a locally controlled submitter counts as approval.
            approved = any([True for sub in submitters if sub.qb64 in self.hby.habs])

            if approved and route not in self.Unreplayed:
                self._replayApproved(exnSaid)
            else:
                if firstSeen:
                    self.notifier.add(attrs=dict(r=route, d=exnSaid))
                else:
                    self.notifier.add(attrs=dict(r=route, d=exnSaid, e=esaid))
        elif (route not in self.Unreplayed and not firstSeen
              and any([True for sub in submitters if sub.qb64 not in self.hby.habs])):
            # If a remote copy arrived before we registered our local approval, replay it now.
            for diger in digers:
                self._replayApproved(diger.qb64)

        self.hby.db.meids.add(keys=(esaid,), val=Saider(qb64=exnSaid))
        self.hby.db.maids.add(keys=(esaid,), val=Prefixer(qb64=sender))

    def get(self, esaid):
        digers = self.hby.db.meids.get(keys=(esaid,))

        exns = []
        for diger in digers:
            exn, paths = cloneMessage(hby=self.hby, said=diger.qb64)
            nests = self.hby.db.enst.get(keys=(diger.qb64,))
            exns.append(dict(
                exn=exn.ked,
                paths={k: path.decode("utf-8") for k, path in paths.items()},
                nests=nests if nests else None,
            ))

        return exns
