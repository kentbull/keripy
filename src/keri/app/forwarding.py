# -*- encoding: utf-8 -*-
"""
KERI
keri.app.forwarding module

module for enveloping and forwarding KERI message
"""
import random
import pysodium
from ordered_set import OrderedSet as oset

from hio.base import doing
from hio.help import decking, ogler

from ..kering import (Roles, Vrsn_1_0, Version, Kinds,
                      ConfigurationError, ValidationError)
from .agenting import HTTPStreamMessenger, messengerFrom, streamMessengerFrom
from ..core import (Bexter, Prefixer, Verfer, Texter, Diger,
                    Counter, SerderKERI, Parser, exchange,
                    MtrDex, Codens, NonTransDex)
from ..db import dgKey
from ..peer import specialExchange
from ..peer.exchanging import serializeParsedSubstream
from ..spac import PayloadTyper, PayloadTypes

logger = ogler.getLogger()


class Poster(doing.DoDoer):
    """
    DoDoer that wraps any KERI event (KEL, TEL, Peer to Peer) in a /fwd `exn` envelope and
    delivers them to one of the target receiver's witnesses for store and forward
    to the intended receiver

    Forwarding bodies remain V1; attachment framing follows this poster's version.
    Select send(stream=True) for queued KERI v2 nested forwarding.

    """

    def __init__(self, hby, mbx=None, evts=None, cues=None, version=None, kind=None, **kwa):
        self.hby = hby
        self.mbx = mbx
        self.evts = evts if evts is not None else decking.Deck()
        self.cues = cues if cues is not None else decking.Deck()
        self.version = version if version is not None else getattr(hby, "version", Version)
        self.kind = kind if kind is not None else Kinds.json
        self.deliverTock = 0.0

        doers = [doing.doify(self.deliverDo, tock=self.deliverTock)]
        super(Poster, self).__init__(doers=doers, **kwa)

    def deliverDo(self, tymth=None, tock=0.0, **kwa):
        """
        Returns:
            doifiable Doist compatible generator method that processes
                   a queue of messages and envelopes them in a `fwd` message
                   and sends them to one of the witnesses of the receiver for
                   store and forward.

        Usage:
            add result of doify on this method to doers list
        """

        # enter context
        self.wind(tymth)
        _ = (yield tock)

        while True:
            while self.evts:
                evt = self.evts.popleft()
                src = evt["src"]
                recp = evt["dest"]
                tpc = evt["topic"]
                srdr = evt["serder"]
                atc = evt["attachment"] if "attachment" in evt else None

                # Get the hab of the sender
                if "hab" in evt:
                    hab = evt["hab"]
                else:
                    hab = self.hby.habs[src]

                if evt.get('stream'):
                    # Keep queueing distinct from transport; CESR v2 nested payloads
                    # require StreamPoster's V2 forwarding envelope.
                    poster = StreamPoster(hby=self.hby, hab=hab, recp=recp, topic=tpc,
                                          version=self.version, kind=self.kind)
                    poster.send(srdr, attachment=atc, gvrsn=evt.get('gvrsn', self.version))
                    children = poster.deliver()
                    if not children:
                        raise ConfigurationError('no finite v2 member transport was available')
                    transport = doing.DoDoer(doers=children)
                    self.extend([transport])
                    try:
                        while not transport.done:
                            yield tock
                        for child in children:
                            if isinstance(child, HTTPStreamMessenger) and child.failed:
                                raise ConfigurationError(f'HTTP submission failed: {child.error}')
                    finally:
                        self.remove([transport])
                    self.cues.append(dict(dest=recp, topic=tpc, said=srdr.said))
                    yield tock
                    continue

                ends = hab.endsFor(recp)
                try:
                    # If there is a controller, agent or mailbox in ends, send to all
                    if {Roles.controller, Roles.agent, Roles.mailbox} & set(ends):
                        for role in (Roles.controller, Roles.agent, Roles.mailbox):
                            if role in ends:
                                if role == Roles.mailbox:
                                    yield from self.forward(hab,
                                                            ends[role],
                                                            recp=recp,
                                                            serder=srdr,
                                                            atc=atc,
                                                            topic=tpc,
                                                            gvrsn=evt.get('gvrsn'),
                                                            tock=tock)
                                else:
                                    yield from self.sendDirect(hab, ends[role], serder=srdr,
                                                               atc=atc, tock=tock)

                    # otherwise send to one witness
                    elif Roles.witness in ends:
                        yield from self.forwardToWitness(hab,
                                                         ends[Roles.witness],
                                                         recp=recp,
                                                         serder=srdr,
                                                         atc=atc,
                                                         topic=tpc,
                                                         gvrsn=evt.get('gvrsn'),
                                                         tock=tock)
                    else:
                        logger.info(f"No end roles for {recp} to send evt={srdr.said}")
                        continue
                except ConfigurationError as e:
                    logger.error(f"Error sending to {recp} with ends={ends}.  Err={e}")
                    continue
                # Get the kever of the receiver and choose a witness

                self.cues.append(dict(dest=recp, topic=tpc, said=srdr.said))

                yield tock

            yield tock

    def send(self, dest, topic, serder, src=None, hab=None, attachment=None, *, stream=False,
             gvrsn=None):
        """
        Utility function to queue a msg on the Poster's buffer for
        enveloping and forwarding to a witness

        Parameters:
            src (str): qb64 identifier prefix of sender
            hab (Hab): Sender identifier habitat
            dest (str): identifier prefix qb64 of the intended receiver
            topic (str): topic of message
            serder (Serder): KERI event message to envelope and forward
            attachment (bytes): attachment bytes
            stream (bool): explicitly use finite stream forwarding after dequeueing
            gvrsn (Versionage | None): attachment genus of ``attachment``. A V2
                poster re-serializes the message from this genus when it nests it
                in a V2 ``/fwd``. None means this poster's version, the stream
                genus; pass ``Vrsn_1_0`` for a V1-genus group proposal wrapper.

        """
        src = src if src is not None else hab.pre

        evt = dict(src=src, dest=dest, topic=topic, serder=serder)
        if stream:
            evt['stream'] = True
        if gvrsn is not None:
            evt['gvrsn'] = gvrsn
        if attachment is not None:
            evt["attachment"] = attachment
        if hab is not None:
            evt["hab"] = hab

        self.evts.append(evt)

    def sent(self, said):
        """ Check if message with given SAID was sent

        Parameters:
            said (str): qb64 SAID of message to check for

        Returns:
            bool: True if the message SAID has been sent
        """

        for cue in self.cues:
            if cue["said"] == said:
                return True

        return False

    def sendEventToDelegator(self, sender, hab, fn=0, tock=None):
        """ Returns generator for sending event and waiting until send is complete """
        tock = self.deliverTock if tock is None else tock
        # Send KEL event for processing
        icp = self.hby.db.cloneEvtMsg(pre=hab.pre, fn=fn, dig=hab.kever.serder.saidb,
                                      version=hab.kever.serder.pvrsn)
        ser = SerderKERI(raw=icp)
        del icp[:ser.size]

        self.send(src=sender.pre, dest=hab.kever.delpre, topic="delegate", serder=ser, attachment=icp,
                  stream=self.version.major >= 2)
        while True:
            if self.cues:
                cue = self.cues.popleft()
                if cue["said"] == ser.said:
                    break
                else:
                    self.cues.append(cue)
            yield tock

    @staticmethod
    def _settle(witer, tock):
        """Wait until witer has sent its messages. Raises ConfigurationError, which
        deliverDo logs without a completion cue, when its transport failed first."""
        while not witer.idle:
            if witer.failed:
                raise ConfigurationError(f"delivery to {witer.wit} failed: {witer.error}") from witer.error
            yield tock

    def sendDirect(self, hab, ends, serder, atc, tock=None):
        tock = self.deliverTock if tock is None else tock
        for ctrl, locs in ends.items():
            witer = messengerFrom(hab=hab, pre=ctrl, urls=locs)

            msg = bytearray(serder.raw)
            if atc is not None:
                msg.extend(atc)

            witer.msgs.append(bytearray(msg))  # make a copy
            self.extend([witer])

            try:
                yield from self._settle(witer, tock)
            finally:
                self.remove([witer])

    def forward(self, hab, ends, recp, serder, atc, topic, gvrsn=None, tock=None):
        tock = self.deliverTock if tock is None else tock
        # If we are one of the mailboxes, just store locally in mailbox
        owits = oset(ends.keys())
        if self.mbx and owits.intersection(hab.prefixes):
            msg = bytearray(serder.raw)
            if atc is not None:
                msg.extend(atc)
            self.mbx.storeMsg(topic=f"{recp}/{topic}".encode("utf-8"), msg=msg)
            return

        # Its not us, randomly select a mailbox and forward it on
        mbx, mailbox = random.choice(list(ends.items()))
        msg = bytearray()
        msg.extend(introduce(hab, mbx, gvrsn=self.version))
        # create the forward message with payload embedded at `a` field

        fwd, atc = forwardEnvelope(hab, recp=recp, topic=topic, serder=serder, atc=atc,
                                   version=self.version, kind=self.kind,
                                   gvrsn=gvrsn if gvrsn is not None else self.version)
        ims = bytearray(fwd.raw)

        # Transpose the signatures to point to the new location
        witer = messengerFrom(hab=hab, pre=mbx, urls=mailbox)
        msg.extend(ims)
        msg.extend(atc)

        witer.msgs.append(bytearray(msg))  # make a copy
        self.extend([witer])

        try:
            yield from self._settle(witer, tock)
        finally:
            self.remove([witer])

    def forwardToWitness(self, hab, ends, recp, serder, atc, topic, gvrsn=None, tock=None):
        tock = self.deliverTock if tock is None else tock
        # If we are one of the mailboxes, just store locally in mailbox
        owits = oset(ends.keys())
        if self.mbx and owits.intersection(hab.prefixes):
            msg = bytearray(serder.raw)
            if atc is not None:
                msg.extend(atc)
            self.mbx.storeMsg(topic=f"{recp}/{topic}".encode("utf-8"), msg=msg)
            return

        # Its not us, randomly select a mailbox and forward it on
        mbx, mailbox = random.choice(list(ends.items()))
        msg = bytearray()
        msg.extend(introduce(hab, mbx, gvrsn=self.version))
        # create the forward message with payload embedded at `a` field

        fwd, atc = forwardEnvelope(hab, recp=recp, topic=topic, serder=serder, atc=atc,
                                   version=self.version, kind=self.kind,
                                   gvrsn=gvrsn if gvrsn is not None else self.version)
        ims = bytearray(fwd.raw)

        # Transpose the signatures to point to the new location
        witer = messengerFrom(hab=hab, pre=mbx, urls=mailbox)
        msg.extend(ims)
        msg.extend(atc)

        witer.msgs.append(bytearray(msg))  # make a copy
        self.extend([witer])

        try:
            yield from self._settle(witer, tock)
        finally:
            self.remove([witer])


class StreamPoster:
    """
    DoDoer that wraps any KERI event (KEL, TEL, Peer to Peer) in a /fwd `exn` envelope and
    delivers them to one of the target receiver's witnesses for store and forward
    to the intended receiver

    """

    def __init__(self, hby, recp, src=None, hab=None, mbx=None, topic=None, headers=None,
                 essr=False, version=None, kind=None, **kwa):
        self.hby = hby
        self.hab = hab
        self.recp = recp
        self.src = src
        self.messagers = []
        self.mbx = mbx
        self.topic = topic
        self.headers = headers
        self.essr = essr
        self.version = version if version is not None else getattr(hby, "version", Version)
        self.kind = kind if kind is not None else Kinds.json
        self.evts = decking.Deck()

    def deliver(self):
        """
        Returns:
            doifiable Doist compatible generator method that processes
                   a queue of messages and envelopes them in a `fwd` message
                   and sends them to one of the witnesses of the receiver for
                   store and forward.

        Usage:
            add result of doify on this method to doers list
        """
        doers = []
        while self.evts:
            doers += self._chunk()

        return doers

    def _chunk(self):
        msg = bytearray()

        if self.essr:
            msg.extend(PayloadTyper(type=PayloadTypes.SCS).qb64b)
            msg.extend(self.hab.kever.prefixer.qb64b)

            # bext field can be randomized to reduce correlation based on packet size, empty for now
            msg.extend(Bexter(bext="").qb64b)

        while self.evts:
            evt = self.evts.popleft()

            serder = evt["serder"]
            atc = evt["attachment"] if "attachment" in evt else b''

            if self.essr and len(msg) + len(serder.raw) + len(atc) > 16384:
                self.evts.appendleft(evt)
                break

            msg.extend(serder.raw)
            msg.extend(atc)

        if len(msg) == 0:
            return []

        ends = self.hab.endsFor(self.recp)
        try:
            # If there is a controller or agent in ends, send to all
            if {Roles.controller, Roles.agent, Roles.mailbox} & set(ends):
                for role in (Roles.controller, Roles.agent, Roles.mailbox):
                    if role in ends:
                        if role == Roles.mailbox:
                            return self.forward(self.hab, ends[role], msg=msg, topic=self.topic)
                        else:
                            return self.sendDirect(self.hab, ends[role], msg=msg)
            # otherwise send to one witness
            elif Roles.witness in ends:
                return self.forward(self.hab, ends[Roles.witness], msg=msg, topic=self.topic)

            else:
                logger.info(f"No end roles for {self.recp} to send evt={self.recp}")
                return []

        except ConfigurationError as e:
            logger.error(f"Error sending to {self.recp} with ends={ends}.  Err={e}")
            return []

    def send(self, serder, attachment=None, *, gvrsn=None):
        """
        Utility function to queue a msg on the Poster's buffer for
        enveloping and forwarding to a witness

        Parameters:
            serder (Serder) KERI event message to envelope and forward:
            attachment (bytes): attachment bytes
            gvrsn (Versionage | None): input attachment genus version when forwarding.
                Defaults to this poster's version. The outgoing envelope keeps
                this poster's version even when the input uses another version.

        """
        ends = self.hab.endsFor(self.recp)
        try:
            # If there is a controller, agent or mailbox in ends, send to all
            if {Roles.controller, Roles.agent, Roles.mailbox} & set(ends):
                for role in (Roles.controller, Roles.agent, Roles.mailbox):
                    if role in ends:
                        if role == Roles.mailbox:
                            serder, attachment = self.createForward(self.hab, serder=serder, ends=ends,
                                                                    atc=attachment, topic=self.topic,
                                                                    gvrsn=gvrsn)

            # otherwise send to one witness
            elif Roles.witness in ends:
                serder, attachment = self.createForward(self.hab, ends=ends, serder=serder,
                                                        atc=attachment, topic=self.topic,
                                                        gvrsn=gvrsn)
            else:
                logger.info(f"No end roles for {self.recp} to send evt={self.recp}")
                raise ValidationError(f"No end roles for {self.recp} to send evt={self.recp}")
        except ConfigurationError as e:
            logger.error(f"Error sending to {self.recp} with ends={ends}.  Err={e}")
            raise ValidationError(f"Error sending to {self.recp} with ends={ends}.  Err={e}")

        evt = dict(serder=serder)
        if attachment is not None:
            evt["attachment"] = attachment

        self.evts.append(evt)

    def sendDirect(self, hab, ends, msg):
        for ctrl, locs in ends.items():
            ims = self._essrWrapper(hab, msg, ctrl) if self.essr else msg
            self.messagers.append(streamMessengerFrom(hab=hab, pre=ctrl, urls=locs, msg=ims,
                                                               headers=self.headers))

        return self.messagers

    def _essrWrapper(self, hab, msg, ctrl):
        prefixer = Prefixer(qb64=ctrl)
        if prefixer.code in NonTransDex:  # e.g. witness mbx
            verfer = Verfer(qb64=ctrl)
        else:
            rkever = self.hby.kevers[ctrl]
            verfer = rkever.verfers[0]

        pubkey = pysodium.crypto_sign_pk_to_box_pk(verfer.raw)
        raw = pysodium.crypto_box_seal(bytes(msg), pubkey)

        texter = Texter(raw=raw)
        diger = Diger(ser=raw, code=MtrDex.Blake3_256)
        essr, _ = specialExchange(sender=hab.pre,
                                  route='/essr/req',
                                  modifiers=dict(src=hab.pre, dest=ctrl),
                                  diger=diger,
                                  version=Vrsn_1_0, kind=self.kind)
        ims = hab.endorse(serder=essr, framed=True, gvrsn=self.version)
        ims.extend(Counter(Codens.ESSRPayloadGroup,
                           count=1 if self.version.major < 2 else len(texter.qb64b) // 4,
                           gvrsn=self.version).qb64b)
        ims.extend(texter.qb64b)
        return ims

    def createForward(self, hab, ends, serder, atc, topic, *, gvrsn=None):
        """Wrap a child with input attachment genus gvrsn in this poster's version."""
        # If we are one of the mailboxes, just store locally in mailbox
        owits = oset(ends.keys())
        if self.mbx and owits.intersection(hab.prefixes):
            msg = bytearray(serder.raw)
            if atc is not None:
                msg.extend(atc)
            self.mbx.storeMsg(topic=f"{self.recp}/{topic}".encode("utf-8"), msg=msg)
            return None, None

        # Its not us, randomly select a mailbox and forward it on
        fwd, atc = forwardEnvelope(hab, recp=self.recp, topic=topic, serder=serder, atc=atc,
                                   version=self.version, kind=self.kind,
                                   gvrsn=gvrsn if gvrsn is not None else self.version)
        return fwd, atc

    def forward(self, hab, ends, msg, topic):
        # If we are one of the mailboxes, just store locally in mailbox
        owits = oset(ends.keys())
        if self.mbx and owits.intersection(hab.prefixes):
            # Remove again if ESSR mode
            if self.essr:
                _tag = self.hby.psr.extract(msg, PayloadTyper)
                _pre = self.hby.psr.extract(msg, Prefixer)
                _pad = self.hby.psr.extract(msg, Bexter)
            self.mbx.storeMsg(topic=f"{self.recp}/{topic}".encode("utf-8"), msg=msg)
            return []

        # Its not us, randomly select a mailbox and forward it on
        mbx, mailbox = random.choice(list(ends.items()))

        if self.essr:
            msg = self._essrWrapper(hab, msg, mbx)

        ims = bytearray()
        ims.extend(introduce(hab, mbx, gvrsn=self.version))
        ims.extend(msg)

        self.messagers.append(streamMessengerFrom(hab=hab, pre=mbx, urls=mailbox, msg=bytes(ims)))
        return self.messagers


class ForwardHandler:
    """Store forwarded messages in the recipient's mailbox.

    The signed ``q.pre`` and ``q.topic`` fields select the mailbox resource.
    A V2 envelope binds one nested message to its body digest in ``a.evt``. The
    recipient verifies that message after it retrieves the mailbox stream.
    """

    resource = "/fwd"

    def __init__(self, hby, mbx):
        """

        Parameters:
            hby (Habery): database environment
            mbx (Mailboxer): message storage for store and forward

        """
        self.hby = hby
        self.mbx = mbx

    def verify(self, serder, attachments=None, nests=None):
        """Check that the V2 payload matches the signed child reference."""
        if serder.pvrsn.major < 2:
            return True
        if not nests or len(nests) != 1:
            return False
        signed = serder.ked["a"].get("evt")
        if signed is None:
            return False
        child = nests[0]["serder"] if isinstance(nests[0], dict) else nests[0].serder
        return child.verify() and Diger(qb64=signed).verify(ser=child.raw)

    def handle(self, serder, attachments=None, nests=None):
        """Store the carried message after envelope verification.

        Parameters:
            serder (Serder): Forwarding exchange message.
            attachments (list): Pathed attachments for an embedded V1 body.
            nests (list): Parsed child substream for a V2 body.

        """

        modifiers = serder.ked['q'] if 'q' in serder.ked else {}

        receiver = modifiers["pre"]
        topic = modifiers["topic"]
        resource = f"{receiver}/{topic}"

        if serder.pvrsn.major >= 2:
            self.mbx.storeMsg(topic=resource, msg=serializeParsedSubstream(nests[0]))
            return

        embeds = serder.ked['e']
        pevt = bytearray()
        for pather, atc in attachments:
            ked = pather.resolve(embeds)
            serder = SerderKERI(sad=ked, verify=False)
            pevt.extend(serder.raw)
            pevt.extend(atc)

        if not pevt:
            print("error with message, nothing to forward", serder.ked)
            return

        self.mbx.storeMsg(topic=resource, msg=pevt)


def forwardEnvelope(hab, *, recp, topic, serder, atc, version, kind, gvrsn):
    """Build a signed ``/fwd`` envelope for one message and return (fwd, attachments).

    A V2 poster's stream is V2 after its introduction, so it nests the message,
    re-serialized from its ``gvrsn`` attachments, in a V2 envelope that binds the
    body digest in ``a.evt``; the mailbox stores the nested message as V2. Only a
    V1 poster keeps the V1 ``e.evt`` embed, whose pathed couples a V2 stream
    cannot carry.
    """
    evt = bytearray(serder.raw)
    if atc is not None:
        evt.extend(atc)
    if version.major >= 2:
        parsed = Parser(version=gvrsn).parse(ims=evt, framed=True, processive=False)
        if not parsed or len(parsed) != 1:
            raise ValueError("Expected one forwarding payload stream")
        nest = serializeParsedSubstream(parsed[0], gvrsn=version)
        # Bind the body bytes: a receipt's d identifies the receipted event.
        fwd = exchange(sender=hab.pre,
                       route='/fwd',
                       modifiers=dict(pre=recp, topic=topic),
                       attributes=dict(evt=Diger(ser=serder.raw).qb64),
                       version=version, gvrsn=version,
                       kind=kind)
        ims = hab.endorse(serder=fwd, last=False, framed=False,
                          gvrsn=version, nests=[nest])
        return fwd, ims[fwd.size:]

    fwd, end = specialExchange(sender=hab.pre,
                               route='/fwd',
                               modifiers=dict(pre=recp, topic=topic),
                               attributes={},
                               embeds=dict(evt=evt),
                               version=Vrsn_1_0, kind=kind)
    ims = hab.endorse(serder=fwd, last=False, framed=True, gvrsn=version)
    return fwd, ims[fwd.size:] + end


def introduce(hab, wit, gvrsn=None):
    """ Clone and return hab KEL if lastest event has not been receipted by wit

    Check to see if the target witness has already provided a receipt for the latest event
    for the identifier of hab, clone the KEL and return it as a bytearray so it can be sent to
    the target.

    Parameters:
        hab (Hab): local environment for the identifier to propagate
        wit (str): qb64 identifier prefix of the receiver of KEL if not already receipted
        gvrsn (Versionage or None): CESR genus version for intro stream attachments.
            None means use each clone/reply helper's library default (``Version``).
            Callers talking to a peer that requires a different genus should pass
            their configured Habery/Poster version (e.g. ``Vrsn_1_0``).

    Returns:
        bytearray: cloned KEL of hab

    """
    msgs = bytearray()
    if wit in hab.kever.wits:
        return msgs

    iserder = hab.kever.serder
    witPrefixer = Prefixer(qb64=wit)
    dgkey = dgKey(hab.pre, iserder.said)
    #decide if need to send our inception before sending receipt
    # to remote pre of receipted event so it can process our key state
    # to verify local signatures on our receipt. Need to send
    # our inception if we do not have a receipt from receiver of
    # our inception so we believe other pre cannot verify signs.
    found = False
    if witPrefixer.transferable:  # find if have rct from other pre for own icp
        #for sprefixer, snum, sdiger, siger in hab.db.vrcs.getIter(dgkey):
            ## Receipt is from this hab if the prefix matches
            #if sprefixer.qb64 == hab.pre:
                #found = True  # yes so don't pre-send own inception

        # alt find in vrcsNew as preliminary to replace
        topkeys = (hab.pre, iserder.said)
        for keys, siger in hab.db.vrcs.getTopItemIter(keys=topkeys):
            epre, edig, rpre, rsnh, rdig = keys  # expand keys tuple
            if rpre == wit:
                found = True  # yes so don't pre-send own inception
                break

    else:  # find if already rcts of own icp
        for prefixer, cigar in hab.db.rcts.getIter(dgkey):
            if prefixer.qb64 == wit:
                found = True  # yes so don't pre-send own inception
                break

    if not found:  # no receipt from remote so pre-send own inception
        # no vrcs or rct of own icp from remote so send own inception.
        # Attachment genus follows caller config when provided; otherwise each
        # helper uses its library default.
        kwa = dict(gvrsn=gvrsn) if gvrsn is not None else {}
        for msg in hab.db.clonePreIter(pre=hab.pre, **kwa):
            msgs.extend(msg)
        for msg in hab.db.cloneDelegation(hab.kever, **kwa):
            msgs.extend(msg)
        msgs.extend(hab.replyEndRole(cid=hab.pre, **kwa))
    return msgs
