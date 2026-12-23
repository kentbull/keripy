"""Derivation and the live operation of the local IPEX DHKE profile.

A registry root comes from one X25519 agreement under a salt suite. ``S0`` is
what upstream KERIpy's ``/ipex/dhke`` example derives. ``S1`` is the HKDF profile
of this fork and keri-ts. Neither is a KERI standard, and no message names one:
an issuer derives under the suite it is set to, and an issuee tries each until
the issuer's anchored update opens. The caller must authenticate the live Grant,
participants and fresh registry scope before using these primitives.
"""

import hashlib
import struct
from collections import deque
from datetime import timedelta

import pysodium
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from ..core import Diger, Kramer, Matter, MtrDex, Prefixer, Saider, Salter, SerderKERI
from ..core.kraming import fetchCacheType
from ..help import helping, ogler
from ..kering import AuthError, Ilks, KeriError, Kinds, ValidationError, Vrsn_2_0
from ..recording import HeldQueryRecord
from .agreeing import canonical, peerKey

logger = ogler.getLogger()


# The suites an issuee tries, in this order.
TriedSuites = ("S0", "S1")
# The suite an issuer derives under when its host names none.
DefaultIssuerSuite = "S1"
# The codes of a peer's public key that each suite takes. S1 takes X25519 keys
# only, because the key's text is an input of its derivation.
KeyCodes = dict(S0=(MtrDex.X25519, MtrDex.Ed25519, MtrDex.Ed25519N),
                S1=(MtrDex.X25519,))

# The label of S1, also an input of its derivation.
Domain = b"KERI/ipex/dhke/X25519-HKDF-SHA256-Salt128/v1"

# Seconds from sending a query to its first copy; each later gap is twice the last.
FirstResendGap = 1
# Longest gap in seconds between two copies. A default, still under review.
MaxResendGap = 3600
# Seconds until a peer's key events are asked for again; each later wait is twice the last.
FirstAskGap = 8
MaxAskGap = 60
# Different queries that may replace the first one of a transaction.
MaxQueryReplacements = 3
# Queries by unseen sender keys held for one round. The first ones stay, because
# any of them can be forged and so none may remove another.
MaxUnreadQueries = 4
# Bytes of one such query with its signatures: room for a large group's threshold.
MaxUnreadQuerySize = 65536


def takesKeys(suite, publics):
    """Report whether a salt suite derives from every public key in ``publics``."""
    return all(peerKey(public).code in KeyCodes[suite] for public in publics)


def generateKeyPair():
    """Return (private bytes, public qb64) for one fresh registry operation."""
    private = pysodium.randombytes(32)
    public = pysodium.crypto_scalarmult_curve25519_base(private)
    return private, Matter(raw=public, code=MtrDex.X25519).qb64


def deriveRoot(private, *, suite, role, x, grant, registry, issuer, issuee,
               issuer_pk, issuee_pk):
    """Derive the Salt128 that both parties share for one registry.

    ``suite`` is ``S0`` or ``S1``. ``role`` is the local party, either ``issuer``
    or ``issuee``. The advertised key for that role must be the X25519 key of the
    supplied 32-byte ephemeral private key. S1 binds the salt to the exact Grant,
    registry, parties and keys; S0 does not, so a key pair must be fresh for each
    registry of each round. XIP identity ``x`` may differ from ``grant`` for
    Apply/Offer-first flows. Returns a Salter. Malformed input, mismatched local
    keys and peer keys that the suite does not take raise ValueError.
    """
    if suite not in KeyCodes:
        raise ValueError("salt suite must be S0 or S1")
    if role not in ("issuer", "issuee"):
        raise ValueError("role must be issuer or issuee")
    if not isinstance(private, (bytes, bytearray, memoryview)) or len(private) != 32:
        raise ValueError("expected a 32-byte ephemeral private key")
    private = bytes(private)
    for value in (x, grant, registry):
        canonical(value, Saider)
    for value in (issuer, issuee):
        canonical(value, Prefixer)
    issuerKey, issueeKey = peerKey(issuer_pk), peerKey(issuee_pk)
    own, peer = (issuerKey, issueeKey) if role == "issuer" else (issueeKey, issuerKey)
    isOwn = own.code == MtrDex.X25519 and own.raw == pysodium.crypto_scalarmult_curve25519_base(private)
    if not isOwn:
        raise ValueError("local ephemeral private and public keys do not match")
    if peer.code not in KeyCodes[suite]:
        raise ValueError(f"salt suite {suite} takes no public key of code {peer.code}")
    if suite == "S0":
        raw = pysodium.crypto_box_beforenm(peer.raw, private)[:16]
    else:
        raw = _saltS1(private, peer.raw, (x, grant, registry, issuer, issuee, issuer_pk, issuee_pk))
    return Salter(raw=raw, code=MtrDex.Salt_128)


def _saltS1(private, peer, transcript):
    """Return the 16 bytes that S1 derives with HKDF-SHA256 from one agreement.

    Its info is the label and then each transcript field, every part behind its
    4-byte length.
    """
    shared = pysodium.crypto_scalarmult_curve25519(private, peer)
    parts = [Domain, *(value.encode("ascii") for value in transcript)]
    info = b"".join(struct.pack(">I", len(part)) + part for part in parts)
    return HKDF(algorithm=hashes.SHA256(), length=16,
                salt=hashlib.sha256(Domain).digest(), info=info).derive(shared)


class Dhke:
    """DH for explicitly approved pending Grants, with one custodian per party.

    The caller injects this instance as Kevery.qvy and registers it at
    /ipex/dhke on Revery's existing router with ``attachments=True``.
    ``cues`` carries immutable signed bytes as
    {kin: 'query'|'reply'|'sign'|'kel'|'logs', dest: aid, msg: bytes}; 'sign'
    asks local members to review a proposal, 'kel' is our own KEL, which the
    peer needs before the message cued after it, and 'logs' asks the peer for
    key events that we need to read its query. A group custodian's retention also
    cues {kin: 'replicate', gid: aid, registries: [said]} so the application
    sends each root to every other current member (salting.RegistryRoot).
    The application owns delivery.
    JSON bodies preserve registry-keyed maps (native strict map labels cannot
    encode every registry ID). Attachments use the normal V2 CESR framing.
    A new instance authorizes nothing until ``approve`` is called again. Three
    things outlive the process: a peer's query that waits for our consent
    (``Baser.dhqs``), which Grant has the round of an exchange together with the
    one query or reply this side made (``Baser.dhrd``), and an individual's
    private keys, encrypted in the Keeper. An individual goes on after a restart
    with the same message, and signs its body again if it rotated meanwhile. Every other unfinished operation is process-local.

    A local group explicitly names its already elected coordinator event and
    custodian. Only that member generates/derives keys; other members contribute
    ordinary signatures to its exact proposal. Own complete queries/replies
    return through the same Parser/KRAM/Revery threshold owners before a query
    becomes outstanding or a reply permits Keeper retention. No signature pool
    or recovery state belongs to this operation.

    ``issuerSuite`` names the salt suite under which ``hab`` derives as an
    issuer. As an issuee it derives under every suite, and ``finish`` keeps the
    roots that open the issuer's update.
    """
    Route = "/ipex/dhke"

    def __init__(self, hab, exc, *, issuerSuite=DefaultIssuerSuite):
        from ..app.habbing import GroupHab, Hab
        if (not isinstance(hab, (Hab, GroupHab)) or hab.db is not exc.hby.db
                or isinstance(hab, GroupHab) and not isinstance(hab.mhab, Hab)):
            raise ValueError("DH requires a local signing habitat and its Exchanger")
        if issuerSuite not in KeyCodes:
            raise ValueError("the issuer's salt suite must be S0 or S1")
        self.hab, self.exc, self.issuerSuite = hab, exc, issuerSuite
        self.group = isinstance(hab, GroupHab)
        self.cues = deque()
        self._operations = {}

    def _unlocked(self):
        mgr = self.hab.mgr
        if not (mgr.aeid and mgr.encrypter and mgr.decrypter):
            raise AuthError("DH requires an encrypted, unlocked Keeper")

    def approve(self, grant, *, coordinator=None, custodian=None):
        """Select a pending Grant; group consent names its own (sn, SAID) and member.

        This local profile freezes the existing witnesser selection at approval.
        The issuee may choose its own accepted KEL event without a preceding
        Apply. Neither opposite-party signatures nor later signatures reelect it.
        """
        self._unlocked()
        for existing in self._operations.values():
            if existing["grant"] == grant:
                if ((coordinator is not None and coordinator != existing['coordinator'])
                        or (custodian is not None and custodian != existing['custodian'])):
                    raise ValidationError("DH coordinator and custodian are already frozen")
                self._live(existing)
                return existing["x"]
        message = self.exc.hby.db.epse.get((grant,))
        if message is None:
            raise ValidationError("DH requires a pending Grant")
        issuer, issuee = message.pre, message.ked.get("ri")
        if self.hab.pre not in (issuer, issuee) or issuer == issuee:
            raise ValidationError("local habitat is not a DH party")
        self._dropEnded()
        xid = message.said if message.ilk == Ilks.xip else message.ked.get("x")
        if xid in self._operations:
            raise ValidationError("another Grant is already selected for this transaction")
        from ..peer.exchanging import loadParsedNestedSubstreams
        bodies = tuple(nest.serder.raw for nest in loadParsedNestedSubstreams(self.exc.hby, grant))
        op = dict(grant=grant, raw=message.raw, bodies=bodies, x=xid, issuer=issuer, issuee=issuee,
                  registries=None, private={}, public={}, peer=None,
                  query=None, reply=None, proposal=None, contribution=None,
                  # The event whose keys signed our query or reply.
                  signedAt=None,
                  # When the next copy of our outstanding query is due.
                  resendAt=None, resendGap=None,
                  # The peer's accepted queries, oldest first, and for each its
                  # candidate roots by suite. The issuer has one such entry.
                  queries=[], replacements=0, candidates=[],
                  # The candidate that the Keeper holds.
                  retained=None,
                  # When we may ask for the peer's key events again, and the wait after that.
                  askAt=None, askGap=FirstAskGap,
                  coordinator=None, custodian=None, election=None,
                  completed=False, abandoned=False)
        if self.group:
            from ..app.habbing import groupElection
            if not isinstance(coordinator, tuple) or len(coordinator) != 2 or not custodian:
                raise ValidationError("group DH requires its own accepted coordinator and custodian")
            selection = groupElection(self.hab, sn=coordinator[0], dig=coordinator[1])
            if selection is None:
                raise ValidationError("group coordinator event lacks accepted threshold evidence")
            establishment, index = selection
            op.update(coordinator=coordinator, custodian=custodian,
                      election=(establishment.said, index, establishment.verfers[index].qb64))
        elif coordinator is not None or custodian is not None:
            raise ValidationError("individual DH has no group coordinator")
        context = self._live(op)
        stored = self._round(xid)
        if stored is None or stored.grant != grant:
            raise ValidationError("another Grant has the DH round of this exchange")
        op["registries"] = context[1]
        if stored.reply:
            self._resume(op, stored)
        elif stored.query:
            self._resumeQuery(op, stored)
        else:
            lostKeys = stored.proposal and self._custody(op)
            if lostKeys:
                raise ValidationError("this group already proposed a DH reply with keys now lost")
            self._roots(op)
        self._operations[xid] = op
        if op["reply"] is not None:
            self._cueReply(op)
        for keys, record in self._held(xid):
            if not record.unread:
                op["replacements"] += record.replacements
                self._answerHeld(keys, record)
        if op["queries"]:
            self._releaseHeld(xid)
        self.readHeld()
        return xid

    def _round(self, xid):
        """Return this side's stored round of an exchange, or None."""
        return self.hab.db.dhrd.get(keys=(self.hab.pre, xid))

    def _saveQuery(self, op):
        """Store an individual issuer's query and private keys before the query is sent."""
        self.hab.mgr.pinDhKeys(self.hab.pre, op["x"], op["private"])
        stored = self._round(op["x"])
        stored.query = op["query"].decode()
        self.hab.db.dhrd.pin(keys=(self.hab.pre, op["x"]), val=stored)

    def _resumeQuery(self, op, stored):
        """Take up the round of an individual issuer that already asked.

        ``start`` then returns the stored query, and ``resend`` signs it again
        if we rotated meanwhile.
        """
        self._roots(op)
        op["private"] = self._storedKeys(op)
        op["query"] = stored.query.encode()
        op["signedAt"] = self._signedAt(stored.query)
        op["public"] = dict(SerderKERI(raw=op["query"]).ked["q"]["pk"])
        self._scheduleResend(op, FirstResendGap)

    def _storedKeys(self, op):
        """Return the private keys of a round that an earlier process began."""
        private = self.hab.mgr.getDhKeys(self.hab.pre, op["x"])
        if set(private) != set(op["registries"]):
            raise ValidationError("the DH round of this Grant is over")
        return private

    def _saveRound(self, op):
        """Store an individual issuee's reply with all it needs to go on after a restart.

        This happens before a root is retained or the reply is sent, so a reply
        that left this wallet is always the stored one.
        """
        self.hab.mgr.pinDhKeys(self.hab.pre, op["x"], op["private"])
        stored = self._round(op["x"])
        stored.reply = op["reply"].decode()
        stored.queries = [self._stream(query) for query in op["queries"]]
        stored.replacements = op["replacements"]
        self.hab.db.dhrd.pin(keys=(self.hab.pre, op["x"]), val=stored)

    def _resume(self, op, stored):
        """Take up the round of an individual issuee that already replied.

        The stored reply and private keys give the same roots again, so nothing
        new is made here.
        """
        op["private"] = self._storedKeys(op)
        op["reply"] = stored.reply.encode()
        op["signedAt"] = self._signedAt(stored.reply)
        op["public"] = dict(SerderKERI(raw=op["reply"]).ked["a"]["pk"])
        op["replacements"] = stored.replacements
        for stream in stored.queries:
            query, _ = self._parse(stream)
            op["peer"] = dict(query.ked["q"]["pk"])
            op["candidates"].append(self._derive(op, op["peer"], "issuee"))
            op["queries"].append(query)
        op["completed"] = True
        self._retain(op, self._likeliest(op))

    def _fixProposal(self, op, said):
        """Let a group member sign one reply body per round, also after a restart."""
        stored = self._round(op["x"])
        if stored.proposal not in ("", said):
            raise ValidationError("this group already proposed another DH reply")
        stored.proposal = said
        self.hab.db.dhrd.pin(keys=(self.hab.pre, op["x"]), val=stored)

    def _dropEnded(self):
        """Remove held queries and private keys of ended rounds, and rounds past their deadline.

        A round that ended early stays until its deadline, so that no other
        Grant can take its place meanwhile.
        """
        db = self.exc.hby.db
        for (_, xid), stored in list(db.dhrd.getTopItemIter(keys=(self.hab.pre, ""))):
            expired = helping.nowUTC() >= helping.fromIso8601(stored.due)
            left = self.exc.pending(stored.grant) is None
            answered = db.erpy.get(keys=(stored.grant,)) is not None
            if expired or left or answered:
                self._releaseHeld(xid)
                self.hab.mgr.remDhKeys(self.hab.pre, xid)
            if expired:
                db.dhrd.rem(keys=(self.hab.pre, xid))

    def _cueOnce(self, cue):
        """Cue a message unless the same one still waits to be sent."""
        if cue not in self.cues:
            self.cues.append(cue)

    @staticmethod
    def _refuseEvidence(attachments):
        """Refuse attached events and openings: a DH message carries keys only."""
        ordinary = ("sigers", "lsgs", "tsgs", "cigars", "source", "local")
        if any(value for key, value in attachments.items() if key not in ordinary):
            raise ValidationError("DH messages do not accept attached evidence")

    def _custody(self, op, *, lead=False):
        """Recheck frozen election evidence and current membership without reelecting."""
        from ..core.eventing import verifySigs
        if not self.group:
            return True
        sn, dig = op['coordinator']
        db = self.hab.db
        establishment = self.hab.kvy.fetchEstEvent(self.hab.pre, sn)
        event = db.evts.get(keys=(self.hab.pre, dig))
        member = db.kevers.get(op['custodian'])
        if (db.kels.getLast(keys=self.hab.pre, on=sn) != dig or event is None
                or event.pre != self.hab.pre or event.said != dig or event.sn != sn or establishment is None
                or establishment.said != op['election'][0] or member is None):
            raise ValidationError("frozen group coordinator evidence is unavailable")
        _, indices = verifySigs(event.raw, db.sigs.get(keys=(self.hab.pre, dig)), establishment.verfers)
        if not establishment.tholder.satisfy(indices) or op['election'][1] not in indices:
            raise ValidationError("frozen group coordinator signature evidence is unavailable")
        contribution = member.fetchLatestContribTo(verfers=establishment.verfers)
        if (contribution is None or contribution[1] != op['election'][1]
                or contribution[2].qb64 != op['election'][2]
                or member.fetchLatestContribTo(verfers=self.hab.kever.verfers) is None
                or self.hab.mhab.kever.fetchLatestContribTo(verfers=self.hab.kever.verfers) is None):
            raise ValidationError("frozen DH custodian or local member is no longer authorized")
        elected = self.hab.mhab.pre == op['custodian']
        if lead and not elected:
            raise ValidationError("only the frozen DH custodian may generate or derive keys")
        return elected

    def _pending(self, op):
        """Read the original pending operation without changing its lifecycle."""
        from ..peer.exchanging import loadParsedNestedSubstreams
        self._unlocked()
        self._custody(op)
        db = self.exc.hby.db
        message = db.epse.get((op["grant"],))
        deadline = self.exc.exchangeDeadline(message) if message is not None else None
        if (op["abandoned"] or message is None or message.raw != op["raw"]
                or deadline is None or helping.nowUTC() >= deadline
                or db.exns.get((op["grant"],)) is not None
                or db.erpy.get((op["grant"],)) is not None):
            raise ValidationError("DH operation is unavailable, terminated or expired")
        nests = loadParsedNestedSubstreams(self.exc.hby, op["grant"])
        if tuple(nest.serder.raw for nest in nests) != op["bodies"]:
            raise ValidationError("pending disclosure differs from the approved Grant")
        return message, nests

    def _live(self, op):
        """Fresh issuance authorizes DH; losing freshness does not abandon it."""
        self._pending(op)
        context = self.exc.pendingGrant(op["grant"], xid=op["x"],
                                        sender=op["issuer"], recipient=op["issuee"])
        if context is None or (op["registries"] is not None
                               and context[1] != op["registries"]):
            raise ValidationError("DH requires authenticated fresh registry scope")
        return context

    def _roots(self, op):
        for registry in op["registries"]:
            retained = self.hab.mgr.getRegistryRoot(self.hab.pre, registry)
            if (retained is not None) != op["completed"]:
                raise ValidationError("registry root conflicts with this live DH operation")

    def start(self, grant):
        """Return the issuer query, initially a partial proposal for a group.

        Feed the ordinary full aggregate through Parser before sending a group's
        query to its peer. The caller sends an individual's query at once;
        ``resend`` cues the later copies. Repeats of this call preserve keys
        and the already signed bytes.
        """
        from ..core import query
        xid = self.approve(grant)
        op = self._operations[xid]
        if self.hab.pre != op["issuer"]:
            raise ValidationError("only the issuer starts DH")
        self._custody(op, lead=True)
        self._roots(op)
        if op["query"] is None and op['proposal'] is None:
            for registry in op["registries"]:
                op["private"][registry], op["public"][registry] = generateKeyPair()
            message = query(pre=self.hab.pre, route=self.Route, replyRoute=self.Route,
                            query=dict(x=xid, pk=op["public"]), pvrsn=Vrsn_2_0, kind=Kinds.json)
            signed = bytes(self.hab.endorse(message, gvrsn=Vrsn_2_0))
            if self.group:
                op['proposal'], op['contribution'] = message.raw, signed
            else:
                op['query'], op['signedAt'] = signed, self.hab.kever.lastEst.d
                self._saveQuery(op)
                self._scheduleResend(op, FirstResendGap)
        return op["query"] or op['contribution']

    def _scheduleResend(self, op, gap):
        """Make the outstanding query due again ``gap`` seconds from now."""
        op["resendGap"] = gap
        op["resendAt"] = helping.nowUTC() + timedelta(seconds=gap)

    def _awaitsReply(self, op):
        """Report whether a live Grant still waits for the reply to our query."""
        if op["completed"]:
            return False
        try:
            self._live(op)
        except AuthError:
            return False  # The Keeper is locked for now; look again later.
        except KeriError:
            op["resendAt"] = None  # The Grant ended, and it does not come back.
            return False
        return True

    def resend(self):
        """Cue each outstanding query again when its next copy is due.

        A query is signed once and never re-dated, so every copy has the same
        bytes. The gap doubles from FirstResendGap to MaxResendGap. Copies stop
        when a reply is accepted or the Grant ends. Call this regularly, or run
        ``resendDo`` beside the loop that drains ``cues``.
        """
        for op in self._operations.values():
            if op["resendAt"] is None:
                continue
            rotated = self._rotatedSince(op)
            due = rotated or helping.nowUTC() >= op["resendAt"]
            if not due or not self._awaitsReply(op):
                continue
            if rotated:
                op["query"] = self._resign(op, op["query"], op["issuee"])
                self._saveQuery(op)
                self._scheduleResend(op, FirstResendGap)
            else:
                self._scheduleResend(op, min(2 * op["resendGap"], MaxResendGap))
            self._cueOnce(dict(kin="query", dest=op["issuee"], msg=op["query"]))

    def _signedAt(self, stream):
        """Return the SAID of the establishment event whose keys signed our stored message."""
        _, attachments = self._parse(stream)
        ((_, _, diger, _),) = attachments["tsgs"]
        return diger.qb64

    def _rotatedSince(self, op):
        """Report whether an individual rotated since it signed its message of this round."""
        return not self.group and op["signedAt"] != self.hab.kever.lastEst.d

    def _resign(self, op, signed, dest):
        """Sign the same body, with the same date, under our rotated keys.

        The peer refuses signatures by superseded keys. It must see the rotation
        before the new signatures, so our KEL is cued first.
        """
        message = SerderKERI(raw=signed)
        op["signedAt"] = self.hab.kever.lastEst.d
        self._cueOnce(dict(kin="kel", dest=dest, msg=bytes(self.hab.replay(gvrsn=Vrsn_2_0))))
        return bytes(self.hab.endorse(message, gvrsn=Vrsn_2_0))

    def _cueReply(self, op):
        """Cue our one reply for the issuer, signed again first if we rotated since."""
        if self._rotatedSince(op):
            op["reply"] = self._resign(op, op["reply"], op["issuer"])
            self._saveRound(op)
        self._cueOnce(dict(kin="reply", dest=op["issuer"], msg=op["reply"]))

    def resendDo(self, tymth=None, tock=0.0, **kwa):
        """Doifiable generator that runs ``resend`` and ``readHeld`` on every pass."""
        self._dropEnded()
        yield tock
        while True:
            self.resend()
            self.readHeld()
            yield tock

    def window(self, serder):
        """Return the (start, end) that bounds the date of a peer's DH message.

        A person can consent to a Grant days after it was sent. So the clock of
        a DH query or reply is the life of the live Grant it names, not KRAM's
        short window: from the Grant's own date up to its exchange deadline.
        The sender's clock may be behind the one that dated the Grant, so a date
        may precede the Grant's by KRAM's drift ``d`` for the message.
        Returns None when the message names no live Grant from the right party.
        KRAM's window applies then, and processing refuses the message.
        """
        querying = serder.ilk == Ilks.qry
        data = serder.ked.get("q" if querying else "a")
        if not self._wellFormed(data):
            return None
        op = self._operations.get(data["x"])
        try:
            if op is not None:
                sender = op["issuer"] if querying else op["issuee"]
                grant = self._live(op)[0] if serder.pre == sender else None
            else:
                grant = self._pendingGrantFor(serder.pre, data) if querying else None
        except KeriError:
            grant = None
        if grant is None:
            return None
        policy = fetchCacheType(self.hab.db, serder.ilk, serder.route)
        opened = helping.fromIso8601(grant.stamp) - timedelta(milliseconds=policy.d)
        return opened, self.exc.exchangeDeadline(grant)

    @staticmethod
    def _wellFormed(data):
        """Report whether a query's or reply's payload has the shape of a DH message."""
        return (isinstance(data, dict) and set(data) == {"x", "pk"}
                and isinstance(data["x"], str) and isinstance(data["pk"], dict))

    def _pendingGrantFor(self, sender, data):
        """Return the live, verified Grant a query names, before our consent."""
        stored = self._round(data["x"])
        if stored is None:
            return None
        context = self.exc.pendingGrant(stored.grant, xid=data["x"], sender=sender,
                                        recipient=self.hab.pre)
        inScope = context is not None and set(context[1]) == set(data["pk"])
        return context[0] if inScope else None

    @staticmethod
    def _checkKeys(publics):
        """Require one usable and distinct DH public key for each registry.

        Returns the raw X25519 keys, because one key has a spelling in each code.
        """
        keys = {peerKey(public).raw for public in publics.values()}
        if len(keys) != len(publics):
            raise ValidationError("each registry requires a distinct DH public key")
        return keys

    def _preflight(self, serder, field, role, *, own=False):
        data = serder.ked.get(field)
        if (not serder.verify() or serder.pvrsn != Vrsn_2_0 or serder.ked.get("r") != self.Route
                or not self._wellFormed(data)):
            raise ValidationError("invalid DH message shape")
        op = self._operations.get(data["x"])
        if op is None:
            raise ValidationError("DH transaction has no local approval")
        self._live(op)
        sender = op[role] if own else op["issuer"] if role == "issuee" else op["issuee"]
        if self.hab.pre != op[role] or serder.pre != sender:
            raise ValidationError("wrong DH sender or local recipient")
        if set(data["pk"]) != set(op["registries"]):
            raise ValidationError("DH registry scope differs from the selected Grant")
        keys = self._checkKeys(data["pk"])
        opposite = (op["peer"] if own else op["public"]) or {}
        if keys & self._checkKeys(opposite):
            raise ValidationError("each DH party must use its own public keys")
        isPeerReply = role == "issuer" and not own
        if isPeerReply and not takesKeys(self.issuerSuite, data["pk"].values()):
            raise ValidationError(f"salt suite {self.issuerSuite} takes no such DH public key")
        # The first accepted reply fixes the issuer's round. processQuery decides
        # separately about a query that differs from the accepted one.
        fixed = field == "a" and not own and op["peer"] is not None
        if fixed and op["peer"] != data["pk"]:
            raise ValidationError("conflicting DH public keys")
        self._roots(op)
        return op, data["pk"]

    def contribute(self, xid, proposal):
        """Explicitly sign one unchanged custodian proposal; never perform DH.

        The partial custodian signature authenticates only this review/signing
        action. Complete route thresholds still belong to KRAM and Revery.
        The caller transports/aggregates ordinary endorsements; no pool is kept.
        """
        from ..core import Parser
        from ..core.eventing import verifySigs
        if not self.group:
            raise ValidationError("DH contribution requires a local group member")
        ims = bytearray(proposal)
        parsed = Parser(version=Vrsn_2_0).parseOne(ims=ims, processive=False)
        if ims or parsed is None or any(value for key, value in vars(parsed).items()
                                       if key not in ('serder', 'tsgs')):
            raise ValidationError("DH proposal must be one signed query or reply")
        message = parsed.serder
        if message.ilk not in (Ilks.qry, Ilks.rpy):
            raise ValidationError("DH proposal must be a query or reply")
        query = message.ilk == Ilks.qry
        op, public = self._preflight(message, 'q' if query else 'a',
                                     'issuer' if query else 'issuee', own=True)
        if op['x'] != xid or (query and message.sad.get('rr') != self.Route):
            raise ValidationError("DH proposal differs from the approved transaction")
        if not query and op['peer'] is None:
            raise ValidationError("group reply requires its authenticated peer query")
        if op['proposal'] is not None and op['proposal'] != message.raw:
            raise ValidationError("DH proposal body is already frozen")
        kever = self.hab.kever
        signatures = [siger for pre, number, diger, sigers in parsed.tsgs
                      if pre.qb64 == self.hab.pre and number.sn == kever.lastEst.s
                      and diger.qb64 == kever.lastEst.d for siger in sigers]
        _, indices = verifySigs(message.raw, signatures, kever.verfers)
        contribution = self.hab.db.kevers[op['custodian']].fetchLatestContribTo(verfers=kever.verfers)
        if contribution is None or contribution[1] not in indices:
            raise ValidationError("DH proposal lacks the frozen custodian's signature")
        if not query:
            self._fixProposal(op, message.said)
        signed = bytes(self.hab.endorse(message, gvrsn=Vrsn_2_0))
        op['proposal'], op['public'], op['contribution'] = message.raw, dict(public), signed
        return signed

    def _derive(self, op, peer, role):
        """Compute every root before any Keeper write.

        Returns {suite: {registry: root}}: for an issuer its one suite, and for
        an issuee every suite that takes the issuer's keys.
        """
        self._custody(op, lead=True)
        suites = (self.issuerSuite,) if role == "issuer" else TriedSuites
        return {suite: {registry: deriveRoot(
            op["private"][registry], suite=suite, role=role, x=op["x"], grant=op["grant"],
            registry=registry, issuer=op["issuer"], issuee=op["issuee"],
            issuer_pk=op["public"][registry] if role == "issuer" else peer[registry],
            issuee_pk=peer[registry] if role == "issuer" else op["public"][registry])
            for registry in op["registries"]}
            for suite in suites if takesKeys(suite, peer.values())}

    @staticmethod
    def _likeliest(op):
        """Return the roots to keep until the issuer's BUP shows its query and suite.

        That is the newest query under the last suite, which is the default of
        an issuer that makes X25519 keys.
        """
        *_, roots = op["candidates"][-1].values()
        return roots

    def _retain(self, op, roots):
        """Write one candidate's roots to the Keeper.

        An issuee may replace its own earlier candidate, because only the
        issuer's BUP shows which roots are in use (see ``finish``). It keeps its
        private keys until then, for a query that replaces this one.
        """
        manager = self.hab.mgr
        keep = manager.pinRegistryRoot if op["completed"] else manager.putRegistryRoot
        for registry, root in roots.items():
            keep(self.hab.pre, registry, root)
        op["completed"], op["retained"] = True, roots
        if self.hab.pre == op["issuer"]:
            op["private"].clear()
            self.hab.mgr.remDhKeys(self.hab.pre, op["x"])
        if self.group:
            # Every current member must hold every root; the custodian replicates.
            self._cueOnce(dict(kin='replicate', gid=self.hab.pre, registries=list(roots)))

    def _refuseUnlessReplacing(self, serder, previous, replacements):
        """Refuse a different query that may not replace the ``previous`` one.

        An upstream issuer whose own wait expired opens the same Grant again and
        sends a new query with new keys. Only a later date counts: anyone can
        replay an older genuine query, and that must not bring back its keys.
        """
        laterDated = (helping.fromIso8601(serder.stamp)
                      > helping.fromIso8601(previous.stamp))
        if not laterDated:
            raise ValidationError("conflicting DH query is not later than the one it replaces")
        if replacements >= MaxQueryReplacements:
            raise ValidationError("too many replacement DH queries for one transaction")

    def _held(self, xid):
        """Return the (keys, record) of each query held for a round.

        That is one query whose sender is proven, or the first few that are not.
        """
        return list(self.hab.db.dhqs.getTopItemIter(keys=(self.hab.pre, xid, "")))

    def _releaseHeld(self, xid):
        """Hold no query for a round any more."""
        self.hab.db.dhqs.trim(keys=(self.hab.pre, xid, ""))

    def _hold(self, serder, attachments, *, unread, replacements=0):
        """Store one query, unless the room for those without a proven sender is taken."""
        stream = self._stream(serder, attachments)
        xid = serder.ked["q"]["x"]
        if unread:
            others = self._held(xid)
            proven = any(not record.unread for _, record in others)
            if proven or len(others) >= MaxUnreadQueries or len(stream) > MaxUnreadQuerySize:
                logger.info("Did not hold unread DH query said=%s", serder.said)
                return
        else:
            self._releaseHeld(xid)
        # The digest covers the signatures: a forged copy must not pass for the genuine one.
        digest = Diger(ser=stream.encode()).qb64
        self.hab.db.dhqs.pin(keys=(self.hab.pre, xid, digest), val=HeldQueryRecord(
            msg=stream, unread=unread, replacements=replacements))

    @staticmethod
    def _stream(serder, attachments=None):
        """Return a query as text. The form keeps any body kind and the signatures."""
        from ..peer.exchanging import serializeParsedSubstream
        return bytes(serializeParsedSubstream(dict(attachments or {}, serder=serder))).decode()

    @staticmethod
    def _parse(stream):
        """Return (serder, attachments) of a query stored as text."""
        from ..core import Parser
        parsed = Parser(version=Vrsn_2_0).parseOneBare(
            ims=bytearray(stream.encode()), processive=False)
        return parsed.serder, dict(tsgs=parsed.tsgs, cigars=parsed.cigars)

    def holdUnread(self, serder, kwa):
        """Deal with a DH message signed by sender keys we have not seen.

        KRAM would ask for the sender's next key event at each such message, and
        anybody can forge one. Before our consent nothing may leave this wallet
        because of a Grant, and after it one request for the round is enough.

        A query waits unread until ``readHeld`` authenticates it, unless the
        round answered one already. Every other message is dropped, because its
        sender sends it again. Returns True when the message was dealt with here.
        """
        querying = serder.ilk == Ilks.qry
        data = serder.ked.get("q" if querying else "a")
        if not self._wellFormed(data):
            return False
        op = self._operations.get(data["x"])
        if op is None and not querying:
            return False
        kever = self.hab.db.kevers.get(serder.pre)
        if kever is None or not Kramer.signedOnlyByUnseenKeys(serder.pre, kever, kwa):
            return False
        answered = op is not None and bool(op["queries"])
        if querying and not answered:
            return self._holdUnproven(serder, kwa)
        waiting = querying or not op["completed"]
        if waiting and self.window(serder) is not None:
            self._askForEvents(op, serder.pre)
        return True

    def _holdUnproven(self, serder, kwa):
        """Hold a query that nothing proves yet; return whether it belongs to a round here."""
        self._dropEnded()
        data = serder.ked["q"]
        if self._pendingGrantFor(serder.pre, data) is None or not serder.verify():
            # A query out of the scope of a round we know is dropped, also without a request.
            return self._round(data["x"]) is not None
        self._checkKeys(data["pk"])
        self._hold(serder, dict(tsgs=kwa.get("tsgs"), cigars=kwa.get("cigars")), unread=True)
        if data["x"] in self._operations:
            self.readHeld()
        return True

    def readHeld(self):
        """Authenticate the unread held queries of each Grant that has our consent.

        While the sender's key events are missing, a request for them is cued,
        and again at a growing interval. Run this like ``resend``.
        """
        for op in list(self._operations.values()):
            if self.hab.pre != op["issuee"] or op["abandoned"]:
                continue
            for keys, record in self._held(op["x"]):
                if op["queries"]:
                    break  # One query was answered, and the others are released.
                serder, attachments = self._parse(record.msg)
                kever = self.hab.db.kevers[serder.pre]
                if not Kramer.signedOnlyByUnseenKeys(serder.pre, kever, dict(attachments, sigers=[])):
                    self._answerHeld(keys, record)
                else:
                    self._askForEvents(op, serder.pre)

    def _answerHeld(self, keys, record):
        """Process one held query after consent. An unusable one is dropped."""
        self.hab.db.dhqs.rem(keys=keys)
        serder, attachments = self._parse(record.msg)
        try:
            if record.unread:
                attachments = self._currentGroups(serder, attachments)
            self.processQuery(serder, **attachments)
        except (KeriError, ValueError) as ex:  # ValueError: unusable key material
            logger.info("Dropped held DH query said=%s: %s", serder.said, ex)

    def _currentGroups(self, serder, attachments):
        """Return attachments whose groups name the sender's latest establishment event.

        KRAM makes this check for a query it reads on arrival. An unread query
        never reached KRAM.
        """
        latest = self.hab.db.kevers[serder.pre].lastEst
        groups = [group for group in attachments["tsgs"] or []
                  if (group[1].sn, group[2].qb64) == (latest.s, latest.d)]
        window = self.window(serder)
        now = helping.nowUTC().timestamp() * 1000
        drift = fetchCacheType(self.hab.db, serder.ilk, serder.route).d
        if window is None or not Kramer.insideWindow(serder.stamp, window, now, drift):
            raise ValidationError("held DH query is dated outside its Grant's life")
        return dict(tsgs=groups, cigars=attachments["cigars"])

    def _askForEvents(self, op, sender):
        """Cue a ``logs`` query to a peer for its own key events that we lack.

        A round has one such request at a time, however many messages name
        unseen keys: any of them can be forged. The answer is every event after
        our last one, so it does not matter which event a message names.
        """
        now = helping.nowUTC()
        isQueued = any(cue["kin"] == "logs" and cue["dest"] == sender for cue in self.cues)
        isAsked = op["askAt"] is not None and now < op["askAt"]
        if isQueued or isAsked:
            return
        op["askAt"] = now + timedelta(seconds=op["askGap"])
        op["askGap"] = min(2 * op["askGap"], MaxAskGap)
        fn = self.hab.db.kevers[sender].sn + 1
        msg = self.hab.query(pre=sender, src=sender, route="logs", query=dict(fn=f"{fn:x}"),
                             pvrsn=Vrsn_2_0, gvrsn=Vrsn_2_0, kind=Kinds.json)
        self.cues.append(dict(kin="logs", dest=sender, msg=bytes(msg)))

    def _deferQuery(self, serder, attachments):
        """Hold one authenticated query per sender and ``x`` until our consent.

        This stores public input only; approval still owns all DH effects. The
        query stays through a restart, until its Grant ends.
        """
        data = serder.ked.get("q")
        if (not serder.verify() or serder.pvrsn != Vrsn_2_0 or serder.route != self.Route
                or not self._wellFormed(data)):
            raise ValidationError("invalid DH query shape")
        xid = data["x"]
        if xid in self._operations or serder.pre == self.hab.pre:
            return False
        self._dropEnded()
        if self._pendingGrantFor(serder.pre, data) is None:
            raise ValidationError("waiting DH query lacks one exact pending Grant scope")
        self._checkKeys(data["pk"])
        replacements = 0
        for _, record in self._held(xid):
            if record.unread:
                continue
            held, _ = self._parse(record.msg)
            if held.raw == serder.raw:
                return True  # A repeat changes nothing.
            self._refuseUnlessReplacing(serder, held, record.replacements)
            replacements = record.replacements + 1
        self._hold(serder, attachments, unread=False, replacements=replacements)
        return True

    def processQuery(self, serder, *, tsgs=None, cigars=None, **kwa):
        """Authenticate the issuer independently of optional KRAM acceptance."""
        from ..core import messagize, reply
        from ..peer.exchanging import authenticateAuxiliary
        if serder.ilk != Ilks.qry or serder.ked.get("rr") != self.Route:
            raise ValidationError("invalid DH query or return route")
        self._refuseEvidence(kwa)
        authenticateAuxiliary(self.exc.hby, serder, tsgs=tsgs, cigars=cigars)
        if self._deferQuery(serder, dict(tsgs=tsgs, cigars=cigars)):
            return
        own = self.group and serder.pre == self.hab.pre
        op, peer = self._preflight(serder, "q", 'issuer' if own else 'issuee', own=own)
        if own and op['proposal'] != serder.raw:
            raise ValidationError("own DH query lacks exact local proposal approval")
        if own:
            if op['query'] is None:
                op['query'] = bytes(messagize(serder, tsgs=tsgs, gvrsn=Vrsn_2_0))
            if self._custody(op):
                if op['resendAt'] is None:
                    self._scheduleResend(op, FirstResendGap)
                self._cueOnce(dict(kin='query', dest=op['issuee'], msg=op['query']))
            return
        repeated = bool(op["queries"]) and op["queries"][-1].raw == serder.raw
        if not repeated:
            self._acceptQuery(op, serder, peer)
        if self.group and not self._custody(op):
            return  # Non-leads can now review the lead's reply; they never generate keys.
        if op["reply"] is None:
            if op['proposal'] is not None:
                return  # A repeated query must not propose the same reply again.
            message = reply(pre=self.hab.pre, route=self.Route,
                            data=dict(x=op["x"], pk=op["public"]), pvrsn=Vrsn_2_0, kind=Kinds.json)
            signed = bytes(self.hab.endorse(message, gvrsn=Vrsn_2_0))
            if self.group:
                self._fixProposal(op, message.said)
                op['proposal'], op['contribution'] = message.raw, signed
                self.cues.append(dict(kin='sign', dest=self.hab.pre, msg=signed))
                return
            op["reply"], op["signedAt"] = signed, self.hab.kever.lastEst.d
            self._saveRound(op)
            self._retain(op, self._likeliest(op))
        # Every copy of the query gets the one stored reply: the issuer may lack it.
        # Copies that arrive before it is sent share it.
        self._cueReply(op)

    def _acceptQuery(self, op, serder, peer):
        """Take the peer's first query, or one that replaces the accepted query.

        Our own keys stay the same, so our reply does too. The custodian keeps
        the roots of every accepted query as candidates.
        """
        replacing = bool(op["queries"])
        if replacing:
            self._refuseUnlessReplacing(serder, op["queries"][-1], op["replacements"])
        if self._custody(op):
            if not op["public"]:
                for registry in op["registries"]:
                    op["private"][registry], op["public"][registry] = generateKeyPair()
            op["candidates"].append(self._derive(op, peer, "issuee"))
        op["queries"].append(serder)
        op["peer"] = dict(peer)
        if replacing:
            op["replacements"] += 1
        self._releaseHeld(op["x"])
        if op["completed"]:
            if not self.group:
                self._saveRound(op)
            self._retain(op, self._likeliest(op))

    def processReply(self, *, serder, diger, route, cigars=None, tsgs=None, attachments):
        """Verify the issuee reply through Revery before deriving or retaining."""
        from ..core import messagize
        from ..db import fetchTsgs
        from ..peer.exchanging import authenticateAuxiliary
        if serder.ilk != Ilks.rpy or route != self.Route:
            raise ValidationError("invalid DH reply")
        self._refuseEvidence(attachments)
        authenticateAuxiliary(self.exc.hby, serder, tsgs=tsgs, cigars=cigars)
        own = self.group and serder.pre == self.hab.pre
        op, peer = self._preflight(serder, "a", 'issuee' if own else 'issuer', own=own)
        if own and (op['proposal'] != serder.raw or op['peer'] is None):
            raise ValidationError("own DH reply lacks exact local proposal approval")
        if not own and op["query"] is None:
            raise ValidationError("DH reply has no outstanding query")
        if not self.hab.rvy.acceptReply(serder=serder, saider=diger, route=route,
                                        aid=op["issuee"], cigars=cigars, tsgs=tsgs):
            return
        if own:
            if self._custody(op) and not op['completed']:
                self._retain(op, self._likeliest(op))
            if op['reply'] is None:
                groups = [group for group in fetchTsgs(db=self.hab.db.tsgs, diger=diger)
                          if group[0].qb64 == self.hab.pre]
                op['reply'] = bytes(messagize(serder, tsgs=groups, gvrsn=Vrsn_2_0))
            if self._custody(op):
                self._cueOnce(dict(kin='reply', dest=op['issuer'], msg=op['reply']))
        elif self._custody(op) and not op["completed"]:
            op["candidates"].append(self._derive(op, peer, "issuer"))
            self._retain(op, self._likeliest(op))
            op["peer"] = dict(peer)

    @staticmethod
    def _openings(disclosed, roots):
        """Open every disclosed registry head with one candidate's roots, or return None."""
        from ..core import Blinder, Number
        openings = []
        for nest, head in disclosed:
            node = nest.serder
            root = roots[node.sad["rd"]]
            opening = Blinder.unblind(said=head.sad["b"],
                uuid=Blinder.makeUUID(salt=root.qb64, sn=Number(numh=head.sad["n"]).num),
                acdc=node.said, states=["issued"])
            if opening is None or opening.state != "issued" or opening.acdc != node.said:
                return None
            openings.append((nest, opening))
        return openings

    def _openingCandidate(self, op, disclosed):
        """Return the candidate roots that open every head, with the openings.

        The newest query is the likeliest one that the issuer used.
        """
        for candidate in reversed(op["candidates"]):
            for roots in candidate.values():
                openings = self._openings(disclosed, roots)
                if openings is not None:
                    return roots, openings
        raise ValidationError("current registry head does not open this credential as issued")

    def finish(self, xid):
        """Complete this issuance's pending Grant from current issued openings.

        The openings also show which accepted query the issuer used, and under
        which salt suite it derived. Those roots become the retained ones; other
        candidates and our private keys go.

        This is local evidence retry, not another KRAM acceptance. Only the
        current authenticated BUP may open the exact credential as 'issued'; a
        later placeholder or another state is deliberately unsupported here.
        Exchanger still owns all authentication, final validation and storage.
        """
        from ..peer.exchanging import verify
        from .regeventing import vetAnchor
        op = self._operations[xid]
        message, nests = self._pending(op)
        db = self.exc.hby.db
        if not op["completed"]:
            raise ValidationError("issuance has no completed DH operation")
        self._roots(op)
        tsgs, cigars = verify(self.exc.hby, message)
        seals = [(Prefixer(qb64=keys[1]), number, diger)
                 for keys, (number, diger) in db.ests.getTopItemIter(keys=(op["grant"], ""))]
        rgy = self.exc.routes["/ipex/grant"].rgy
        disclosed = []
        for nest in nests:
            node = nest.serder
            registry = node.sad.get("rd")
            if registry not in op["registries"]:
                continue
            head = rgy.store.headEvent(registry)
            if head is None or head.ilk != Ilks.bup:
                raise ValidationError("issued registry head is unavailable")
            vetAnchor(head, db=db, issuer=op["issuer"])
            disclosed.append((nest, head))
        if {nest.serder.sad["rd"] for nest, _ in disclosed} != set(op["registries"]):
            raise ValidationError("approved registry scope is absent from the pending disclosure")

        roots, openings = self._openingCandidate(op, disclosed)
        if roots is not op["retained"]:
            self._retain(op, roots)
        # No evidence is changed until every selected opening has verified.
        for nest, opening in openings:
            nest.bsqs.append(opening.data)
        accepted = self.exc.processEvent(serder=message, tsgs=tsgs, cigars=cigars,
            ssts=seals, nests=nests, ptds=db.epath.get((op["grant"],)),
            essrs=db.essrs.get((op["grant"],)))
        if accepted:
            op["private"].clear()
            op["candidates"].clear()
            self.hab.mgr.remDhKeys(self.hab.pre, xid)
        return accepted

    def peerQueried(self, xid):
        """Return whether this operation holds the peer's authenticated DH keys.

        Public read-only accessor. For an issuee, including each group member,
        this is true once the issuer's authenticated query arrived; a group
        member needs it before contributing to the custodian's reply. For the
        issuer's key holder it becomes true when the reply is retained. It says
        nothing about Grant liveness or completion; ``complete`` owns that.

        Parameters:
            xid (str): exchange identifier of the approved Grant.

        Returns:
            bool: True when the peer's public keys are held.

        Raises:
            ValidationError: no local approval for xid.
        """
        op = self._operations.get(xid)
        if op is None:
            raise ValidationError("DH transaction has no local approval")
        return op["peer"] is not None

    def complete(self, xid):
        """Report readiness for issuance only while the selected Grant is live."""
        op = self._operations[xid]
        from ..peer.exchanging import verify
        message, _ = self._pending(op)
        verify(self.exc.hby, message)
        self._roots(op)
        return op["completed"]

    def abandon(self, xid):
        """Drop private keys and refuse further use of this operation.

        A round in which this side already asked or replied is then over for good.
        """
        op = self._operations[xid]
        self._releaseHeld(xid)
        self.hab.mgr.remDhKeys(self.hab.pre, xid)
        op["private"].clear()
        op["candidates"].clear()
        op["abandoned"] = True
