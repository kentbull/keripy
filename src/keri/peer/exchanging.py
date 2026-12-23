# -*- encoding: utf-8 -*-
"""
keri.peer.exchanging module
"""
import datetime
import logging
from base64 import urlsafe_b64encode as encodeB64
from datetime import timedelta

from hio.help import decking, ogler

from ..kering import (Vrsn_1_0, Vrsn_2_0, Ilks, Colds, sniff,
                      Kinds, Version, versify,
                      ValidationError, MissingChainError, MissingSchemaError,
                      MissingSignatureError, MissingSenderKeyStateError,
                      KramError)
from ..core import (Counter, Pather, Dater, Diger, Number,
                    Prefixer, Saider,
                    Serder, SerderKERI, Texter,
                    Saids, Codens, BlindState, BoundState, FirstSeen,
                    SealSource, SealEvent, SealKind, TypeMedia, Parser,
                    messagize,
                    verifySigs)
from ..help import helping
from ..recording import DhkeRoundRecord

ExchangeMessageTimeWindow = timedelta(seconds=300)

# Blind-share Grants that may wait here for a DH reply: of one sender, and of all
# senders. AIDs are free, so only a limit bounds what strangers leave in the store.
MaxWaitingGrantsPerSender = 4
MaxWaitingGrants = 64

logger = ogler.getLogger()


class RouteRefuser:
    """Refuse every exchange on one route so the Exchanger persists nothing.

    For roles that must never accept a route (for example verifiers and
    infrastructure services refusing ``/registry/root`` copies). Registering
    no handler instead stores the exchange as an unknown-route message.
    """

    def __init__(self, resource):
        self.resource = resource

    def verify(self, serder, **kwa):
        logger.info("Refused %s exchange SAID=%s from %s", self.resource, serder.said, serder.pre)
        return False


class Exchanger:
    """
     Peer to Peer KERI message Exchanger."""

    TimeoutPSE = 10  # seconds to timeout partially signed or delegated escrows
    TimeoutMSE = 20  # missing-schema escrow timeout in seconds

    def __init__(self, hby, handlers, cues=None, delta=ExchangeMessageTimeWindow):
        """ Initialize instance

        Parameters:
            hby (Haberyu): database environment
            handlers (list): list of Handlers capable of responding to exn messages
            cues (Deck):  of Cues i.e. notices of requests needing response
            delta (timedelta): message timeout window"""

        self.hby = hby
        self.kevers = self.hby.db.kevers
        self.delta = delta
        self.routes = dict()
        self.cues = cues if cues is not None else decking.Deck()  # subclass of deque

        for handler in handlers:
            if handler.resource in self.routes:
                raise ValidationError("unable to register behavior {}, it has already been registered"
                                      "".format(handler.resource))

            self.routes[handler.resource] = handler

    def addHandler(self, handler):
        if handler.resource in self.routes:
            raise ValidationError("unable to register behavior {}, it has already been registered"
                                  "".format(handler.resource))

        self.routes[handler.resource] = handler

    def handlerFor(self, serder):
        """Select this message's handler before any route evidence policy.

        An application serving both IPEX versions may override this lookup;
        this Exchanger still owns all authentication, storage and escrow replay.
        """
        return self.routes.get(serder.ked["r"])

    def pending(self, said):
        """Return the exchange retained in partial-signature escrow, or None.

        This is the only read of the partially signed exchange escrow. An
        escrowed exchange has not been accepted: presence proves neither sender
        authentication nor route verification, and an accepted exchange is
        never returned here. Callers that need authenticated pending state use
        ``pendingGrant`` or ``presentationContext``. No stores change.

        Parameters:
            said (str): qb64 SAID of the exchange message

        Returns:
            SerderKERI | None: escrowed, unaccepted exchange body
        """
        if self.hby.db.exns.get(keys=(said,)) is not None:
            return None
        return self.hby.db.epse.get(keys=(said,))

    def pendingIter(self):
        """Yield each exchange retained in partial-signature escrow.

        Same contract as ``pending`` for every escrowed, unaccepted exchange:
        bodies only, unauthenticated, in escrow key order. No stores change.

        Returns:
            Iterator[SerderKERI]: escrowed, unaccepted exchange bodies
        """
        for (said,), serder in self.hby.db.epse.getTopItemIter():
            if self.hby.db.exns.get(keys=(said,)) is None:
                yield serder

    def response(self, said):
        """Return the accepted exchange that names ``said`` as its prior.

        ``logEvent`` links each accepted exchange to its prior ``p`` SAID; the
        latest accepted link wins. Only an accepted, stored response is
        returned. A response is evidence of what was received, not a fresh
        verdict on the prior exchange. No stores change.

        Parameters:
            said (str): qb64 SAID of the prior exchange message

        Returns:
            SerderKERI | None: accepted response exchange body
        """
        link = self.hby.db.erpy.get(keys=(said,))
        return self.hby.db.exns.get(keys=(link.qb64,)) if link is not None else None

    def _cueMissingKeyState(self, missing):
        """Request each missing KEL coordinate once."""
        # Deduplicate repeated references in this processing attempt.
        seen = set()
        # Convert each missing coordinate into one logs query.
        for prefixer, number in missing:
            # Omit SN when even the latest establishment state is unknown.
            sn = number.snh if number is not None else None
            # Identify one request by signer and optional sequence number.
            key = (prefixer.qb64, sn)
            # Skip a coordinate already requested by another attachment.
            if key in seen:
                continue
            # Mark this coordinate before emitting its query.
            seen.add(key)

            # Build the base KEL-log query for this signer.
            query = dict(r="logs", pre=prefixer.qb64)
            # Request one event when its sequence number is known.
            if sn is not None:
                query["sn"] = sn
            # Queue retrieval for the application layer.
            self.cues.append(dict(kin="query", q=query))

    def _raiseMissingKeyState(self, serder, missing):
        """Request missing KEL events and reject the current exchange."""
        # Request the evidence before preserving strict rejection behavior.
        self._cueMissingKeyState(missing)

        msg = f"Missing key state for attached evidence on evt={serder.said}"
        logger.info(msg)
        logger.debug("Exchange message body=\n%s\n", serder.pretty())
        raise MissingSignatureError(msg)

    def processEvent(self, serder, tsgs=None, cigars=None, ptds=None, essrs=None, **kwa):
        """ Process one serder event with attached indexed signatures representing a Peer to Peer exchange message.

        Parameters:
            serder (Serder): instance of event to process
            tsgs (list): tuples (quadruples) of form
                (prefixer, seqner, diger, [sigers]) where:
                prefixer is pre of trans endorser
                seqner is sequence number of trans endorser's est evt for keys for sigs
                diger is digest of trans endorser's est evt for keys for sigs
                [sigers] is list of indexed sigs from trans endorser's keys from est evt
            cigars (list): of Cigar instances of attached non-trans sigs
            ptds (list[bytes]): pathed Cesr Streams
            essrs (list[Texter]): ESSR streams as Texters
            kwa (dict): optional parsed attachment groups:
                nests contains parsed V2 nested substreams
                lsgs contains last-establishment signature groups
                ulgs contains unresolved foreign signer prefixes
                sscs contains sender-implied source seal couples
                ssts contains explicit source seal triples

        Returns:
            bool | None: ``True`` when the exchange verified and was persisted,
                ``False`` when behavior verification failed permanently, or
                ``None`` when the message was escrowed for retry because it is
                waiting on external evidence such as TEL proof material.

        """
        ptds = ptds if ptds is not None else []
        essrs = essrs if essrs is not None else []
        route = serder.ked["r"]
        sender = serder.ked["i"]
        nests = kwa.get("nests")
        lsgs = list(kwa.get("lsgs", []))
        unresolvedLsgs = list(kwa.get("ulgs", []))
        sscs = kwa.get("sscs", [])
        ssts = kwa.get("ssts", [])

        # Resolve route policy before classifying supplemental evidence.
        behavior = self.handlerFor(serder)
        # Read the route's optional evidence-selection hook.
        evidenceVerifier = getattr(behavior, "verifyEvidence", None)
        acceptsEvidence = getattr(behavior, "acceptsEvidence", False)
        # Read whether unresolved extras may be dropped after querying.
        acceptsMissingEvidence = getattr(behavior, "acceptsMissingEvidence", False)
        tsgs = list(tsgs or [])
        cigars = list(cigars or [])

        # Freeze foreign last-establishment references before sender escrow
        # can return, so replay retains the evidence and its original keys.
        missing = [(prefixer, None) for prefixer in unresolvedLsgs]
        for prefixer, sigers in lsgs:
            if prefixer.qb64 == sender:
                continue
            kever = self.kevers.get(prefixer.qb64)
            if kever is None:
                missing.append((prefixer, None))
                continue
            tsgs.append((prefixer,
                         Number(sn=kever.lastEst.s),
                         Diger(qb64=kever.lastEst.d),
                         sigers))
        # Preserve unresolved parsed groups for route-level policy.
        missingEvidence = list(missing)
        # Apply strict or optional handling before sender escrow can return.
        if missingEvidence:
            # Non-opted routes reject unresolved attached evidence.
            if not acceptsMissingEvidence:
                self._raiseMissingKeyState(serder, missingEvidence)
            # Opted routes request the KEL and continue with known factors.
            self._cueMissingKeyState(missingEvidence)

        # A seal couple implies the sender AID. Store both attachment forms as
        # an explicit sealing AID and historical event reference.
        sourceSeals = [(Prefixer(qb64=sender), number, diger)
                       for number, diger in sscs]
        sourceSeals.extend(ssts)

        senderTsgs = [tsg for tsg in tsgs if tsg[0].qb64 == sender]
        extraTsgs = [tsg for tsg in tsgs if tsg[0].qb64 != sender]
        senderSourceSeals = [seal for seal in sourceSeals
                             if seal[0].qb64 == sender]
        extraSourceSeals = [seal for seal in sourceSeals
                            if seal[0].qb64 != sender]

        if senderTsgs and evidenceVerifier is None:
            # Routes without an evidence policy preserve the existing
            # TSG-over-cigar precedence. A sender TSG causes all cigars to be
            # ignored.
            senderCigars = []
            extraCigars = []
        else:
            senderCigars = [cigar for cigar in cigars
                            if cigar.verfer.qb64 == sender]
            extraCigars = [cigar for cigar in cigars
                           if cigar.verfer.qb64 != sender]
        if evidenceVerifier is None:
            extraSourceSeals = []

        (_, _, validSenderSourceSeals, _,
         missingSenderSourceSeals) = verifyAttachments(
            hby=self.hby, serder=serder, sourceSeals=senderSourceSeals)
        if missingSenderSourceSeals:
            # IPEX uses sender seals as required workflow evidence, so retain
            # the complete message until the referenced sender KEL arrives.
            if getattr(behavior, "acceptsSscs", False):
                self.escrowPSEvent(serder=serder, tsgs=tsgs, pathed=ptds,
                                   cigars=cigars, sourceSeals=sourceSeals,
                                   nests=nests)
            self._raiseMissingKeyState(serder, missingSenderSourceSeals)

        validSenderTsgs = []
        validSenderCigars = []
        if validSenderSourceSeals:
            # A valid sender seal authenticates the exchange. Retain only valid
            # optional sender TSGs and do not fail on invalid ones.
            validSenderTsgs, _, _, _, _ = verifyAttachments(
                hby=self.hby, serder=serder, tsgs=senderTsgs)

        elif senderTsgs:
            for tsg in senderTsgs:
                prefixer, snumber, sdiger, sigers = tsg
                if prefixer.qb64 not in self.kevers or self.kevers[prefixer.qb64].sn < snumber.sn:
                    if self.escrowPSEvent(serder=serder, tsgs=tsgs, pathed=ptds,
                                          cigars=cigars, sourceSeals=sourceSeals,
                                          nests=nests):
                        self.cues.append(dict(kin="query", q=dict(r="logs", pre=prefixer.qb64, sn=snumber.snh)))
                    msg = f"Unable to find sender {prefixer.qb64} in kevers for evt = {serder.said}"
                    logger.info(msg)
                    logger.debug("Exchange message body=\n%s\n", serder.pretty())
                    raise MissingSignatureError(msg)

                tholder, verfers = self.hby.db.resolveVerifiers(
                    pre=prefixer.qb64, sn=snumber.sn, dig=sdiger.qb64)
                vsigers, indices = verifySigs(serder.raw, sigers, verfers)
                if not tholder.satisfy(indices):
                    if self.escrowPSEvent(serder=serder, tsgs=tsgs, pathed=ptds,
                                          cigars=cigars, sourceSeals=sourceSeals,
                                          nests=nests):
                        self.cues.append(dict(kin="query", q=dict(r="logs", pre=prefixer.qb64, sn=snumber.snh)))
                    msg = (f"Not enough signatures in idx={indices} route={route} "
                           f"for evt = {serder.said} receiver={serder.ked.get('rp', '')}")
                    logger.info(msg)
                    logger.debug("Exchange message body=\n%s\n", serder.pretty())
                    raise MissingSignatureError(msg)

                validSenderTsgs.append(
                    (prefixer, snumber, sdiger, vsigers))

        elif senderCigars:
            for cigar in senderCigars:
                if (cigar.verfer.transferable or
                        not cigar.verfer.verify(cigar.raw, serder.raw)):
                    msg = (f"Failure satisfying exn on cigs for {cigar} route={route} "
                           f"for evt = {serder.said} receiver={serder.ked.get('rp', '')}")
                    logger.info(msg)
                    logger.debug("Exchange message body=\n%s\n", serder.pretty())
                    raise MissingSignatureError(msg)

                validSenderCigars.append(cigar)

        elif not validSenderSourceSeals:
            # Do not escrow unsupported foreign-only evidence as missing sender
            # authentication on routes without an evidence policy.
            if (evidenceVerifier is None and
                    (extraTsgs or extraCigars)):
                msg = (f"Skipped evidence not from aid={sender} route={route} "
                       f"for exn evt={serder.said}")
                logger.info(msg)
                logger.debug("Exchange message body=\n%s\n", serder.pretty())
                raise MissingSignatureError(msg)

            self.escrowPSEvent(serder=serder, tsgs=tsgs, pathed=ptds,
                               cigars=cigars, sourceSeals=sourceSeals,
                               nests=nests)
            msg = (
                f"Failure satisfying exn, no sender authentication for evt = {serder.said} "
                f"on route {route} receiver = {serder.ked.get('rp', '')}")
            logger.info(msg)
            logger.debug("Exchange message body=\n%s\n", serder.pretty())
            raise MissingSignatureError(msg)

        # A sender authenticated above may still carry unsupported foreign
        # evidence, which routes without an evidence policy must reject before
        # persistence.
        if (evidenceVerifier is None and
                (extraTsgs or extraCigars)):
            msg = (f"Skipped evidence not from aid={sender} route={route} "
                   f"for exn evt={serder.said}")
            logger.info(msg)
            logger.debug("Exchange message body=\n%s\n", serder.pretty())
            raise MissingSignatureError(msg)

        (validExtraTsgs,
         validExtraCigars,
         validExtraSourceSeals,
         invalidExtra,
         missingExtra) = verifyAttachments(
             hby=self.hby,
             serder=serder,
             tsgs=extraTsgs,
             cigars=extraCigars,
             sourceSeals=extraSourceSeals,
         )
        if missingExtra:
            # Non-opted routes retain fail-closed behavior.
            if not acceptsMissingEvidence:
                self._raiseMissingKeyState(serder, missingExtra)
            # Request every explicitly referenced missing KEL event.
            self._cueMissingKeyState(missingExtra)
            # Combine parser-level and verifier-level missing coordinates.
            missingEvidence.extend(missingExtra)

        e = Pather(parts=["e"])

        kwa = dict()
        attachments = []
        for p in ptds:
            pattach = bytearray(p)
            pather = Pather(qb64b=pattach, strip=True)
            if pather.startswith(e):
                np = pather.strip(e)
                attachments.append((np, pattach))

        kwa["attachments"] = attachments
        if nests and (route.startswith("/multisig") or route.startswith("/ipex")
                      or route == "/fwd"):
            kwa["nests"] = nests
        if essrs:
            kwa["essr"] = b''.join([texter.raw for texter in essrs])

        if isinstance(serder.seals, str):
            if 'essr' not in kwa:
                raise ValidationError("at least one essr attachment is required")

            essr = kwa['essr']
            dig = serder.seals
            diger = Diger(qb64=dig)
            if not diger.verify(ser=essr):
                raise ValidationError(f"essr diger={diger.qb64} is invalid against content")

        if evidenceVerifier is None:
            # Routes without a policy accept no non-sender evidence.
            acceptedExtras = ([], [], [])
        else:
            # Pass verified extras and invalid status into route policy.
            evidenceKwa = dict(tsgs=validExtraTsgs,
                               cigars=validExtraCigars,
                               sourceSeals=validExtraSourceSeals,
                               invalid=invalidExtra)
            # Preserve older hook signatures unless the route opts in.
            if acceptsMissingEvidence:
                evidenceKwa["missing"] = missingEvidence
            # Let the route select the supplemental factors to retain.
            acceptedExtras = evidenceVerifier(serder=serder, **evidenceKwa)
            # None signals permanent route-level evidence rejection.
            if acceptedExtras is None:
                logger.error("exn evidence for route %s failed behavior verification. said=%s",
                             route, serder.said)
                logger.debug("Exn Event Body=\n%s\n", serder.pretty())
                return False

        # Unpack only the supplemental factors approved by route policy.
        acceptedTsgs, acceptedCigars, acceptedSourceSeals = acceptedExtras
        # Recombine approved extras with authenticated sender signatures.
        tsgs = validSenderTsgs + acceptedTsgs
        cigars = validSenderCigars + acceptedCigars
        sourceSeals = validSenderSourceSeals + acceptedSourceSeals
        # Index each approved transferable endorser.
        endorsers = {prefixer.qb64 for prefixer, _, _, _ in acceptedTsgs}
        # Include each approved non-transferable endorser.
        endorsers.update(cigar.verfer.qb64 for cigar in acceptedCigars)
        # Include each approved source-seal anchorer.
        endorsers.update(prefixer.qb64 for prefixer, _, _ in acceptedSourceSeals)

        # Only opted-in V2 handlers receive the validated sender seal couples;
        # legacy handlers keep their existing verify and handle signatures.
        if validSenderSourceSeals and getattr(behavior, "acceptsSscs", False):
            kwa["sscs"] = [(number, diger)
                           for _, number, diger in validSenderSourceSeals]

        # Perform behavior specific verification, think IPEX chaining requirements
        verifier = getattr(behavior, "verify", None)
        # Isolate verification-only arguments from handler arguments.
        verifyKwa = dict(kwa)
        # Pass selected evidence only to handlers that advertise support.
        if acceptsEvidence:
            # Keep signatures available through route-level authentication.
            verifyKwa["evidence"] = (tsgs, cigars, sourceSeals)
        try:
            if verifier is not None and not verifier(serder=serder, **verifyKwa):
                logger.error("exn event for route %s failed behavior verification. said=%s", route, serder.said)
                logger.debug("Event=\n%s\n", serder.pretty())
                return False
        except MissingChainError as ex:
            # Registry-backed IPEX grants may arrive before the disclosee has
            # fetched the issuer's TEL history from observers. Keep those
            # messages in exchange escrow and cue the app to fetch proof data.
            if not self._claimRound(serder, nests):
                logger.info("Refused Grant said=%s: it can have no DH round here",
                            serder.said)
                return False
            if self.escrowPSEvent(serder=serder, tsgs=tsgs, pathed=ptds,
                                  cigars=cigars, sourceSeals=sourceSeals,
                                  nests=nests):
                self.cues.append(dict(kin="proof", said=serder.said))
            logger.info("Escrowed exchange awaiting proof evidence: said=%s reason=%s",
                        serder.said, ex)
            logger.debug("Exchange message body=\n%s\n", serder.pretty())
            return None

        # Escrow the exchange when a schema is missing
        except MissingSchemaError as ex:
            if not self._claimRound(serder, nests):
                logger.info("Refused Grant said=%s: it can have no DH round here",
                            serder.said)
                return False

            # Get the missing schema SAID
            schema = ex.args[0]

            # Store the exchange and its evidence
            stored = self.escrowMSEvent(
                serder=serder, schema=schema, tsgs=tsgs, pathed=ptds,
                cigars=cigars, sourceSeals=sourceSeals, nests=nests)

            # Request each new schema once
            if stored:
                self.cues.append(dict(
                    kin="query",
                    q=dict(r="schema", said=schema),
                ))
            logger.info("Escrowed exchange %s awaiting schema %s",
                        serder.said, schema)
            logger.debug("Exchange message body=\n%s\n", serder.pretty())
            return None

        # Always persist events
        # Persist only sender authentication and policy-approved extras.
        self.logEvent(serder, ptds, tsgs, cigars, essrs,
                      sourceSeals=sourceSeals, nests=nests,
                      endorsers=endorsers)
        self.cues.append(dict(kin="saved", said=serder.said))

        # Execute any behavior specific handling, not sure if this should be different than verify
        try:
            behavior.handle(serder=serder, **kwa)
        except AttributeError:
            if behavior is None:
                logger.info("No handler registered for %s; stored SAID=%s", route, serder.said)
            else:
                logger.debug("Behavior for %s does not have handle for SAID=%s", route, serder.said)
            logger.debug("Event=\n%s\n", serder.pretty())

        return True

    def processEscrow(self):
        """ Process all escrows for `exn` messages, then each route handler's own escrow.

        A handler that keeps accepted exchanges pending for later local work
        (for example ``acdc.salting.RegistryRoot``) opts in by defining
        ``processEscrows``.
        """
        self.processEscrowPartialSigned()
        self.processEscrowMissingSchema()
        for handler in {id(handler): handler for handler in self.routes.values()}.values():
            processEscrows = getattr(handler, "processEscrows", None)
            if processEscrows is not None:
                processEscrows()

    def _storeEscrowEvidence(self, serder, tsgs, cigars, sourceSeals):
        """Persist exchange authentication evidence for later replay."""
        dig = serder.said
        for prefixer, seqner, ssaider, sigers in tsgs:
            quadkeys = (dig, prefixer.qb64,
                        f"{seqner.sn:032x}", ssaider.qb64)
            for siger in sigers:
                self.hby.db.esigs.add(keys=quadkeys, val=siger)
        for cigar in cigars:
            self.hby.db.ecigs.add(keys=(dig,), val=(cigar.verfer, cigar))
        for prefixer, number, diger in sourceSeals:
            self.hby.db.ests.add(keys=(dig, prefixer.qb64),
                                 val=(number, diger))

    def _escrowEvent(self, serder, keys, escrow, dater, tsgs, pathed,
                     cigars=None, sourceSeals=None, nests=None):
        """Persist one retryable exchange and all evidence needed to replay it."""
        dig = serder.said

        # Skip an accepted exchange
        if self.hby.db.exns.get(keys=(dig,)) is not None:
            return False

        cigars = cigars or []
        sourceSeals = sourceSeals or []

        # Store the authentication evidence
        self._storeEscrowEvidence(serder=serder, tsgs=tsgs,
                                  cigars=cigars,
                                  sourceSeals=sourceSeals)

        # Freeze the PSE deadline once; retransmission must not extend it.
        # Older receipt-time rows expire conservatively after this transition.
        if dater is not None:
            dater.put(keys=keys, val=Dater(dts=helping.toIso8601(
                self._partialSignedDeadline(serder))))
        self.hby.db.epath.pin(keys=(dig,), vals=[bytes(p) for p in pathed])
        if nests:
            self.hby.db.enst.pin(
                keys=(dig,),
                vals=[bytes(serializeParsedSubstream(nest)) for nest in nests],
            )
        return escrow.put(keys=keys, val=serder)

    @staticmethod
    def _isV2Grant(serder):
        return serder.pvrsn.major >= 2 and serder.ked["r"] == "/ipex/grant"

    def _removeEscrowDeadline(self, serder, dater):
        """Remove cleanup timing when its corresponding escrow no longer needs it."""
        dig = serder.said
        schemaPending = any(self.hby.db.emse.getTopItemIter(keys=(dig,)))
        if dater is self.hby.db.emsd and schemaPending:
            return
        dater.rem(keys=(dig,))

    @staticmethod
    def _leavesRegistryToDh(grant, nests):
        """Report whether a Grant leaves a credential's registry update to a DH round.

        True for a nested credential that the Grant's sender issues to its
        recipient without an opening. The Grant alone tells, so this does not
        depend on which registry events have arrived.
        """
        for nest in nests or []:
            nest = nest if isinstance(nest, dict) else vars(nest)
            acdc = nest["serder"]
            betweenParties = (acdc.sad.get("rd") and acdc.israid == grant.pre
                              and acdc.iseaid == grant.ked.get("ri"))
            opened = nest.get("bsqs") or nest.get("bsss")
            if betweenParties and not opened:
                return True
        return False

    def _claimRound(self, serder, nests):
        """Give an authenticated Grant the DH round of its exchange, if none has it.

        Two Grants may answer one Apply or Agree and so share the exchange ID
        that names the one DH query and the one reply. The first Grant keeps
        the round, also after the round ended. Returns False when another
        Grant has the round of a local party, when no party is local, or when
        too many Grants wait here already. The caller then stores nothing.
        """
        deadline = self.exchangeDeadline(serder)
        if deadline is None or not self._leavesRegistryToDh(serder, nests):
            return True  # No DH round can run under this message.
        xid = serder.said if serder.ilk == Ilks.xip else serder.ked["x"]
        rounds = self.hby.db.dhrd
        local = [aid for aid in (serder.pre, serder.ked.get("ri")) if aid in self.hby.habs]
        if not local:
            return False  # Nobody here can run or end this round.
        owners = {aid: rounds.get(keys=(aid, xid)) for aid in local}
        if any(owner is not None and owner.grant != serder.said for owner in owners.values()):
            return False
        isNewcomer = any(owner is None for owner in owners.values())
        isRemote = serder.pre not in self.hby.habs
        if isNewcomer and isRemote and not self._hasRoom(serder.pre):
            return False
        for aid, owner in owners.items():
            if owner is None:
                rounds.put(keys=(aid, xid), val=DhkeRoundRecord(
                    grant=serder.said, due=helping.toIso8601(deadline)))
        return True

    def _hasRoom(self, sender):
        """Report whether one more blind-share Grant of ``sender`` may wait here."""
        senders = [grant.pre for grant in self._waitingGrants()]
        isSenderFull = senders.count(sender) >= MaxWaitingGrantsPerSender
        isStoreFull = len(senders) >= MaxWaitingGrants
        return not isSenderFull and not isStoreFull

    def _waitingGrants(self):
        """Yield each stored Grant to a local recipient that has not replied in its DH round.

        A Grant waits in the escrow of missing proofs, or in that of missing
        schemas while the schema of its credential is unknown here.
        """
        db = self.hby.db
        for (aid, _), stored in db.dhrd.getTopItemIter():
            isAnswered = bool(stored.reply or stored.proposal)
            isEnded = (db.erpy.get(keys=(stored.grant,)) is not None
                       or helping.nowUTC() >= helping.fromIso8601(stored.due))
            if isAnswered or isEnded:
                continue
            escrowed = [db.epse.get(keys=(stored.grant,)),
                        *(grant for _, grant in db.emse.getTopItemIter(keys=(stored.grant, "")))]
            grant = next((grant for grant in escrowed if grant is not None), None)
            if grant is not None and grant.pre != aid:
                yield grant

    def exchangeDeadline(self, serder):
        """Return the original authenticated v2 Grant deadline, without writes.

        The exact accepted KRAM transaction row owns exchange validity (xdt + xl).
        Missing receipt evidence returns None, including KRAM-off processing;
        signature escrow timing never authorizes DH or Unblind. The returned
        timezone-aware datetime may already be expired; callers enforce it.
        """
        if not self._isV2Grant(serder):
            return None
        xid = serder.said if serder.ilk == Ilks.xip else serder.ked.get("x")
        if not xid:
            return None
        cache = self.hby.db.kramTMSC.get(keys=(serder.pre, xid, serder.said))
        if cache is None or not cache.rdt:
            return None
        return (helping.fromIso8601(cache.xdt)
                + datetime.timedelta(milliseconds=cache.xl))

    def chainDeadline(self, serder):
        """Return when the v2 exchange holding ``serder`` expires, without writes.

        Public read-only accessor for any message in a transactioned v2
        exchange chain (for example an IPEX apply, offer, agree or grant). It
        follows ``p`` through saved exchange messages to the chain opener and
        returns the opener's KRAM exchange window end, xdt + xl, as
        ``exchangeDeadline`` derives it. The opener's accepted KRAM
        transaction row supplies xdt and xl while it exists. Once pruned, or
        for an opener this Habery sent, xdt is the opener's own ``dt`` and xl
        comes from the configured KRAM policy for the opener's route.

        This is display/expiry evidence only: it authorizes neither DH nor
        Unblind (``exchangeDeadline`` owns Grant authorization), and it does
        not check whether KRAM is enabled.

        Parameters:
            serder (SerderKERI): a v2 ``xip`` or transactioned ``exn``.

        Returns:
            datetime.datetime | None: timezone-aware deadline, possibly past,
                or None for a non-transactioned or v1 message, a broken or
                cyclic chain, or no KRAM policy for the opener's route.
        """
        from ..core.kraming import fetchCacheType
        seen = set()
        while serder.ked.get("p"):
            if serder.said in seen:
                return None
            seen.add(serder.said)
            serder = self.hby.db.exns.get(keys=(serder.ked["p"],))
            if serder is None:
                return None
        if serder.pvrsn.major < 2 or serder.ilk not in (Ilks.xip, Ilks.exn):
            return None
        xid = serder.said if serder.ilk == Ilks.xip else serder.ked.get("x")
        if not xid or not serder.stamp:
            return None
        cache = self.hby.db.kramTMSC.get(keys=(serder.pre, xid, serder.said))
        if cache is not None and cache.rdt:
            return (helping.fromIso8601(cache.xdt)
                    + datetime.timedelta(milliseconds=cache.xl))
        try:
            record = fetchCacheType(self.hby.db, serder.ilk, serder.route)
        except KramError:
            return None
        return (helping.fromIso8601(serder.stamp)
                + datetime.timedelta(milliseconds=record.xl))

    def _partialSignedDeadline(self, serder):
        """Bound escrow cleanup by KRAM validity or the local PSE timeout."""
        return (self.exchangeDeadline(serder)
                or helping.nowUTC() + datetime.timedelta(seconds=self.TimeoutPSE))

    def escrowPSEvent(self, serder, tsgs, pathed, cigars=None,
                      sourceSeals=None, nests=None):
        """ Escrow event that does not have enough signatures.

        Parameters:
            serder (Serder): instance of event
            tsgs (list): quadlet of prefixer seqner, saider, sigers
            pathed (list): list of bytes of attached paths
            cigars (list | None): nontransferable signatures to preserve
            sourceSeals (list | None): source seal triples to preserve
            nests (list | None): parsed V2 nested substreams to preserve

        """
        dig = serder.said
        return self._escrowEvent(
            serder=serder,
            keys=(dig,),
            escrow=self.hby.db.epse,
            dater=self.hby.db.epsd,
            tsgs=tsgs,
            pathed=pathed,
            cigars=cigars,
            sourceSeals=sourceSeals,
            nests=nests,
        )

    def escrowMSEvent(self, serder, schema, tsgs, pathed, cigars=None,
                      sourceSeals=None, nests=None):
        """Escrow an exchange until its declared ACDC schema is available."""
        Saider(qb64=schema)
        dig = serder.said
        stored = self._escrowEvent(
            serder=serder,
            keys=(dig, schema),
            escrow=self.hby.db.emse,
            dater=None,
            tsgs=tsgs,
            pathed=pathed,
            cigars=cigars,
            sourceSeals=sourceSeals,
            nests=nests,
        )

        # Keep one deadline for all missing schemas in this exchange
        if stored and self.hby.db.emsd.get(keys=(dig,)) is None:
            expiry = helping.nowUTC() + datetime.timedelta(seconds=self.TimeoutMSE)
            xid = serder.said if serder.ilk == Ilks.xip else serder.ked.get("x")
            if xid:
                cache = self.hby.db.kramTMSC.get(
                    keys=(serder.pre, xid, dig))
                if cache is not None:
                    expiry = (helping.fromIso8601(cache.xdt)
                              + datetime.timedelta(milliseconds=cache.pxl))
            self.hby.db.emsd.put(
                keys=(dig,), val=Dater(dts=helping.toIso8601(expiry)))

        return stored

    def processEscrowPartialSigned(self):
        """ Process escrow of partially signed messages"""
        self._replayEscrowType(
            escrow=self.hby.db.epse,
            dater=self.hby.db.epsd,
            label="partially signed",
        )

    def processEscrowMissingSchema(self):
        """Process exchanges waiting for an ACDC schema."""
        self._replayEscrowType(
            escrow=self.hby.db.emse,
            dater=self.hby.db.emsd,
            label="missing schema",
        )

    def _replayEscrowType(self, escrow, dater, label):
        """Replay every exchange in one specified escrow category."""
        sharedDate = escrow is self.hby.db.emse
        for escrowKeys, serder in escrow.getTopItemIter():
            dig = escrowKeys[0]
            dateKeys = (dig,)
            if self.hby.db.exns.get(keys=(dig,)) is not None:
                escrow.rem(keys=escrowKeys)
                self._removeEscrowDeadline(serder, dater)
                continue

            try:
                tsgs = []
                klases = (Prefixer, Number, Saider)
                args = ("qb64", "snh", "qb64")
                sigers = []

                dtnow = helping.nowUTC()
                deadline = dater.get(keys=dateKeys)
                if deadline is None:
                    raise ValidationError("Missing exn escrowed event datetime "
                                          f"at dig = {dig}.")

                dte = deadline.datetime
                stale = dtnow > dte
                if not sharedDate and serder.ked["r"] == "/ipex/grant":
                    stale = dtnow >= dte
                if stale:
                    # escrow stale so raise ValidationError which unescrows below
                    raise ValidationError("Stale exn event escrow "
                                          f"at dig = {dig}.")

                old = None  # empty keys
                for sigKeys, siger in self.hby.db.esigs.getTopItemIter(keys=(dig, "")):
                    quad = sigKeys[1:]
                    if quad != old:  # new tsg
                        if sigers:  # append tsg made for old and sigers
                            prefixer, seqner, saider = helping.klasify(sers=old, klases=klases, args=args)

                            tsgs.append((prefixer, seqner, saider, sigers))
                            sigers = []
                        old = quad
                    sigers.append(siger)
                if sigers and old:
                    prefixer, seqner, saider = helping.klasify(sers=old, klases=klases, args=args)
                    tsgs.append((prefixer, seqner, saider, sigers))

                pathed = [bytearray(p.encode("utf-8")) for p in self.hby.db.epath.get(keys=(dig,))]
                essrs = [texter for texter in self.hby.db.essrs.get(keys=(dig,))]
                cigars = []
                for verfer, cigar in self.hby.db.ecigs.get(keys=(dig,)):
                    cigar.verfer = verfer
                    cigars.append(cigar)
                sourceSeals = []
                for sealKeys, (number, diger) in self.hby.db.ests.getTopItemIter(
                        keys=(dig, "")):
                    sourceSeals.append((Prefixer(qb64=sealKeys[1]), number, diger))
                nests = loadParsedNestedSubstreams(self.hby, dig)

                # The same stores hold escrowed and accepted evidence. Remove
                # the temporary branches so processEvent writes back only the
                # evidence that passes current verification and policy.
                self.hby.db.esigs.trim(keys=(dig, ""))
                self.hby.db.ecigs.rem(keys=(dig,))
                self.hby.db.ests.trim(keys=(dig, ""))
                result = self.processEvent(serder=serder, tsgs=tsgs, cigars=cigars,
                                           ptds=pathed,
                                           essrs=essrs, ssts=sourceSeals, nests=nests)

            except MissingSignatureError as ex:
                self._storeEscrowEvidence(serder=serder, tsgs=tsgs,
                                          cigars=cigars,
                                          sourceSeals=sourceSeals)
                if (escrow is self.hby.db.emse and
                        self.hby.db.epse.get(keys=(dig,)) is not None):
                    escrow.rem(keys=escrowKeys)
                    self._removeEscrowDeadline(serder, dater)
                if logger.isEnabledFor(logging.TRACE):
                    logger.trace("Exchange %s unescrow failed: %s\n",
                                 label, ex.args[0])
                    logger.debug("Event body=\n%s\n", serder.pretty())
            except Exception as ex:
                saved = self.hby.db.exns.get(keys=(dig,)) is not None
                escrow.rem(keys=escrowKeys)
                self._removeEscrowDeadline(serder, dater)
                pending = (self.hby.db.epse.get(keys=(dig,)) is not None
                           or any(self.hby.db.emse.getTopItemIter(keys=(dig,))))
                if not saved and not pending:
                    self.hby.db.esigs.trim(keys=(dig, ""))
                    self.hby.db.ecigs.rem(keys=(dig,))
                    self.hby.db.ests.trim(keys=(dig, ""))
                    self.hby.db.epath.rem(keys=(dig,))
                    self.hby.db.enst.rem(keys=(dig,))
                if logger.isEnabledFor(logging.DEBUG):
                    logger.exception("Exchange %s unescrowed: %s",
                                     label, ex.args[0])
                else:
                    logger.error("Exchange %s unescrowed: %s",
                                 label, ex.args[0])
            else:
                if result is None:
                    moved = False
                    if escrow is self.hby.db.epse:
                        moved = any(self.hby.db.emse.getTopItemIter(keys=(dig,)))
                    else:
                        moved = self.hby.db.epse.get(keys=(dig,)) is not None
                        moved = moved or any(
                            other != escrowKeys
                            for other, _ in self.hby.db.emse.getTopItemIter(
                                keys=(dig,))
                        )
                    if moved:
                        escrow.rem(keys=escrowKeys)
                        self._removeEscrowDeadline(serder, dater)
                    if logger.isEnabledFor(logging.TRACE):
                        logger.trace("Exchange %s unescrow still pending: said=%s",
                                     label, serder.said)
                    continue

                saved = self.hby.db.exns.get(keys=(dig,)) is not None
                escrow.rem(keys=escrowKeys)
                self._removeEscrowDeadline(serder, dater)
                pending = (self.hby.db.epse.get(keys=(dig,)) is not None
                           or any(self.hby.db.emse.getTopItemIter(keys=(dig,))))
                if not saved and not pending:
                    self.hby.db.esigs.trim(keys=(dig, ""))
                    self.hby.db.ecigs.rem(keys=(dig,))
                    self.hby.db.ests.trim(keys=(dig, ""))
                    self.hby.db.epath.rem(keys=(dig,))
                    self.hby.db.enst.rem(keys=(dig,))
                    logger.info("Exchanger unescrow rejected exchange: said=%s", serder.said)
                    continue
                logger.info("Exchanger %s unescrow succeeded: said=%s",
                            label, serder.said)
                logger.debug("Event=\n%s\n", serder.pretty())

    def logEvent(self, serder, pathed=None, tsgs=None, cigars=None, essrs=None,
                 sourceSeals=None, nests=None, endorsers=None):
        """Retain the first accepted disclosure and accumulate verified authentication.

        Pending evidence is provisional until first acceptance. Later accepted
        deliveries cannot replace paths/nests; a distinct exchange has its own
        view. Route re-verification and its exrs registry-state refresh remain
        handler-owned, without freezing current KEL or TEL knowledge.
        """
        dig = serder.said
        pdig = serder.ked.get('p', '')
        pathed = pathed or []
        tsgs = tsgs or []
        cigars = cigars or []
        essrs = essrs or []
        sourceSeals = sourceSeals or []
        # Normalize the optional reverse-index input.
        endorsers = endorsers or []

        escrowed = (self.hby.db.exns.get(keys=(dig,)) is None and
                    self.hby.db.epse.get(keys=(dig,)) is not None)
        if escrowed:
            self.hby.db.esigs.trim(keys=(dig, ""))
            self.hby.db.ecigs.rem(keys=(dig,))
            self.hby.db.ests.trim(keys=(dig, ""))

        for prefixer, seqner, ssaider, sigers in tsgs:
            quadkeys = (serder.said, prefixer.qb64,
                        f"{seqner.sn:032x}", ssaider.qb64)
            for siger in sigers:
                self.hby.db.esigs.add(keys=quadkeys, val=siger)
        for cigar in cigars:
            self.hby.db.ecigs.add(keys=(dig,), val=(cigar.verfer, cigar))

        exnDiger = Diger(qb64=serder.said)
        if self.hby.db.exns.get(keys=(dig,)) is None:
            # An accepted empty set replaces provisional rows too; pin([]) does not.
            self.hby.db.epath.rem(keys=(dig,))
            self.hby.db.enst.rem(keys=(dig,))
            self.hby.db.epath.pin(keys=(dig,), vals=[bytes(p) for p in pathed])
            self.hby.db.enst.pin(keys=(dig,),
                                 vals=[bytes(serializeParsedSubstream(nest))
                                       for nest in nests or []])
        for texter in essrs:
            self.hby.db.essrs.add(keys=(dig,), val=texter)
        for prefixer, number, diger in sourceSeals:
            self.hby.db.ests.add(keys=(serder.said, prefixer.qb64),
                                 val=(number, diger))

        # Only behavior-approved non-sender endorsements enter this durable
        # reverse index; sender authentication and escrow evidence do not.
        # Add one Grant SAID entry under each accepted endorser AID.
        for endorser in endorsers:
            self.hby.db.eidx.add(keys=(endorser,), val=exnDiger)
        if pdig:
            self.hby.db.erpy.pin(keys=(pdig,), val=exnDiger)

        self.hby.db.exns.put(keys=(dig,), val=serder)
        if escrowed:
            self.hby.db.epse.rem(dig)
            self._removeEscrowDeadline(serder, self.hby.db.epsd)

    def reverifyGrant(self, said, *, nests=None):
        """Recheck an accepted V2 Grant against current evidence without writes.

        Return (Grant, checked nests, v2 IPEX verdict, observed states).
        Optional proof-augmented nests must preserve every exact retained node
        body, count and order. Candidate checks retain no proofs or observations.
        Saved completion and old exrs are not verification. The ordinary IPEX
        path rechecks stored authentication, disclosure and current issuer TEL;
        presentation source cutoffs remain the original KRAM acceptance time.
        This is neither historical-prefix verification nor live auxiliary
        authorization: it does not extend a deadline, reopen IPEX, or permit DH.
        Missing context dependencies retain their own exceptions.
        """
        serder = self.hby.db.exns.get(keys=(said,))
        if (serder is None or serder.said != said or serder.pvrsn != Vrsn_2_0
                or not self._isV2Grant(serder)):
            raise ValidationError("current recheck requires an accepted V2 Grant")
        handler = self.handlerFor(serder)
        if not callable(getattr(handler, "_verifyResult", None)):
            raise ValidationError("current recheck requires the v2 IPEX handler")
        tsgs, cigars = verify(self.hby, serder)
        seals = [(Prefixer(qb64=keys[1]), number, diger)
                 for keys, (number, diger) in self.hby.db.ests.getTopItemIter(
                     keys=(said, ""))]
        retained = loadParsedNestedSubstreams(self.hby, said)
        if nests is None:
            nests = retained
        else:
            nests = list(nests)
            if tuple(nest.serder.raw for nest in nests) != tuple(nest.serder.raw for nest in retained):
                raise ValidationError("candidate proof view differs from the exact retained Grant nodes")
        verdict, records = handler._verifyResult(
            serder, nests=nests, retained=True,
            sscs=[(number, diger) for pre, number, diger in seals if pre.qb64 == serder.pre],
            evidence=(tsgs, cigars, seals))
        return serder, nests, verdict, records

    def presentationContext(self, said, *, xid, sender, recipient):
        """Read a live, authenticated Grant's exact retained presentation scope.

        Accepted or pending presence is not authorization. Reverify stored
        authentication and shared disclosure rules before returning
        (Grant, retained nests, registry -> selected node SAIDs). A Grant without
        accepted KRAM lifetime evidence is unavailable. This lookup
        changes no stores and cannot authorize admission or fresh-root DH.
        """
        accepted = self.hby.db.exns.get(keys=(said,))
        serder = accepted or self.pending(said)
        deadline = self.exchangeDeadline(serder) if serder is not None else None
        handler = self.routes.get("/ipex/grant")
        if (serder is None or deadline is None or handler is None
                or not self._isV2Grant(serder)
                or serder.pre != sender or serder.ked.get("ri") != recipient
                or (serder.said if serder.ilk == Ilks.xip else serder.ked.get("x")) != xid
                or self.hby.db.erpy.get(keys=(said,)) is not None
                or helping.nowUTC() >= deadline):
            return None
        try:
            tsgs, cigars = verify(self.hby, serder)
            seals = [(Prefixer(qb64=keys[1]), number, diger)
                     for keys, (number, diger) in self.hby.db.ests.getTopItemIter(
                         keys=(said, ""))]
            nests = loadParsedNestedSubstreams(self.hby, said)
            registries = handler.presentationContext(
                serder, nests=nests, retained=accepted is not None,
                sscs=[(number, diger) for pre, number, diger in seals if pre.qb64 == sender],
                evidence=(tsgs, cigars, seals))
        except (ValidationError, MissingChainError, MissingSchemaError,
                MissingSenderKeyStateError):
            return None
        return (serder, nests, registries) if registries else None

    def pendingGrant(self, said, *, xid, sender, recipient):
        """Read an authenticated, live pending issuance Grant and registry scope.

        The operation owner supplies its exact Grant and parties. Escrow presence
        is not authentication: verify all retained sender evidence afresh, then
        apply the route's shared context and fresh-registry checks. This lookup
        neither accepts the Grant nor changes authentication/escrow stores.
        Returns (serder, registries), or None when unavailable or unauthorized.
        """
        serder = self.pending(said)
        deadline = self.exchangeDeadline(serder) if serder is not None else None
        handler = self.routes.get("/ipex/grant")
        if (serder is None or deadline is None or handler is None
                or serder.ked["r"] != "/ipex/grant"
                or serder.pre != sender or serder.ked.get("ri") != recipient
                or (serder.said if serder.ilk == Ilks.xip else serder.ked.get("x")) != xid
                or self.hby.db.exns.get(keys=(said,)) is not None
                or self.hby.db.erpy.get(keys=(said,)) is not None
                or helping.nowUTC() >= deadline):
            return None
        try:
            tsgs, cigars = verify(self.hby, serder)
            seals = [(Prefixer(qb64=keys[1]), number, diger)
                     for keys, (number, diger) in self.hby.db.ests.getTopItemIter(
                         keys=(said, ""))]
            registries = handler.pendingGrant(
                serder, nests=loadParsedNestedSubstreams(self.hby, said),
                sscs=[(number, diger) for pre, number, diger in seals if pre.qb64 == sender],
                evidence=(tsgs, cigars, seals))
        except (ValidationError, MissingChainError, MissingSchemaError,
                MissingSenderKeyStateError):
            return None
        return (serder, registries) if registries else None

    def lead(self, hab, said, *, pendingPresentation=False):
        """ Determines is current member represented by hab is the lead of an exn message

        Lead is the lowest verified sender signing index at its referenced
        establishment event, resolved through the member's historical contribution.
        An explicit pending-presentation fallback requires live v2 IPEX context.
        This determines election eligibility, not standalone send authorization;
        callers must approve their complete selected disclosure scope separately.

        Parameters:
            hab (Hab): Habitat for sending of exchange message represented by SAID
            said (str): qb64 SAID of exchange message
            pendingPresentation (bool): opt into an authenticated live pending
                presentation only when no accepted exchange exists

        Returns:
            bool: True means hab is the lead"""
        from ..app import GroupHab, SignifyGroupHab

        if not isinstance(hab, (GroupHab, SignifyGroupHab)):
            return True

        serder = self.hby.db.exns.get(keys=(said,))
        if serder is None and pendingPresentation:
            candidate = self.pending(said)
            if candidate is not None and candidate.pre == hab.pre:
                context = self.presentationContext(said,
                    xid=candidate.said if candidate.ilk == Ilks.xip else candidate.ked.get('x'),
                    sender=candidate.pre, recipient=candidate.ked.get('ri'))
                if context is not None:
                    serder = candidate
        if serder is None or serder.pre != hab.pre:
            return False
        try:
            tsgs, _ = verify(self.hby, serder)
            for prefixer, number, diger, sigers in tsgs:
                if prefixer.qb64 != hab.pre:
                    continue
                # Preserve the first-reference ordering after filtering the sender.
                _, verfers = self.hby.db.resolveVerifiers(
                    pre=hab.pre, sn=number.sn, dig=diger.qb64)
                contribution = hab.mhab.kever.fetchLatestContribTo(verfers=verfers)
                return (contribution is not None and
                        contribution[1] == min(siger.index for siger in sigers))
        except (MissingSignatureError, ValidationError):
            return False
        return False

    def complete(self, said):
        """

        Parameters:
            said (str): qb64 said of exchange message to check status

        Returns:
            bool: True means exchange message is has been saved"""
        serder = self.hby.db.exns.get(keys=(said,))
        if not serder:
            return False
        else:
            if serder.said != said:
                raise ValidationError(f"invalid exchange escrowed event {serder.said}-{said}")

        return True



def exchangeOld(*,
             sender="",
             receiver="",
             xid="",
             prior="",
             route="",
             modifiers=None,
             attributes=None,
             diger=None,
             embeds=None,
             stamp=None,
             version=Version,
             pvrsn=None,
             gvrsn=None,
             kind=Kinds.json,):
    """ Create an `exn` message with the specified route and payload

    Parameters:
        sender (str): qb64 of sender identifier (AID)
        receiver (str): qb64 of receiver identifier (AID)
        xid (str): qb64 of exchange ID which is SAID of exchange inception 'xip'
            if any
        prior (str): qb64 of prior exchange event including 'xip" if any
        route (str):  '/' delimited path identifier of data flow handler
            (behavior) to processs the reply if any (equivalent of
            url path to resource)
        modifiers (dict): modifiers field map (equvalent of http query string)
        attributes (dict): attributes field map (payload body)
        stamp (str):  date-time-stamp RFC-3339 profile of ISO-8601 datetime of
            creation of message or data, default is now.
        version (Versionage): KERI protocol default version if psvrsn is None
        pvrsn (Versionage): KERI protocol version
        gvrsn (Versionage): CESR Genus version for attachment group codes or
            nesting group code (useful when serder.gvrsn < 2)
            gvrsn = max(svrsn, gvrsn) where svrsn = serder.gvrsn
                if serder.gvrsn else serder.pvrsn
        kind (str): serialization for key event message
            one of Kinds ("json","cbor","mgpk","cesr")
        diger (Diger): qb64 digest of attributes section (payload)
        embeds (dict): named embeded KERI event CESR stream with attachments"""
    pvrsn = pvrsn if pvrsn is not None else version
    vs = versify(pvrsn=pvrsn, kind=kind, size=0, gvrsn=gvrsn)

    #ilk = Ilks.exn
    #dt = stamp if stamp is not None else helping.nowIso8601()
    #xid = xid if xid is not None else ""
    #p = prior if prior is not None else ""
    #ri = receiver if receiver is not None else ""
    #modifiers = modifiers if modifiers is not None else {}

    end = bytearray()

    if pvrsn.major == Vrsn_1_0.major:
        embeds = embeds if embeds is not None else {}
        e = dict()
        for label, msg in embeds.items():
            serder = Serder(raw=msg)
            e[label] = serder.sad
            atc = bytes(msg[serder.size:])
            if not atc:
                continue

            pathed = bytearray()
            pather = Pather(parts=["e", label])
            pathed.extend(pather.qb64b)
            pathed.extend(atc)
            if len(pathed) // 4 < 4096:
                end.extend(Counter(Codens.PathedMaterialCouples,
                                   count=(len(pathed) // 4),
                                          version=Vrsn_1_0).qb64b)
            else:
                end.extend(Counter(Codens.BigPathedMaterialCouples,
                                   count=(len(pathed) // 4),
                                          version=Vrsn_1_0).qb64b)
            end.extend(pathed)

        if e:
            e["d"] = ""
            _, e = Saider.saidify(sad=e, label=Saids.d)

        if diger is None:
            #attrs = dict()
            if receiver:  # not (empty or None)
                attributes = attributes if attributes is not None else {}
                attributes['i'] = receiver
                #attrs['i'] = receiver
            #attrs |= attributes

        else:
            # only in v1 exn can the attributes field 'a' be either a said or
            # a field map.  In v2 it must be a field map.
            attributes = diger.qb64  # SAID of ESSR encrypted attachment

        sad = dict(v=vs,
                   t=Ilks.exn,
                   d="", # computed by SerderKERI init
                   i=sender if sender is not None else "",
                   rp=receiver if receiver is not None else "",
                   p=prior if prior is not None else "",
                   dt=stamp if stamp is not None else helping.nowIso8601(),
                   r=route if route is not None else "",
                   q=modifiers if modifiers is not None else {},  # q field required
                   a=attributes if attributes is not None else {},
                   e=e)
    else:
        if end or diger:
            raise ValueError(f"Invalid diger or embeds not supported in "
                             f"version {pvrsn.major} exchange")

        sad = dict(v=vs,
                   t=Ilks.exn,
                   d="",  # computed by SerderKERI init
                   i=sender if sender is not None else "",
                   ri=receiver if receiver is not None else "",
                   x=xid if xid is not None else "",
                   p=prior if prior is not None else "",
                   dt=stamp if stamp is not None else helping.nowIso8601(),
                   r=route if route is not None else "",
                   q=modifiers if modifiers is not None else {},  # q field required
                   a=attributes if attributes is not None else {}
                   )

    return SerderKERI(sad=sad, makify=True)  # return serialized ked
    #return SerderKERI(sad=sad, makify=True), end  # return serialized ked


def specialExchange(*,
             sender="",
             receiver="",
             xid="",
             prior="",
             route="",
             modifiers=None,
             attributes=None,
             diger=None,
             embeds=None,
             stamp=None,
             version=Vrsn_1_0,
             pvrsn=None,
             gvrsn=None,
             kind=Kinds.json,):
    """Create an `exn` with either an ESSR attachment or embeds with path
    attachment as determined by the presence of diger or embeds parameters
    repectively

    Parameters:
        sender (str): qb64 of sender identifier (AID)
        receiver (str): qb64 of receiver identifier (AID)
        xid (str): qb64 of exchange ID which is SAID of exchange inception 'xip'
            if any
        prior (str): qb64 of prior exchange event including 'xip" if any
        route (str):  '/' delimited path identifier of data flow handler
            (behavior) to processs the reply if any (equivalent of
            url path to resource)
        modifiers (dict): modifiers field map (equvalent of http query string)
        attributes (dict): attributes field map (payload body)
        stamp (str):  date-time-stamp RFC-3339 profile of ISO-8601 datetime of
            creation of message or data, default is now.
        version (Versionage): KERI protocol default version if psvrsn is None
        pvrsn (Versionage): KERI protocol version
        gvrsn (Versionage): CESR Genus version for attachment group codes or
            nesting group code (useful when serder.gvrsn < 2)
            gvrsn = max(svrsn, gvrsn) where svrsn = serder.gvrsn
                if serder.gvrsn else serder.pvrsn
        kind (str): serialization for key event message
            one of Kinds ("json","cbor","mgpk","cesr")
        diger (Diger): qb64 digest of attributes section (payload)
        embeds (dict): named embeded KERI event CESR stream with attachments

    Returns:
        embedded (SerderKeri, bytearray): of form (exchange, attachments) where
        exchange: serder of exchange message and atc is serialized path
            attachments of embeds"""
    pvrsn = pvrsn if pvrsn is not None else version
    vs = versify(pvrsn=pvrsn, kind=kind, size=0, gvrsn=gvrsn)

    #ilk = Ilks.exn
    #dt = stamp if stamp is not None else helping.nowIso8601()
    #xid = xid if xid is not None else ""
    #p = prior if prior is not None else ""
    #ri = receiver if receiver is not None else ""
    #modifiers = modifiers if modifiers is not None else {}

    if pvrsn.major == Vrsn_1_0.major:
        end = bytearray()
        embeds = embeds if embeds is not None else {}
        e = dict()

        for label, msg in embeds.items():
            serder = Serder(raw=msg)
            e[label] = serder.sad
            atc = bytes(msg[serder.size:])
            if not atc:
                continue

            pathed = bytearray()
            pather = Pather(parts=["e", label])
            pathed.extend(pather.qb64b)
            pathed.extend(atc)
            if len(pathed) // 4 < 4096:
                end.extend(Counter(Codens.PathedMaterialCouples,
                                          count=(len(pathed) // 4),
                                          version=Vrsn_1_0).qb64b)
            else:
                end.extend(Counter(Codens.BigPathedMaterialCouples,
                                          count=(len(pathed) // 4),
                                          version=Vrsn_1_0).qb64b)
            end.extend(pathed)

        if e:
            e["d"] = ""
            _, e = Saider.saidify(sad=e, label=Saids.d)


        if diger is None:
            if receiver:  # not (empty or None)
                attributes = attributes if attributes is not None else {}
                attributes['i'] = receiver

        else:
            # only in v1 exn can the attributes field 'a' be either a said or
            # a field map.  In v2 it must be a field map.
            attributes = diger.qb64  # SAID of ESSR encrypted attachment

        sad = dict(v=vs,
                   t=Ilks.exn,
                   d="",  # computed by SerderKERI init
                   i=sender if sender is not None else "",
                   rp=receiver if receiver is not None else "",
                   p=prior if prior is not None else "",
                   dt=stamp if stamp is not None else helping.nowIso8601(),
                   r=route if route is not None else "",
                   q=modifiers if modifiers is not None else {},  # q field required
                   a=attributes if attributes is not None else {},
                   e=e)
    else:
        raise ValueError(f"Invalid specialExchange not supported in version"
                             f" {pvrsn.major} exchange")


    return SerderKERI(sad=sad, makify=True), end  # return serialized ked


def cloneMessage(hby, said):
    """ Load and verify signatures on message exn

    Parameters:
        hby (Habery): database environment from which to clone message
        said (str): qb64 SAID of message exn to load

    Returns:
        tuple: (serder, list) of message exn and pathed signatures on embedded attachments"""
    exn = hby.db.exns.get(keys=(said,))
    if exn is None:
        return None, None

    verify(hby=hby, serder=exn)

    pathed = dict()
    e = Pather(parts=["e"])
    for p in hby.db.epath.get(keys=(exn.said,)):
        pb = bytearray(p.encode("utf-8"))
        pather = Pather(qb64b=pb, strip=True)
        if pather.startswith(e):
            np = pather.strip(e)
            nesting(np.rparts, pathed, pb)  # no unit test for this

    return exn, pathed


def serializeMessage(hby, said, framed=False):
    """Fetch message and attachments from hby.db by said and then serialize them

    Parameters:
        hby (Habery): environment with db
        said (str): of message
        framed (bool): True means may assume each message plus its attachments
            is isolated as frame when parsing so do not need
            attachment group when messagizing
        False means may not assume eash message plus its attachments
            is isolated as frame when parsing so do need
            attachment group when messagizing

    Returns:
        msg (bytearray):  message by said with attachments

    """
    exn = hby.db.exns.get(keys=(said,))
    if exn is None:
        return None, None

    tsgs, cigars = verify(hby=hby, serder=exn)
    pathed = hby.db.epath.get(keys=(exn.said,))
    nests = hby.db.enst.get(keys=(exn.said,))
    sourceSeals = []
    for keys, (number, diger) in hby.db.ests.getTopItemIter(keys=(exn.said, "")):
        _, pre = keys
        sourceSeals.append(SealEvent(i=Prefixer(qb64=pre), s=number, d=diger))

    if exn.pvrsn.major >= Vrsn_2_0.major and not pathed:
        return messagize(serder=exn,
                         tsgs=tsgs or None,
                         cigars=cigars or None,
                         bonds=sourceSeals or None,
                         nests=[bytearray(nest.encode("utf-8") if hasattr(nest, "encode") else nest)
                                for nest in nests] or None,
                         framed=framed,
                         gvrsn=exn.gvrsn if exn.gvrsn else exn.pvrsn)

    aims = bytearray()
    if tsgs or cigars or sourceSeals:
        # Authenticator attachments via messagize; framed=True so we can append
        # pathed embeds after (pathed material is outside messagize support).
        full = messagize(exn, tsgs=tsgs or None, cigars=cigars or None,
                         bonds=sourceSeals or None,
                         framed=True, gvrsn=Vrsn_1_0)
        aims.extend(full[exn.size:])

    # Pathed embeds are outside current messagize support — deliberate special
    # case until messagize gains path-material encoding.
    for p in pathed:
        aims.extend(Counter(Codens.PathedMaterialCouples,
                            count=(len(p) // 4), version=Vrsn_1_0).qb64b)
        aims.extend(p.encode("utf-8"))

    msg = bytearray(exn.raw)
    if aims:
        if len(aims) % 4:
            raise ValueError("Invalid attachments size={}, nonintegral"
                             " quadlets.".format(len(aims)))
        if not framed:
            msg.extend(Counter(Codens.AttachmentGroup,
                               count=(len(aims) // 4), version=Vrsn_1_0).qb64b)
        msg.extend(aims)

    return msg


def nesting(paths, acc, val):
    """Nesting Pather parts

    Parameters:
        paths (list[list]): list of path parts"""
    if len(paths) == 0:
        return val
    else:
        first_value = paths[0]
        nacc = dict()
        acc[first_value] = nesting(paths[1:], nacc, val)
        return acc


def verifyAttachments(hby, serder, *, tsgs=None, cigars=None,
                      sourceSeals=None):
    """Cryptographically verify exchange authentication attachments.

    Parameters:
        hby (Habery): database environment with signer key state
        serder (Serder): exchange message signed or sealed by the attachments
        tsgs (list): transferable signature groups with establishment references
        cigars (list): non-transferable signatures
        sourceSeals (list): source seal triples

    Returns:
        tuple: Valid transferable signature groups, non-transferable signatures,
            source seal triples, an invalid attachment flag, and missing KEL
            coordinates.
    """
    tsgs = list(tsgs or [])
    cigars = cigars or []
    sourceSeals = sourceSeals or []
    invalid = False
    missing = []

    validTsgs = []
    for prefixer, number, diger, sigers in tsgs:
        if not prefixer.transferable:
            invalid = True
            continue

        sdig = hby.db.kels.getLast(keys=prefixer.qb64b, on=number.sn)
        if sdig is None:
            missing.append((prefixer, number))
            continue

        aserder = hby.db.evts.get(
            keys=(prefixer.qb64b, bytes(sdig, "utf-8")))
        if aserder is None:
            missing.append((prefixer, number))
            continue

        if sdig != diger.qb64 or not aserder.estive:
            invalid = True
            continue

        try:
            tholder, verfers = hby.db.resolveVerifiers(
                pre=prefixer.qb64, sn=number.sn, dig=diger.qb64)
        except ValidationError:
            invalid = True
            continue

        vsigers, indices = verifySigs(serder.raw, sigers, verfers)
        if not tholder.satisfy(indices):
            invalid = True
            continue

        validTsgs.append((prefixer, number, diger, vsigers))

    validCigars = []
    for cigar in cigars:
        if (cigar.verfer.transferable or
                not cigar.verfer.verify(cigar.raw, serder.raw)):
            invalid = True
            continue

        validCigars.append(cigar)

    validSourceSeals = []
    for prefixer, number, diger in sourceSeals:
        if not prefixer.transferable:
            invalid = True
            continue

        sdig = hby.db.kels.getLast(keys=prefixer.qb64b, on=number.sn)
        if sdig is None:
            missing.append((prefixer, number))
            continue

        aserder = hby.db.evts.get(
            keys=(prefixer.qb64b, bytes(sdig, "utf-8")))
        if aserder is None:
            missing.append((prefixer, number))
            continue

        if (sdig != diger.qb64 or
                not any(isinstance(seal, dict) and
                        seal.get("d") == serder.said
                        for seal in aserder.seals or [])):
            invalid = True
            continue

        validSourceSeals.append((prefixer, number, diger))

    return validTsgs, validCigars, validSourceSeals, invalid, missing


def verifyQueryAttachments(hby, serder, *, lsgs=None, tsgs=None, sigers=None, cigars=None):
    """Verify an evidence query author's complete ordinary signature threshold.

    Prefer establishment-bound groups, including a complete KRAM aggregate.
    Otherwise resolve last-signature groups against accepted current keys.
    This checks only the named author's factors, without accumulating partial
    deliveries, accepting a message, or granting route-specific authority.
    """
    groups = [group for group in tsgs or [] if group[0].qb64 == serder.pre]
    kever = hby.db.kevers.get(serder.pre)
    if not groups and kever is not None:
        signatures = list(sigers or [])
        for pre, sigs in lsgs or []:
            if pre.qb64 == serder.pre:
                signatures.extend(sigs)
        groups = [(kever.prefixer, Number(sn=kever.lastEst.s),
                   Diger(qb64=kever.lastEst.d), signatures)]
    valid, cigars, _, _, missing = verifyAttachments(hby, serder, tsgs=groups,
        cigars=[c for c in cigars or [] if c.verfer.qb64 == serder.pre])
    return not missing and bool(valid or cigars)


def authenticateAuxiliary(hby, serder, *, tsgs=None, cigars=None):
    """Require an auxiliary message's complete signatures in one delivery.

    Every group must be the sender's own, name the establishment event whose
    keys signed, and by itself meet that event's threshold. Groups that only
    together meet it are refused, as is the last-establishment form, which
    names no event. This grants no route-specific authority.

    Parameters:
        hby (Habery): database environment with the sender's key state
        serder (SerderKERI): auxiliary query or reply
        tsgs (list): transferable signature groups with establishment references
        cigars (list): non-transferable signatures

    Raises:
        MissingSignatureError: a signature is absent, foreign or invalid.
        MissingSenderKeyStateError: a named sender event is not here yet.
    """
    if not (tsgs or cigars):
        raise MissingSignatureError(
            f"auxiliary message {serder.said} has no signature that names its "
            f"sender's establishment event")
    signers = [group[0].qb64 for group in tsgs or []]
    signers.extend(cigar.verfer.qb64 for cigar in cigars or [])
    if any(signer != serder.pre for signer in signers):
        raise MissingSignatureError(
            f"auxiliary message {serder.said} has a foreign signature")

    _, _, _, invalid, missing = verifyAttachments(hby, serder, tsgs=tsgs, cigars=cigars)
    if invalid:
        raise MissingSignatureError(
            f"auxiliary message {serder.said} lacks its sender's signature threshold")
    if missing:
        raise MissingSenderKeyStateError(
            f"Sender KEL unavailable for {serder.pre} at sn={missing[0][1].sn}")


def verify(hby, serder):
    """Verify all stored authentication and evidence for an exchange message.

    Any invalid stored attachment fails verification. Source seals are
    verified but omitted from the legacy two-item return tuple;
    ``serializeMessage`` reloads them for wire reconstruction.

    Parameters:
        hby (Habery): database environment from which to verify message
        serder (Serder): exn serder to load and verify signatures for

    Returns:
        tuple: Transferable signature groups and non-transferable signatures.
    """
    tsgs = []
    klases = (Prefixer, Number, Saider)
    args = ("qb64", "snh", "qb64")
    sigers = []
    old = None  # empty keys
    for keys, siger in hby.db.esigs.getTopItemIter(keys=(serder.said, "")):
        quad = keys[1:]
        if quad != old:  # new tsg
            if sigers:  # append tsg made for old and sigers
                prefixer, seqner, saider = helping.klasify(sers=old, klases=klases, args=args)

                tsgs.append((prefixer, seqner, saider, sigers))
                sigers = []
            old = quad
        sigers.append(siger)
    if sigers and old:
        prefixer, seqner, saider = helping.klasify(sers=old, klases=klases, args=args)
        tsgs.append((prefixer, seqner, saider, sigers))

    sourceSeals = []
    for keys, (number, diger) in hby.db.ests.getTopItemIter(
            keys=(serder.said, "")):
        _, pre = keys
        sourceSeals.append((Prefixer(qb64=pre), number, diger))

    cigars = []
    for verfer, cigar in hby.db.ecigs.get(keys=(serder.said,)):
        cigar.verfer = verfer
        cigars.append(cigar)

    tsgs, cigars, sourceSeals, invalid, missing = verifyAttachments(
        hby=hby,
        serder=serder,
        tsgs=tsgs,
        cigars=cigars,
        sourceSeals=sourceSeals,
    )
    if invalid or missing:
        msg = f"Invalid stored authentication or evidence for evt = {serder.said}"
        logger.info(msg)
        logger.debug("Exn Body=\n%s\n", serder.pretty())
        raise MissingSignatureError(msg)

    authenticated = any(prefixer.qb64 == serder.pre
                        for prefixer, _, _, _ in tsgs)
    authenticated |= any(cigar.verfer.qb64 == serder.pre
                         for cigar in cigars)
    authenticated |= any(prefixer.qb64 == serder.pre
                         for prefixer, _, _ in sourceSeals)

    if not authenticated:
        msg = f"No valid sender authentication stored for evt = {serder.said}"
        logger.info(msg)
        logger.debug("Exn Body=\n%s\n", serder.pretty())
        raise MissingSignatureError(msg)

    return tsgs, cigars


def serializeParsedSubstream(parsed, gvrsn=Vrsn_2_0):
    """Serialize a parsed message subtree as a nested CESR substream."""
    parsed = parsed if isinstance(parsed, dict) else parsed.__dict__

    serder = parsed["serder"]
    sigers = parsed.get("sigers") or None
    tsgs = parsed.get("tsgs") or None
    lsgs = parsed.get("lsgs") or None
    bonds = []
    # The parser returns tuples; messagize requires the corresponding bond clan.
    for name, clan in (("sscs", SealSource), ("ssts", SealEvent),
                       ("tdcs", SealKind), ("bsqs", BlindState),
                       ("bsss", BoundState), ("tmqs", TypeMedia),
                       ("frcs", FirstSeen)):
        bonds.extend(item if isinstance(item, clan) else clan(*item)
                     for item in (parsed.get(name) or []))

    wigers = parsed.get("wigers") or None
    cigars = parsed.get("cigars") or None
    nests = [serializeParsedSubstream(nest, gvrsn=gvrsn)
             for nest in (parsed.get("nests") or [])]

    extra = bytearray()
    for pathed in parsed.get("ptds") or []:
        if sniff(pathed) == Colds.bny:
            pathed = encodeB64(pathed)
        extra.extend(Counter.enclose(qb64=pathed, code=Codens.PathedMaterialCouples,
                                     version=gvrsn))
    if parsed.get("essrs"):
        extra.extend(Counter.enclose(qb64=b"".join(texter.qb64b for texter in parsed["essrs"]),
                                     code=Codens.ESSRPayloadGroup, version=gvrsn))

    # Build the wrapper directly when there is no authenticator for messagize.
    if not (sigers or tsgs or lsgs or bonds or wigers or cigars):
        body = bytearray(serder.raw)
        if serder.kind != Kinds.cesr:
            body = Counter.enclose(qb64=Texter(raw=body).qb64b,
                                   code=Codens.NonNativeBodyGroup,
                                   version=gvrsn)

        # Same layout as messagize(nested=True): groups follow the body
        # directly, and a node without attachments is just its body.
        nested = bytearray(body)
        nested.extend(b"".join(nests))
        nested.extend(extra)
        return Counter.enclose(qb64=nested,
                               code=Codens.BodyWithAttachmentGroup,
                               version=gvrsn)

    msg = messagize(serder=serder,
                     sigers=sigers,
                     tsgs=tsgs,
                     lsgs=lsgs,
                     bonds=bonds or None,
                     wigers=wigers,
                     cigars=cigars,
                     nests=nests or None,
                     nested=True,
                     gvrsn=gvrsn)
    if extra:
        # messagize omits pathed/ESSR groups; include them in the outer group's size.
        Counter(qb64b=msg, strip=True, version=gvrsn)
        msg.extend(extra)
        msg = Counter.enclose(qb64=msg, code=Codens.BodyWithAttachmentGroup,
                              version=gvrsn)
    return msg


def loadParsedNestedSubstreams(hby, said):
    """Load and parse stored nested child substreams for an exchange message."""
    parsed = []
    for nest in hby.db.enst.get(keys=(said,)):
        ims = bytearray(nest.encode("utf-8") if hasattr(nest, "encode") else nest)
        substreams = Parser(version=Vrsn_2_0).parse(ims=ims,
                                                    framed=True,
                                                    processive=False)
        if not substreams:
            raise ValueError("Stored nested substream missing message content")
        if len(substreams) != 1:
            raise ValueError("Expected one stored nested substream")
        parsed.append(substreams[0])

    return parsed
