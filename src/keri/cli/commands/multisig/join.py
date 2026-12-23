# -*- encoding: utf-8 -*-
"""
KERI
keri.kli.commands.multisig module

"""
import argparse
import json
from ordered_set import OrderedSet as oset

from hio.base import doing
from hio.help import ogler
from prettytable import PrettyTable

from ...common import Parsery, setupHby, printIdentifier, parseVersion
from ...common.witnessing import witnessAuths

from ....kering import (TraitCodex, ConfigurationError,
                        Kinds, MissingAnchorError, ValidationError, Version, Versionage, Vrsn_1_0, Vrsn_2_0)
from ....app import (HaberyDoer, MailboxDirector, WitnessInquisitor,
                     Notifier, Multiplexor, Counselor, Organizer, Poster,
                     multisigInceptExn, multisigInteractExn, multisigRotateExn,
                     multisigRpyExn, multisigRipExn, multisigBupExn, multisigRegistryInceptExn, multisigIssueExn,
                     multisigRevokeExn)
from ....app.grouping import loadHandlers, sameRegistryProposal

from ....core import (Prefixer, Number, Diger, Tholder,
                      Schemer, Parser, Revery, SerderKERI,
                      SerderACDC, TraitDex, messagize)

from ....peer import Exchanger, cloneMessage
from ....peer.exchanging import loadParsedNestedSubstreams, serializeMessage, serializeParsedSubstream
from ....acdc.registraring import Regery as AcdcV2Regery
from ....vdr import Verifier, Regery, Credentialer, Registrar


logger = ogler.getLogger()

parser = argparse.ArgumentParser(description='Join group multisig inception, rotation or interaction event.',
                                 parents=[Parsery.keystore()])
parser.set_defaults(handler=lambda args: join(args))
parser.add_argument('--group', '-g', help='human-readable name for the multisig group identifier prefix', required=False, default=None)
parser.add_argument("--auto", "-Y", help="auto approve any delegation request non-interactively", action="store_true")
parser.add_argument('--version', default=None, required=False, type=parseVersion,
                    help='KERI protocol version for mailbox queries while joining, such as 1.0 or 2.0')

parser.add_argument('--authenticate', '-z', action='store_true',
                    help='Authorize witness receipts for a v2 RIP or BUP approval')
parser.add_argument('--code', action='append', default=[], help='Selected witness AID:code')
parser.add_argument('--code-time', default=None, help='ISO8601 capture time for witness codes')

def join(args):
    """ Wait for and provide interactive confirmation of group multisig inception, rotation or interaction events

    Parameters:
        args(Namespace): parsed arguments namespace object

    """
    name = args.name
    base = args.base
    bran = args.bran
    auto = args.auto
    group = args.group
    version = args.version

    joinDoer = JoinDoer(name=name, base=base, bran=bran, group=group, auto=auto, version=version,
                        authenticate=args.authenticate, codes=args.code, codeTime=args.code_time)

    doers = [joinDoer]
    return doers


class JoinDoer(doing.DoDoer):
    """ Doist doer capable of polling for group multisig events and prompting user for action

    """

    def __init__(self, name, base, bran, group, auto=False, version=None,
                 authenticate=False, codes=None, codeTime=None):
        """ Create doer for polling for group multisig events and either approve automatically or prompt user

        Parameters:
            name (str): database environment name
            base (str): database directory prefix
            bran (str): passcode to unlock keystore
            group (str): human-readable name for the multisig identifier prefix
            auto (bool): non-interactively auto approve any inception, rotation, interaction, or other event
                         while using the default group of "default-group"
        """
        self.witnessOptions = dict(authenticate=authenticate, codes=codes, codeTime=codeTime)
        self.authorizeWitnesses = bool(authenticate or codes or codeTime is not None)
        if self.authorizeWitnesses and version != Vrsn_2_0:
            raise ConfigurationError('witness authorization requires v2 RIP or BUP approval')
        self.group = group
        self.version = version
        self.hby = setupHby(name=name, base=base, bran=bran, version=self.version)
        self.rgy = Regery(hby=self.hby, name=name, base=base)
        self.rgyV2 = AcdcV2Regery(hby=self.hby, name=name, base=base) if version == Vrsn_2_0 else None
        self.hbyDoer = HaberyDoer(habery=self.hby)  # setup doer
        self.witq = WitnessInquisitor(hby=self.hby)
        self.org = Organizer(hby=self.hby)
        self.notifier = Notifier(hby=self.hby)
        self.exc = Exchanger(hby=self.hby, handlers=[])
        if self.rgyV2 is not None:
            # Opening this store must preserve v2 IPEX validation for retained
            # pending Grants while the member approves its registry anchor.
            from ....acdc import ipexing
            ipexing.loadHandlers(self.hby, self.exc, self.notifier, rgy=self.rgyV2)
        self.verifier = Verifier(hby=self.hby, reger=self.rgy.reger)
        self.rvy = self.hby.rvy if self.rgyV2 is not None else Revery(db=self.hby.db, lax=True)
        self.hby.kvy.registerReplyRoutes(self.rvy.rtr)
        parser_kwa = dict()
        if self.version is not None:
            parser_kwa["version"] = self.version

        self.psr = Parser(kvy=self.hby.kvy, tvy=self.rgy.tvy,
                          rvy=self.rvy, vry=self.verifier, exc=self.exc, rgy=self.rgyV2,
                          **parser_kwa)

        mux = Multiplexor(hby=self.hby, notifier=self.notifier, rgy=self.rgyV2)
        self.mux = mux
        loadHandlers(exc=self.exc, mux=mux)
        self.counselor = Counselor(hby=self.hby, version=self.version, kind=Kinds.json)

        self.registrar = Registrar(hby=self.hby, rgy=self.rgy, counselor=self.counselor)
        self.credentialer = Credentialer(hby=self.hby, rgy=self.rgy, registrar=self.registrar,
                                         verifier=self.verifier)

        kwa = dict(version=self.version, gvrsn=self.version, kind=Kinds.json) if self.version is not None else {}
        if self.rgyV2 is not None:
            from ....core import Kevery, Kramer
            kwa.update(rvy=self.rvy, kvy=Kevery(db=self.hby.db, rvy=self.rvy, exc=self.exc,
                lax=True, local=False, direct=False, kramer=Kramer(db=self.hby.db, cf=self.hby.cf)))
        self.mbx = MailboxDirector(hby=self.hby, exc=self.exc, topics=['/receipt', '/multisig', '/replay',
                                                                       '/delegate'],
                                   rgy=self.rgyV2, **kwa)
        if self.rgyV2 is not None:
            self.psr = self.mbx.parser
            self.mux.replay = self.psr
        self.postman = Poster(hby=self.hby, version=self.version, kind=Kinds.json)

        doers = [self.hbyDoer, self.witq,  self.mbx, self.counselor, self.registrar, self.credentialer, self.postman]
        self.toRemove = list(doers)
        doers.extend([doing.doify(self.joinDo)])
        self.auto = auto
        super(JoinDoer, self).__init__(doers=doers)

    def joinDo(self, tymth, tock=0.0, **kwa):
        """
        Parameters:
            tymth (function): injected function wrapper closure returned by .tymen() of
                Tymist instance. Calling tymth() returns associated Tymist .tyme.
            tock (float): injected initial tock value

        Returns:
            doifiable Doist compatible generator method
        """
        # enter context
        self.wind(tymth)
        self.tock = tock
        _ = (yield self.tock)

        print("Waiting for group multisig events...")

        processed = False
        while not processed:
            for keys, notice in self.notifier.noter.notes.getTopItemIter():
                attrs = notice.attrs
                route = attrs['r']
                if self.authorizeWitnesses and route not in ('/multisig/rip', '/multisig/bup'):
                    continue  # These credentials apply only to registry approvals.

                match route:
                    case '/multisig/icp':
                        done = yield from self.incept(attrs)
                    case '/multisig/ixn':
                        done = yield from self.interact(attrs)
                    case '/multisig/rot':
                        done = yield from self.rotate(attrs)
                    case '/multisig/rpy':
                        done = yield from self.rpy(attrs)
                    case '/multisig/rip':
                        done = yield from self.rip(attrs)
                    case '/multisig/bup':
                        done = yield from self.bup(attrs)
                    case '/multisig/vcp':
                        done = yield from self.vcp(attrs)
                    case '/multisig/iss':
                        done = yield from self.iss(attrs)
                    case '/multisig/rev':
                        done = yield from self.rev(attrs)
                    case _:
                        continue

                processed = True
                if done:
                    self.notifier.noter.notes.rem(keys=keys)

                else:
                    delete = input(f"\nDelete event [Y|n]? ")
                    if delete in ("Y", "y"):
                        self.notifier.noter.notes.rem(keys=keys)

                yield self.tock
            if not processed:
                yield self.tock

        self.remove(self.toRemove)

    def exit(self, deeds=None):
        """Release the v2 ACDC Regery on full exit, including before child entry."""
        try:
            super().exit(deeds=deeds)
        finally:
            if deeds is None and self.rgyV2 is not None and self.rgyV2.store.opened:
                self.rgyV2.close()

    def rip(self, attrs):
        """Approve one exact retained v2 ACDC registry inception."""
        return (yield from self._registry(attrs, ilk='rip'))

    def bup(self, attrs):
        """Approve one exact retained BUP without interpreting its blind commitment."""
        return (yield from self._registry(attrs, ilk='bup'))

    def _registry(self, attrs, *, ilk):
        """Prompt, contribute and resume v2 ACDC TEL approval through existing owners.

        Receive is distinct from consent. New TEL linkage is rechecked after the
        prompt; accepted retries reuse the retained exact local contribution.
        """
        if self.rgyV2 is None:
            raise ConfigurationError("v2 ACDC registry approval requires --version 2.0")
        wrapper, _ = cloneMessage(self.hby, attrs['d'])
        if wrapper is None or wrapper.route != f'/multisig/{ilk}' or attrs['r'] != wrapper.route:
            raise ValidationError("registry notification has no matching retained proposal")
        children = loadParsedNestedSubstreams(self.hby, wrapper.said)
        self.mux.validate(wrapper, nests=children)
        tel, anchor = [child.serder for child in children]
        regid = tel.said if ilk == 'rip' else tel.sad['rd']
        ordinal = Number(numh=tel.sad['n']).num
        group = self.hby.habs[wrapper.sad['a']['gid']]
        if (not group.accepted or group.mhab is None
                or group.mhab.pre not in self.hby.db.signingMembers(pre=group.pre)):
            raise ValidationError("registry approval requires an accepted local group member")
        prior = group.kever.serder.said
        proposal = None
        if self.hby.db.kels.getLast(keys=group.pre, on=anchor.sn) == anchor.said:
            # A restart after approval must resend the retained contribution,
            # rather than sign an accepted historical event with today's keys.
            for said in self.hby.db.meids.get(keys=(anchor.said,)):
                retained = self.hby.db.exns.get(keys=(said.qb64,))
                if (retained is None or retained.pre != group.mhab.pre
                        or not sameRegistryProposal(retained, wrapper)):
                    continue
                retained, _ = cloneMessage(self.hby, said.qb64)
                self.mux.validate(retained, nests=loadParsedNestedSubstreams(self.hby, retained.said))
                proposal = retained
                attachments = serializeMessage(self.hby, retained.said)[retained.size:]
                break
            if proposal is None:
                raise ValidationError("accepted registry anchor has no retained local approval")
        elif anchor.sn != group.kever.sn + 1 or anchor.sad['p'] != prior:
            raise ValidationError("registry anchor does not extend the current group event")

        # Credentials follow this exact anchor, including retained historical approvals
        # and a proposed rotation's witness cuts/additions.
        if proposal is not None:
            wits = [wit.qb64 for wit in self.hby.kvy.fetchWitnessState(group.pre, anchor.sn)]
        else:
            wits = [wit for wit in group.kever.wits if wit not in anchor.sad.get('br', [])]
            wits.extend(anchor.sad.get('ba', []))
        auths = witnessAuths(wits, **self.witnessOptions)

        print(f"\nGroup registry {ilk} proposed for {group.name} ({group.pre}):")
        print(f"    Registry: {regid}\n    TEL event: {tel.said} at ordinal {ordinal}\n    Exact group anchor: {anchor.said}")
        if usage := wrapper.sad['a'].get('usage'):
            print(f"    Usage: {usage}")
        if proposal is None:
            if not self.auto and input(f"\nApprove exact {ilk.upper()} anchor [Y|n]? ") not in ('', 'Y', 'y'):
                return False
            self.mux.validate(wrapper, nests=children)
            if group.kever.serder.said != prior:
                raise ValidationError("group changed while registry approval was pending")

            if anchor.ilk in ('rot', 'drt'):
                own = group.rotate(serder=anchor, smids=group.smids, rmids=group.rmids,
                                   framed=True, gvrsn=Vrsn_2_0)
            else:
                own = messagize(anchor, sigers=group.sign(anchor.raw), gvrsn=Vrsn_2_0)
                self.psr.parse(ims=bytearray(own), local=True)
            build = multisigRipExn if ilk == 'rip' else multisigBupExn
            kwa = {}
            if ilk == 'bup':
                kwa = dict(rgy=self.rgyV2, salts=wrapper.sad['a'].get('salts'))
            proposal, attachments = build(group, serializeParsedSubstream(children[0]), own,
                                           usage=wrapper.sad['a'].get('usage'), **kwa)
            # Normal authenticated intake records local approval, then Multiplexor
            # replays remote contributions for the same exact anchor.
            self.psr.parseOneBare(ims=bytearray(proposal.raw + attachments), local=True)
        number, diger = Number(num=anchor.sn), Diger(qb64=anchor.said)
        self.counselor.start(group, Prefixer(qb64=group.pre), number, diger, auths=auths)
        proposer = wrapper.pre
        others = [mid for mid in self.hby.db.signingMembers(pre=group.pre)
                  if mid != group.mhab.pre]
        if proposer in others:
            others.remove(proposer)
            others.insert(0, proposer)
        for member in others:
            self.postman.send(src=group.mhab.pre, dest=member, topic='multisig',
                              serder=proposal, attachment=attachments, stream=True)
        while True:
            self.mux.kvy.processEscrows()
            self.counselor.processEscrows()
            self.rgyV2.processEscrows()
            accepted = self.rgyV2.store.seqEvent(regid, ordinal)
            submitted = any(cue['said'] == proposal.said and cue['dest'] == proposer
                            for cue in self.postman.cues)
            if (accepted is not None and accepted.said == tel.said and submitted
                    and self.counselor.complete(Prefixer(qb64=group.pre), number, diger)):
                break
            yield self.tock
        print(f"Registry event {tel.said} accepted; approval submitted to proposing member.")
        return True

    def incept(self, attrs):
        """ Join a group multisig inception event

        """
        said = attrs["d"]
        exn, pathed = cloneMessage(self.hby, said=said)
        payload = exn.ked['a']

        smids = payload["smids"]
        rmids = payload["rmids"] if "rmids" in payload else None
        both = list(set(smids + (rmids or [])))

        mhab = None
        for mid in both:
            if mid in self.hby.habs:
                mhab = self.hby.habs[mid]
                break

        if mhab is None:
            print("Invalid multisig group inception request, aid list must contain a local identifier'")
            return False

        inits = dict()

        #original icp
        v2 = exn.pvrsn == Vrsn_2_0
        if v2:
            if self.rgyV2 is None:
                raise ConfigurationError('KERI v2 group inception approval requires --version 2.0')
            children = loadParsedNestedSubstreams(self.hby, said)
            self.mux.validate(exn, nests=children)
            oicp = children[0].serder
        else:
            embeds = exn.ked['e']
            oicp = SerderKERI(sad=embeds["icp"])

        inits["version"] = oicp.pvrsn
        inits["kind"] = oicp.kind
        inits["isith"] = oicp.ked["kt"]
        inits["nsith"] = oicp.ked["nt"]

        inits["estOnly"] = TraitCodex.EstOnly in oicp.ked["c"]
        inits["DnD"] = TraitCodex.DoNotDelegate in oicp.ked["c"]

        inits["toad"] = oicp.ked["bt"]
        inits["wits"] = oicp.ked["b"]
        inits["delpre"] = oicp.ked["di"] if "di" in oicp.ked else None

        print()
        print("Group Multisig Inception proposed:")
        self.showEvent(mhab, both, oicp.ked)

        if self.auto:
            approve = True
        else:
            yn = input(f"\nJoin [Y|n]? ")
            approve = yn in ('', 'y', 'Y')

        if approve:
            if self.auto:
                if self.group is None:
                    group = "default-group"
                else:
                    group = self.group
            else:
                while True:
                    group = input(f"\nEnter group name for new AID: ")
                    if self.hby.habByName(group) is not None:
                        print(f"AID group name {group} is already in use, please try again")
                    else:
                        break

            try:
                ghab = self.hby.makeGroupHab(group=group, mhab=mhab,
                                             smids=smids, rmids=rmids, **inits)
            except ValueError as e:
                return False

            icp = ghab.msgOwnInception(allowPartiallySigned=True,
                                       gvrsn=self.version if self.version is not None else Version)

            exn, ims = multisigInceptExn(ghab.mhab,
                                         smids=ghab.smids,
                                         rmids=ghab.rmids,
                                         icp=icp,
                                         version=Vrsn_2_0 if v2 else Vrsn_1_0,
                                         gvrsn=Vrsn_2_0 if v2 else None,
                                         kind=oicp.kind)
            if v2:
                self.psr.parse(ims=bytearray(exn.raw + ims), local=True)
                if not self.exc.complete(exn.said):
                    raise ValidationError('KERI v2 inception approval did not authenticate local consent')
            else:
                local = Parser(version=exn.pvrsn).parse(ims=bytearray(exn.raw + ims),
                                                        framed=True,
                                                        processive=False)[0]
                self.mux.exc.logEvent(serder=local.serder, pathed=local.ptds,
                                      tsgs=local.tsgs, cigars=local.cigars,
                                      essrs=local.essrs)
                self.mux.add(local.serder)
            others = list(oset(smids + (rmids or [])))

            others.remove(ghab.mhab.pre)

            for recpt in others:  # this goes to other participants only as a signaling mechanism
                self.postman.send(src=ghab.mhab.pre,
                                  dest=recpt,
                                  topic="multisig",
                                  serder=exn,
                                  attachment=ims, stream=v2, gvrsn=exn.pvrsn)

                while not self.postman.sent(said=exn.said):
                    yield self.tock

                self.postman.cues.clear()

            prefixer = Prefixer(qb64=ghab.pre)
            number = Number(sn=0)
            diger = Diger(qb64=prefixer.qb64)
            yield from self.startCounselor(ghab, prefixer, number, diger)

            print()
            printIdentifier(self.hby, ghab.pre)

            return True

    def interact(self, attrs):
        said = attrs["d"]
        exn, pathed = cloneMessage(self.hby, said=said)
        payload = exn.ked['a']

        pre = payload["gid"]
        smids = payload["smids"]
        rmids = payload["rmids"] if "rmids" in payload else None

        # original ixn
        v2 = exn.pvrsn == Vrsn_2_0
        if v2:
            if self.rgyV2 is None:
                raise ConfigurationError('KERI v2 group interaction approval requires --version 2.0')
            children = loadParsedNestedSubstreams(self.hby, said)
            self.mux.validate(exn, nests=children)
            oixn = children[0].serder
            if oixn.pre != pre:
                raise ValidationError('KERI v2 interaction child does not match its selected group')
        else:
            embeds = exn.ked['e']
            oixn = SerderKERI(sad=embeds["ixn"])
        data = oixn.ked['a']

        if pre not in self.hby.habs:
            print(f"Invalid multisig group interaction request {pre} not in Habs")
            return False

        ghab = self.hby.habs[pre]

        both = list(set(smids + (rmids or [])))

        if ghab.mhab.pre not in both:
            print(f"Local AID {ghab.mhab.pre} not a requested signer in {both}")
            return False

        print(f"Group Multisig Interaction for {ghab.name} ({ghab.pre}) proposed:")
        print(f"Data:")
        print(json.dumps(data, indent=2))

        if self.auto:
            approve = True
        else:
            yn = input(f"\nJoin [Y|n]? ")
            approve = yn in ('', 'y', 'Y')

        if approve:
            event_version = oixn.pvrsn
            framing_version = Vrsn_2_0 if v2 else event_version
            ixn = ghab.interact(data=data, framed=True, version=event_version, gvrsn=framing_version)
            serder = SerderKERI(raw=ixn)

            ixn = ghab.msgOwnEvent(allowPartiallySigned=True, sn=oixn.sn, framed=True, gvrsn=framing_version)

            exn, ims = multisigInteractExn(ghab, aids=ghab.smids, ixn=ixn,
                                           version=Vrsn_2_0 if v2 else Vrsn_1_0,
                                           gvrsn=framing_version,
                                           kind=oixn.kind)
            if v2:
                self.psr.parse(ims=bytearray(exn.raw + ims), local=True)
                if not self.exc.complete(exn.said):
                    raise ValidationError('KERI v2 interaction approval did not authenticate local consent')
            else:
                local = Parser(version=exn.pvrsn).parse(ims=bytearray(exn.raw + ims),
                                                        framed=True,
                                                        processive=False)[0]
                self.mux.exc.logEvent(serder=local.serder, pathed=local.ptds,
                                      tsgs=local.tsgs, cigars=local.cigars,
                                      essrs=local.essrs)
                self.mux.add(local.serder)
            others = list(oset(smids + (rmids or [])))

            others.remove(ghab.mhab.pre)

            for recpt in others:  # this goes to other participants only as a signaling mechanism
                self.postman.send(src=ghab.mhab.pre,
                                  dest=recpt,
                                  topic="multisig",
                                  serder=exn,
                                  attachment=ims, stream=v2, gvrsn=exn.pvrsn)

                while not self.postman.sent(said=exn.said):
                    yield self.tock

                self.postman.cues.clear()

            prefixer = Prefixer(qb64=ghab.pre)
            number = Number(sn=serder.sn)
            diger = Diger(qb64b=serder.saidb)
            yield from self.startCounselor(ghab, prefixer, number, diger)

            print()
            printIdentifier(self.hby, ghab.pre)

            return True

    def startCounselor(self, hab, prefixer, number, diger, commit=None):
        """Counsel a group event to completion.

        ``commit`` (callable | None): returns True once it has committed state
        that must wait for the event's acceptance; retried until then.
        """
        self.counselor.start(prefixer=prefixer, number=number, diger=diger, ghab=hab)

        committed = commit is None
        while True:
            committed = committed or commit()
            saider = self.hby.db.cgms.get(keys=(prefixer.qb64, number.qb64))
            if saider is not None:
                if not committed:
                    commit()
                break

            yield self.tock

    def showEvent(self, hab, mids, ked):
        print("Participants:")

        thold = Tholder(sith=ked["kt"])
        self.printMemberTable(mids, hab, thold)

        print()
        print("Configuration:")

        tab = PrettyTable()
        tab.field_names = ["Name", "Value"]
        tab.align["Name"] = "l"

        if "di" in ked:
            m = self.org.get(ked["di"])
            alias = m['alias'] if m else "Unknown Delegator"
            tab.add_row(["Delegator", f"{alias} ({ked['di']}))"])

        if not thold.weighted:
            tab.add_row(["Signature Threshold", thold.num])

        tab.add_row(["Establishment Only", TraitDex.EstOnly in ked["c"]])
        tab.add_row(["Do Not Delegate", TraitDex.DoNotDelegate in ked["c"]])
        tab.add_row(["Witness Threshold", ked["bt"]])
        tab.add_row(["Witnesses", "\n".join(ked["b"])])

        print(tab)

    def rotate(self, attrs):
        """ Rotate group multisig

        """
        said = attrs["d"]
        exn, pathed = cloneMessage(self.hby, said=said)

        payload = exn.ked['a']
        smids = payload["smids"]
        rmids = payload["rmids"]
        ked = exn.ked

        v2 = exn.pvrsn == Vrsn_2_0
        if v2:
            if self.rgyV2 is None:
                raise ConfigurationError('KERI v2 group rotation approval requires --version 2.0')
            children = loadParsedNestedSubstreams(self.hby, said)
            self.mux.validate(exn, nests=children)
            orot = children[0].serder
            if orot.pre != payload['gid']:
                raise ValidationError('KERI v2 rotation child does not match its selected group')
        else:
            embeds = ked['e']
            orot = SerderKERI(sad=embeds["rot"])

        both = list(set(smids + (rmids or [])))

        mhab = None
        for mid in both:
            if mid in self.hby.habs:
                mhab = self.hby.habs[mid]
                break

        if mhab is None:
            print("Invalid multisig group rotation request, signing member list must contain a local identifier'")
            return False

        print()
        print("Group Multisig Rotation proposed:")
        self.showRotation(mhab, smids, rmids, orot.ked)

        if self.auto:
            approve = True
        else:
            yn = input(f"\nJoin [Y|n]? ")
            approve = yn in ('', 'y', 'Y')

        if approve:
            pre = orot.ked['i']
            if pre in self.hby.habs:
                ghab = self.hby.habs[pre]
            else:
                if self.auto:
                    if self.group is None:
                        group = "default-group"
                    else:
                        group = self.group
                else:
                    while True:
                        group = input(f"\nEnter group name for new AID: ")
                        if self.hby.habByName(group) is not None:
                            print(f"AID group name {group} is already in use, please try again")
                        else:
                            break

                ghab = self.hby.joinGroupHab(pre, group=group, mhab=mhab, smids=smids, rmids=rmids)

            try:
                ghab.rotate(serder=orot, smids=smids, rmids=rmids, framed=True,
                            gvrsn=Vrsn_2_0 if v2 else orot.pvrsn)
            except ValueError:
                return False

            rot = ghab.msgOwnEvent(allowPartiallySigned=True, sn=orot.sn,
                                  gvrsn=Vrsn_2_0 if v2 else orot.pvrsn)

            exn, ims = multisigRotateExn(ghab,
                                         smids=smids,
                                         rmids=rmids,
                                         rot=rot,
                                         version=Vrsn_2_0 if v2 else Vrsn_1_0,
                                         gvrsn=Vrsn_2_0 if v2 else orot.pvrsn,
                                         kind=orot.kind)
            if v2:
                self.psr.parse(ims=bytearray(exn.raw + ims), local=True)
                if not self.exc.complete(exn.said):
                    raise ValidationError('KERI v2 rotation approval did not authenticate local consent')
            else:
                local = Parser(version=exn.pvrsn).parse(ims=bytearray(exn.raw + ims),
                                                    framed=True,
                                                    processive=False)[0]
                self.mux.exc.logEvent(serder=local.serder, pathed=local.ptds,
                                  tsgs=local.tsgs, cigars=local.cigars,
                                  essrs=local.essrs)
                self.mux.add(local.serder)
            others = list(oset(smids + (rmids or [])))

            others.remove(ghab.mhab.pre)

            for recpt in others:  # this goes to other participants only as a signaling mechanism
                self.postman.send(src=ghab.mhab.pre,
                                  dest=recpt,
                                  topic="multisig",
                                  serder=exn,
                                  attachment=ims, stream=v2, gvrsn=exn.pvrsn)

                while not self.postman.sent(said=exn.said):
                    yield self.tock

                self.postman.cues.clear()

            serder = SerderKERI(raw=rot)
            prefixer = Prefixer(qb64=ghab.pre)
            number = Number(sn=serder.sn)

            # Membership changes only once the rotation is accepted.
            yield from self.startCounselor(ghab, prefixer, number, Diger(qb64=serder.said),
                                           commit=lambda: ghab.commitAcceptedMembers(
                                               orot, smids=smids, rmids=rmids))

            print()
            printIdentifier(self.hby, ghab.pre)
            if v2:
                # Re-seal held registry roots to members this rotation added or rekeyed.
                from ....acdc import salting
                from ...common import rootreplicating
                yield from rootreplicating.reseal(self, ghab,
                    salting.loadHandlers(self.hby, self.exc, self.notifier, self.rgyV2), serder.said)

            return True

    def showRotation(self, hab, smids, rmids, ked):
        print()
        print("Signing Members")
        thold = Tholder(sith=ked["kt"])
        self.printMemberTable(smids, hab, thold)

        print()
        print("Rotation Members")
        nthold = Tholder(sith=ked["nt"])
        self.printMemberTable(rmids, hab, nthold)

        print()
        print("Configuration:")

        tab = PrettyTable()
        tab.field_names = ["Name", "Value"]
        tab.align["Name"] = "l"

        if "di" in ked:
            m = self.org.get(ked["di"])
            alias = m['alias'] if m else "Unknown Delegator"
            tab.add_row(["Delegator", f"{alias} ({ked['di']}))"])

        if not thold.weighted:
            tab.add_row(["Signature Threshold", thold.num])

        tab.add_row(["Witness Threshold", ked["bt"]])
        if "ba" in ked and ked["ba"]:
            tab.add_row(["Added Witnesses", "\n".join(ked["ba"])])
        if "br" in ked and ked["br"]:
            tab.add_row(["Removed Witnesses", "\n".join(ked["br"])])

        print(tab)

    def printMemberTable(self, mids, hab, thold):
        tab = PrettyTable()
        fields = ["Local", "Name", "AID"]

        if thold.weighted:
            fields.append("Threshold")

        tab.field_names = fields
        tab.align["Name"] = "l"

        for idx, mid in enumerate(mids):
            if mid == hab.pre:
                row = ["*", hab.name, hab.pre]
                if thold.weighted:
                    row.append(thold.sith[idx])

                tab.add_row(row)
            else:
                m = self.org.get(mid)
                alias = m['alias'] if m else "Unknown Participant"
                row = [" ", alias, mid]
                if thold.weighted:
                    row.append(thold.sith[idx])
                tab.add_row(row)

        print(tab)

    def rpy(self, attrs):
        """  Handle reply messages

        Parameters:
            attrs (dict): attributes of the reply message

        Returns:
            bool: True when the reply is approved and processed, otherwise False
            """
        said = attrs["d"]
        exn, pathed = cloneMessage(self.hby, said=said)

        # Endpoint consent cannot authorize a live DH operation or recover its private keys.
        v2 = exn.pvrsn == Vrsn_2_0
        if v2:
            children = loadParsedNestedSubstreams(self.hby, said)
            replyRoute = children[0].serder.route if len(children) == 1 else None
        else:
            replyRoute = exn.ked['e']['rpy']['r']
        if replyRoute == '/ipex/dhke':
            raise ConfigurationError('DH contributions require a live selected ipex admit --coordinator --custodian invocation')

        if v2:
            if self.rgyV2 is None:
                raise ConfigurationError('KERI v2 group reply approval requires --version 2.0')
            self.mux.validate(exn, nests=children)
            rpy = children[0].serder.ked
        else:
            rpy = exn.ked['e']['rpy']

        sender = exn.ked['i']
        payload = exn.ked['a']
        gid = payload["gid"]
        hab = self.hby.habs[gid] if gid in self.hby.habs else None
        if hab is None:
            raise ValueError(f"credential issuer not a valid AID={gid}")

        contact = self.org.get(sender)
        if contact is None or 'alias' not in contact:
            senderAlias = f"Unknown Participant {sender}"
        else:
            senderAlias = contact['alias']

        isEndRole = replyRoute in ('/end/role/add', '/end/role/cut')
        isLocation = replyRoute == '/loc/scheme'

        if isEndRole:
            cid = rpy['a']['cid']
            eid = rpy['a']['eid']
            role = rpy['a']['role']
            allow = replyRoute == '/end/role/add'

            if cid != gid:
                raise ValueError(f"Endpoint role authorization request for wrong controller {gid} != {cid}")

            endpoint = self.org.get(eid)
            if endpoint is None or 'alias' not in endpoint:
                endpointAlias = "Unknown Endpoint"
            else:
                endpointAlias = endpoint['alias']

            title = "Endpoint Role Authorization" if allow else "Endpoint Role Removal"
            print(f"\n{title} (from {senderAlias}):")
            print(f"    Controller: {hab.name} ({cid})")
            print(f"    Role: {role.capitalize()}")
            print(f"    Endpoint Provider: {endpointAlias} ({eid})")

        elif isLocation:
            eid = rpy['a']['eid']
            scheme = rpy['a']['scheme']
            url = rpy['a']['url']

            # Only an endpoint provider can sign for its own location.
            if eid != gid:
                raise ValueError(f"Location request for wrong endpoint provider {gid} != {eid}")

            print(f"\nEndpoint Location (from {senderAlias}):")
            print(f"    Endpoint Provider: {hab.name} ({eid})")
            print(f"    Scheme: {scheme}")
            print(f"    URL: {url if url else 'none, removes the current location'}")

        else:
            print(f"Unsupported reply route {replyRoute} in group reply proposal from {senderAlias}")
            return False

        if self.auto:
            approve = True
        else:
            yn = input(f"\nApprove [Y|n]? ")
            approve = yn in ('', 'y', 'Y')

        if approve:
            if v2:
                # Parse the exact proposed reply with "their" signatures
                rserder = children[0].serder
                self.psr.parse(ims=serializeParsedSubstream(children[0], gvrsn=Vrsn_2_0))

                # Now sign the event and parse it with our signatures
                anc = hab.endorse(rserder, framed=False, gvrsn=Vrsn_2_0)
                self.psr.parse(ims=bytearray(anc), local=True)
            else:
                # The proposal, not --version, decides how the reply's signatures are framed.
                # As in Multiplexor, cgvrsn marks a v1 reply with v2 signature framing.
                rserder = SerderKERI(sad=rpy)
                if "cgvrsn" in payload and rserder.gvrsn is None:
                    childGvrsn = Versionage(*payload["cgvrsn"])
                else:
                    childGvrsn = rserder.gvrsn if rserder.gvrsn else rserder.pvrsn
                replyParser = Parser(kvy=self.hby.kvy, rvy=self.rvy, version=childGvrsn)

                # Create and parse the event with "their" signatures
                anc = bytearray(rserder.raw) + pathed["rpy"]
                replyParser.parseOne(ims=bytes(anc))

                # Now sign the event and parse it with our signatures
                anc = hab.endorse(rserder, framed=False, gvrsn=childGvrsn)
                replyParser.parseOne(ims=bytes(anc), local=True)

            smids = hab.db.signingMembers(pre=hab.pre)
            smids.remove(hab.mhab.pre)

            if v2:
                exn, atc = multisigRpyExn(ghab=hab, rpy=anc,
                                          version=Vrsn_2_0,
                                          gvrsn=Vrsn_2_0,
                                          kind=rserder.kind,
                                          salts=payload.get('salts'))
                self.psr.parse(ims=bytearray(exn.raw + atc), local=True)
                if not self.exc.complete(exn.said):
                    raise ValidationError('KERI v2 reply approval did not authenticate local consent')
            else:
                exn, atc = multisigRpyExn(ghab=hab, rpy=anc,
                                          version=Vrsn_1_0,
                                          gvrsn=childGvrsn,
                                          kind=rserder.kind)
                # Record our approval, so signatures from later approvers are replayed.
                local = Parser(version=exn.pvrsn).parse(ims=bytearray(exn.raw + atc),
                                                        framed=True,
                                                        processive=False)[0]
                self.mux.exc.logEvent(serder=local.serder, pathed=local.ptds,
                                      tsgs=local.tsgs, cigars=local.cigars,
                                      essrs=local.essrs)
                self.mux.add(local.serder)

            for recp in smids:  # this goes to other participants only as a signaling mechanism
                self.postman.send(src=hab.mhab.pre,
                                  dest=recp,
                                  topic="multisig",
                                  serder=exn,
                                  attachment=atc, stream=v2, gvrsn=exn.pvrsn)

                while not self.postman.sent(said=exn.said):
                    yield self.tock

                self.postman.cues.clear()

            if isEndRole:
                while hab.fetchEndAllowed(cid=cid, role=role, eid=eid) is not allow:
                    self.rgy.processEscrows()
                    self.rvy.processEscrowReply()
                    yield self.tock

                print(f"End role authorization {'added' if allow else 'removed'} for role {role}")
            else:
                while hab.fetchUrl(eid=eid, scheme=scheme) != url:
                    self.rgy.processEscrows()
                    self.rvy.processEscrowReply()
                    yield self.tock

                if url:
                    print(f"Location {url} added for aid {eid} with scheme {scheme}")
                else:
                    print(f"Location removed for aid {eid} with scheme {scheme}")
            return True

        return False

    def vcp(self, attrs):
        """  Handle issue messages

        Parameters:
            attrs (dict): attributes of the reply message

        Returns:
            bool: True when the registry creation is approved and processed,
                otherwise False
            """
        said = attrs["d"]
        exn, pathed = cloneMessage(self.hby, said=said)

        sender = exn.ked['i']
        payload = exn.ked['a']
        usage = payload["usage"]
        gid = payload["gid"]
        hab = self.hby.habs[gid] if gid in self.hby.habs else None
        if hab is None:
            raise ValueError(f"credential issuer not a valid AID={gid}")

        contact = self.org.get(sender)
        senderAlias = contact['alias']

        embeds = exn.ked['e']
        print(f"\nGroup Credential Regitry Creation (from {senderAlias}):")
        print(f"Usage: {usage}:\n")

        if self.auto:
            approve = True
        else:
            yn = input(f"\nApprove [Y|n]? ")
            approve = yn in ('', 'y', 'Y')

        if approve:
            # Create and parse the event with "their" signatures
            registryName = input("Name for Registry: ")
            anc = embeds["anc"]
            aserder = SerderKERI(sad=anc)
            anc = bytearray(aserder.raw) + pathed["anc"]
            self.psr.parseOne(ims=bytes(anc))

            # Now sign the event and parse it with our signatures
            sigers = hab.sign(aserder.raw)
            anc = messagize(serder=aserder, sigers=sigers, framed=True)
            self.psr.parseOne(ims=bytes(anc))

            vcp = embeds["vcp"]
            vserder = SerderKERI(sad=vcp)
            try:
                self.rgy.tvy.processEvent(serder=vserder)
            except MissingAnchorError:
                pass

            self.rgy.makeRegistry(name=registryName, prefix=hab.pre, vcp=vserder)
            self.registrar.incept(vserder, aserder)

            smids = hab.db.signingMembers(pre=hab.pre)
            smids.remove(hab.mhab.pre)

            for recp in smids:  # this goes to other participants only as a signaling mechanism
                exn, atc = multisigRegistryInceptExn(
                    ghab=hab,
                    vcp=vserder.raw,
                    anc=anc,
                    usage=usage,
                    version=Vrsn_1_0,
                    kind=vserder.kind,
                )
                self.postman.send(src=hab.mhab.pre,
                                  dest=recp,
                                  topic="multisig",
                                  serder=exn,
                                  attachment=atc)

            while not self.registrar.complete(vserder.pre, sn=0):
                self.rgy.processEscrows()
                self.verifier.processEscrows()
                yield self.tock

            print(f"Registry {vserder.pre} created.")
            return True

        return False

    def iss(self, attrs):
        """  Handle issue messages

        Parameters:
            attrs (dict): attributes of the reply message

        Returns:
            bool: True when the credential issuance is approved and processed,
                otherwise False
            """
        said = attrs["d"]
        exn, pathed = cloneMessage(self.hby, said=said)

        sender = exn.ked['i']

        contact = self.org.get(sender)
        senderAlias = contact['alias']

        embeds = exn.ked['e']
        acdc = embeds["acdc"]
        schema = acdc['s']
        scraw = self.verifier.resolver.resolve(schema)
        if not scraw:
            raise ConfigurationError("Credential schema {} not found".format(schema))

        schemer = Schemer(raw=scraw)

        issr = acdc["i"]
        hab = self.hby.habs[issr] if issr in self.hby.habs else None
        if hab is None:
            raise ValueError(f"credential issuer not a valid AID={issr}")

        print(f"\nGroup Credential Issuance Proposed (from {senderAlias}):")
        print(f"Credential {acdc['d']}:")
        print(f"    Type: {schemer.sed['title']}")
        print(f"    Issued By: {hab.name} ({hab.pre})")

        if "i" in acdc["a"]:
            isse = acdc['a']['i']
            contact = self.org.get(isse)
            if contact is not None and "alias" in contact:
                print(f"    Issued To: {contact['alias']} ({isse})")
            else:
                print(f"    Issued To: Unknown AID ({isse})")

        print("    Data:")
        for k, v in acdc['a'].items():
            if k not in ('d', 'i'):
                print(f"        {k}: {v}")

        if self.auto:
            approve = True
        else:
            yn = input(f"\nApprove [Y|n]? ")
            approve = yn in ('', 'y', 'Y')

        if approve:
            # Create and parse the event with "their" signatures
            anc = embeds["anc"]
            aserder = SerderKERI(sad=anc)
            anc = bytearray(aserder.raw) + pathed["anc"]
            self.psr.parseOne(ims=bytes(anc))

            # Now sign the event and parse it with our signatures
            sigers = hab.sign(aserder.raw)
            anc = messagize(serder=aserder, sigers=sigers, framed=True)
            self.psr.parseOne(ims=bytes(anc))

            iss = embeds["iss"]
            iserder = SerderKERI(sad=iss)
            try:
                self.rgy.tvy.processEvent(serder=iserder)
            except MissingAnchorError:
                pass

            acdc = embeds["acdc"]
            creder = SerderACDC(sad=acdc)
            acdc = bytearray(creder.raw) + pathed["acdc"]
            self.psr.parseOne(ims=bytes(acdc))

            self.credentialer.issue(creder, iserder)
            self.registrar.issue(creder, iserder, aserder)

            smids = hab.db.signingMembers(pre=hab.pre)
            smids.remove(hab.mhab.pre)

            for recp in smids:  # this goes to other participants only as a signaling mechanism
                exn, atc = multisigIssueExn(
                    ghab=hab,
                    acdc=acdc,
                    iss=iserder.raw,
                    anc=anc,
                    version=Vrsn_1_0,
                    kind=iserder.kind,
                )
                self.postman.send(src=hab.mhab.pre,
                                  dest=recp,
                                  topic="multisig",
                                  serder=exn,
                                  attachment=atc)

            while not self.credentialer.complete(said=creder.said):
                self.rgy.processEscrows()
                self.verifier.processEscrows()
                yield self.tock

            print(f"Credential {creder.said} complete.")
            return True

        return False

    def rev(self, attrs):
        """  Handle revocation messages

        Parameters:
            attrs (dict): attributes of the reply message

        Returns:
            bool | None: True when the revocation is approved and processed,
                False when declined, or None when the credential SAID is invalid
            """
        said = attrs["d"]
        exn, pathed = cloneMessage(self.hby, said=said)

        sender = exn.ked['i']
        payload = exn.ked['a']
        said = payload['said']

        creder = self.verifier.reger.creds.get(keys=(said,))
        if creder is None:
            print(f"invalid credential SAID {said}")
            return

        contact = self.org.get(sender)
        senderAlias = contact['alias']

        embeds = exn.ked['e']
        scraw = self.verifier.resolver.resolve(creder.schema)
        if not scraw:
            raise ConfigurationError("Credential schema {} not found".format(creder.schema))

        schemer = Schemer(raw=scraw)

        hab = self.hby.habs[creder.israid]
        if hab is None:
            raise ValueError(f"credential issuer not a valid AID={creder.israid}")

        print(f"\nGroup Credential Revocation Proposed (from {senderAlias}):")
        print(f"Credential {creder.said}:")
        print(f"    Type: {schemer.sed['title']}")
        print(f"    Issued By: {hab.name} ({hab.pre})")

        # Resolve via .iseaid so an aggregate ('acg') credential names its issuee here too (#1529).
        isse = creder.iseaid
        if isse is not None:
            contact = self.org.get(isse)
            if contact is not None and "alias" in contact:
                print(f"    Issued To: {contact['alias']} ({isse})")
            else:
                print(f"    Issued To: Unknown AID ({isse})")

        if self.auto:
            approve = True
        else:
            yn = input(f"\nApprove Revocation [Y|n]? ")
            approve = yn in ('', 'y', 'Y')

        if approve:
            # Create and parse the event with "their" signatures
            anc = embeds["anc"]
            aserder = SerderKERI(sad=anc)
            anc = bytearray(aserder.raw) + pathed["anc"]
            self.psr.parseOne(ims=bytes(anc))

            # Now sign the event and parse it with our signatures
            sigers = hab.sign(aserder.raw)
            anc = messagize(serder=aserder, sigers=sigers, framed=True)
            self.psr.parseOne(ims=bytes(anc))

            rev = embeds["rev"]
            rserder = SerderKERI(sad=rev)
            try:
                self.rgy.tvy.processEvent(serder=rserder)
            except MissingAnchorError:
                pass

            self.registrar.revoke(creder, rserder, aserder)

            smids = hab.db.signingMembers(pre=hab.pre)
            smids.remove(hab.mhab.pre)

            for recp in smids:  # this goes to other participants only as a signaling mechanism
                exn, atc = multisigRevokeExn(
                    ghab=hab,
                    said=creder.said,
                    rev=rserder.raw,
                    anc=anc,
                    version=Vrsn_1_0,
                    kind=rserder.kind,
                )
                self.postman.send(src=hab.mhab.pre,
                                  dest=recp,
                                  topic="multisig",
                                  serder=exn,
                                  attachment=atc)

            while not self.registrar.complete(creder.said, sn=1):
                self.rgy.processEscrows()
                yield self.tock

            print(f"Credential {creder.said} revoked.")
            # Same resolution for the issuee this revocation is streamed to (#1529).
            recp = creder.iseaid
            if hab.witnesser() and recp is not None:
                msgs = []
                for msg in self.hby.db.clonePreIter(pre=creder.israid):
                    serder = SerderKERI(raw=msg)
                    atc = msg[serder.size:]
                    msgs.append((serder, atc))
                for msg in self.rgy.reger.clonePreIter(pre=creder.said):
                    serder = SerderKERI(raw=msg)
                    atc = msg[serder.size:]
                    msgs.append((serder, atc))

                for (serder, atc) in msgs:
                    self.postman.send(src=hab.mhab.pre, dest=recp, topic="credential", serder=serder,
                                      attachment=atc)

                last = msgs[-1][0]
                while not self.postman.sent(said=last.said):
                    yield self.tock

            return True

        return False
