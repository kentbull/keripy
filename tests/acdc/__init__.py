"""
tests.acdc tests package
"""

from keri import Protocols, Vrsn_2_0, versify
from keri.core import SerderACDC


def emptySectionSaids(authored):
    """Rebuild a JSON ACDC as WebOfTrust KERIpy's acdcmap sends it when each SAID
    in its attribute and rule sections is given as "" ."""
    def empty(block):
        return {label: "" if label == "d" else empty(value) if isinstance(value, dict) else value
                for label, value in block.items()}

    sad = dict(authored.sad)
    sad.update({label: empty(sad[label]) for label in ("a", "r") if isinstance(sad.get(label), dict)})
    size = len(authored.dumps(sad, kind=authored.kind))
    sad["v"] = versify(proto=Protocols.acdc, pvrsn=Vrsn_2_0, gvrsn=Vrsn_2_0,
                       kind=authored.kind, size=size)
    received = SerderACDC(raw=authored.dumps(sad, kind=authored.kind))
    assert received.said == authored.said
    return received
