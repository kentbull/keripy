"""Which public keys of a peer an X25519 agreement may use.

Every honest key is a multiple of the base point, so it has the prime order of
the curve. Every other key is refused here, whatever CESR code it came with.
libsodium alone is not enough: it converts no bad Ed25519 key, but it agrees
with an X25519 key of mixed order, on the twist, or in a second spelling. The
rule and its names are those of keri-ts ``agreement-keys.ts``.
"""

import ctypes
from collections import namedtuple

import pysodium

from ..core import Matter, MtrDex

# The prime of the field that Curve25519 and Ed25519 share.
Prime = 2 ** 255 - 19
# The neutral element of Ed25519, encoded as a point.
NeutralPoint = (1).to_bytes(32, "little")
# X25519 coordinate -1. It has no image on Ed25519 and is of small order.
NoImage = Prime - 1

#: One usable public key: qb64 as it came, its CESR code, and the raw X25519 key.
PeerKey = namedtuple("PeerKey", "qb64 code raw")


class UnusableKeyError(ValueError):
    """A public key that no agreement may use.

    Attributes:
        reason (str): ``malformed`` for bytes that are not the one encoding of a
            point of the curve; ``smallOrder`` for a point of order 1, 2, 4 or 8,
            whose agreement anybody knows; ``mixedOrder`` for a prime-order point
            plus one of small order, which has several spellings.
    """
    def __init__(self, reason):
        super().__init__(f"the DH public key is refused: {reason}")
        self.reason = reason


def canonical(qb64, klas):
    """Parse exactly one canonical qualified primitive, without trailing data."""
    if not isinstance(qb64, str) or not qb64:
        raise ValueError("expected a canonical CESR string")
    try:
        material = klas(qb64=qb64)
    except Exception:
        raise ValueError("invalid CESR material") from None
    if material.qb64 != qb64:
        raise ValueError("noncanonical or trailing CESR material")
    return material


def peerKey(qb64):
    """Judge one public key of a peer and return it as a ``PeerKey``.

    An X25519 key (``C``) is used as it is. An Ed25519 key (``D`` or ``B``) is
    converted to X25519. Raises UnusableKeyError for a key that no agreement
    may use, and ValueError for anything that is not one of these three codes.
    """
    material = canonical(qb64, Matter)
    if material.code == MtrDex.X25519:
        reason, raw = _refusalOfCoordinate(material.raw), material.raw
    elif material.code in (MtrDex.Ed25519, MtrDex.Ed25519N):
        reason = _refusalOfPoint(material.raw)
        raw = None if reason else pysodium.crypto_sign_pk_to_box_pk(material.raw)
    else:
        raise ValueError(f"no DH salt is derived from a public key of code {material.code}")
    if reason:
        raise UnusableKeyError(reason)
    return PeerKey(qb64=qb64, code=material.code, raw=raw)


def _refusalOfCoordinate(raw):
    """Return why a raw X25519 key is refused, or None.

    It is judged as the Ed25519 point it is the image of. X25519 leaves out the
    sign of that point, which changes no point's order.
    """
    u = int.from_bytes(raw, "little")
    isCanonical = u < Prime  # Also false when the unused top bit is set.
    if not isCanonical:
        return "malformed"
    if u == NoImage:
        return "smallOrder"
    y = (u - 1) * pow(u + 1, -1, Prime) % Prime
    return _refusalOfPoint(y.to_bytes(32, "little"))


def _refusalOfPoint(raw):
    """Return why a raw Ed25519 key is refused, or None."""
    y = int.from_bytes(raw, "little") & (2 ** 255 - 1)  # The top bit is the sign of x.
    isCanonical = y < Prime
    if not isCanonical:
        return "malformed"
    eightfold = _eightfold(raw)
    isOnCurve = eightfold is not None
    if not isOnCurve:
        return "malformed"
    isSmallOrder = eightfold == NeutralPoint
    if isSmallOrder:
        return "smallOrder"
    isPrimeOrder = pysodium.sodium.crypto_core_ed25519_is_valid_point(raw) == 1
    if not isPrimeOrder:
        return "mixedOrder"
    return None


def _eightfold(raw):
    """Return eight times an encoded point, or None when it is not on the curve."""
    point = raw
    for _ in range(3):
        double = ctypes.create_string_buffer(32)
        if pysodium.sodium.crypto_core_ed25519_add(double, point, point) != 0:
            return None
        point = double.raw
    return point
