"""secp256k1 for the ES8 prototype: coincurve when installed, otherwise a pure-Python fallback.

The fallback exists so the tests and vectors can be run offline, with no compiled dependency.
It is slow and not constant-time: test use only, never for real keys. It reproduces coincurve's
outputs byte for byte (RFC6979 nonces as libsecp256k1 computes them, low-S DER ECDSA, BIP340
Schnorr); check_fallback() compares the two when both are available.

Set ES8_PURE=1 to force the fallback.
"""
import hashlib
import hmac
import os

P = 2 ** 256 - 2 ** 32 - 977
N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
G = (0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
     0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8)


# --------------------------------------------------------------------------- group arithmetic
# Jacobian coordinates; None is the point at infinity.

def _jadd(p, q):
    if p is None:
        return q
    if q is None:
        return p
    x1, y1, z1 = p
    x2, y2, z2 = q
    z1z1, z2z2 = z1 * z1 % P, z2 * z2 % P
    u1, u2 = x1 * z2z2 % P, x2 * z1z1 % P
    s1, s2 = y1 * z2 * z2z2 % P, y2 * z1 * z1z1 % P
    if u1 == u2:
        return _jdbl(p) if s1 == s2 else None
    h, r = (u2 - u1) % P, (s2 - s1) % P
    hh = h * h % P
    hhh = h * hh % P
    v = u1 * hh % P
    x3 = (r * r - hhh - 2 * v) % P
    y3 = (r * (v - x3) - s1 * hhh) % P
    return (x3, y3, h * z1 * z2 % P)


def _jdbl(p):
    if p is None:
        return None
    x, y, z = p
    if y == 0:
        return None
    yy = y * y % P
    s = 4 * x * yy % P
    m = 3 * x * x % P
    x3 = (m * m - 2 * s) % P
    y3 = (m * (s - x3) - 8 * yy * yy) % P
    return (x3, y3, 2 * y * z % P)


def _mul(k, pt):
    r, q = None, (pt[0], pt[1], 1)
    while k:
        if k & 1:
            r = _jadd(r, q)
        q = _jdbl(q)
        k >>= 1
    return _affine(r)


def _affine(p):
    if p is None:
        return None
    x, y, z = p
    zi = pow(z, P - 2, P)
    return (x * zi * zi % P, y * zi * zi * zi % P)


def _add(a, b):
    if a is None:
        return b
    if b is None:
        return a
    return _affine(_jadd((a[0], a[1], 1), (b[0], b[1], 1)))


def _lift_x(x):
    if x >= P:
        return None
    y2 = (pow(x, 3, P) + 7) % P
    y = pow(y2, (P + 1) // 4, P)
    if y * y % P != y2:
        return None
    return (x, y if y % 2 == 0 else P - y)


def _decode_point(b):
    if len(b) == 33 and b[0] in (2, 3):
        pt = _lift_x(int.from_bytes(b[1:], "big"))
        if pt is None:
            raise ValueError("invalid public key")
        return pt if (pt[1] & 1) == (b[0] & 1) else (pt[0], P - pt[1])
    if len(b) == 65 and b[0] == 4:
        x, y = int.from_bytes(b[1:33], "big"), int.from_bytes(b[33:], "big")
        if x >= P or y >= P or (y * y - x ** 3 - 7) % P:
            raise ValueError("invalid public key")
        return (x, y)
    raise ValueError("invalid public key")


def _encode_point(pt, compressed=True):
    x, y = pt
    if compressed:
        return bytes([2 + (y & 1)]) + x.to_bytes(32, "big")
    return b"\x04" + x.to_bytes(32, "big") + y.to_bytes(32, "big")


# --------------------------------------------------------------------------- nonces and encodings

def _rfc6979(key32, msg32, extra=None):
    """libsecp256k1's nonce_function_rfc6979: keydata = key || msg || extra(32, optional)."""
    data = key32 + msg32 + (extra or b"")
    v, k = b"\x01" * 32, b"\x00" * 32
    k = hmac.new(k, v + b"\x00" + data, hashlib.sha256).digest()
    v = hmac.new(k, v, hashlib.sha256).digest()
    k = hmac.new(k, v + b"\x01" + data, hashlib.sha256).digest()
    v = hmac.new(k, v, hashlib.sha256).digest()
    while True:
        v = hmac.new(k, v, hashlib.sha256).digest()
        n = int.from_bytes(v, "big")
        if 0 < n < N:
            yield n
        k = hmac.new(k, v + b"\x00", hashlib.sha256).digest()
        v = hmac.new(k, v, hashlib.sha256).digest()


def _der(r, s):
    def enc(x):
        b = x.to_bytes(32, "big").lstrip(b"\x00") or b"\x00"
        if b[0] & 0x80:
            b = b"\x00" + b
        return b"\x02" + bytes([len(b)]) + b
    body = enc(r) + enc(s)
    return b"\x30" + bytes([len(body)]) + body


def _parse_der(sig):
    """Strict DER, as BIP66 requires."""
    if len(sig) < 8 or len(sig) > 72 or sig[0] != 0x30 or sig[1] != len(sig) - 2:
        raise ValueError("bad DER")
    out, i = [], 2
    for _ in range(2):
        if sig[i] != 0x02:
            raise ValueError("bad DER")
        ln = sig[i + 1]
        v = sig[i + 2:i + 2 + ln]
        if ln == 0 or len(v) != ln or v[0] & 0x80 or (ln > 1 and v[0] == 0 and not v[1] & 0x80):
            raise ValueError("bad DER")
        out.append(int.from_bytes(v, "big"))
        i += 2 + ln
    if i != len(sig):
        raise ValueError("bad DER")
    return out


def _tagged(tag, msg):
    t = hashlib.sha256(tag.encode()).digest()
    return hashlib.sha256(t + t + msg).digest()


# --------------------------------------------------------------------------- coincurve-shaped API

class _PublicKey:
    def __init__(self, data):
        self.point = _decode_point(bytes(data))

    @classmethod
    def _from_point(cls, pt):
        o = cls.__new__(cls)
        o.point = pt
        return o

    def format(self, compressed=True):
        return _encode_point(self.point, compressed)

    def verify(self, sig, msg, hasher=None):
        """ECDSA over a 32-byte digest; like libsecp256k1, a high-S signature fails."""
        assert hasher is None and len(msg) == 32
        r, s = _parse_der(sig)
        if not (0 < r < N and 0 < s <= N // 2):
            return False
        e, w = int.from_bytes(msg, "big") % N, pow(s, N - 2, N)
        pt = _add(_mul(e * w % N, G), _mul(r * w % N, self.point))
        return pt is not None and pt[0] % N == r


class _PublicKeyXOnly:
    def __init__(self, data):
        if len(data) != 32:
            raise ValueError("x-only key must be 32 bytes")
        self.point = _lift_x(int.from_bytes(data, "big"))
        if self.point is None:
            raise ValueError("invalid x-only key")

    def verify(self, sig, msg):
        """BIP340 verification."""
        if len(sig) != 64:
            return False
        r, s = int.from_bytes(sig[:32], "big"), int.from_bytes(sig[32:], "big")
        if r >= P or s >= N:
            return False
        px = self.point[0].to_bytes(32, "big")
        e = int.from_bytes(_tagged("BIP0340/challenge", sig[:32] + px + msg), "big") % N
        R = _add(_mul(s, G), _mul(N - e, self.point))
        return R is not None and R[1] % 2 == 0 and R[0] == r


class _PrivateKey:
    def __init__(self, secret=None):
        d = int.from_bytes(secret, "big") if secret is not None else int.from_bytes(os.urandom(32), "big") % N
        if not 0 < d < N:
            raise ValueError("invalid private key")
        self.d = d
        self.public_key = _PublicKey._from_point(_mul(d, G))

    @classmethod
    def from_int(cls, n):
        return cls(n.to_bytes(32, "big"))

    def to_int(self):
        return self.d

    @property
    def secret(self):
        return self.d.to_bytes(32, "big")

    def sign(self, msg, hasher=None, custom_nonce=None, extra_entropy=None):
        """Low-S DER ECDSA with libsecp256k1's RFC6979 nonce (extra_entropy = its ndata)."""
        assert hasher is None and len(msg) == 32 and custom_nonce is None
        z = int.from_bytes(msg, "big") % N
        for k in _rfc6979(self.secret, msg, extra_entropy):
            R = _mul(k, G)
            r = R[0] % N
            if r == 0:
                continue
            s = pow(k, N - 2, N) * (z + r * self.d) % N
            if s == 0:
                continue
            return _der(r, min(s, N - s))

    def sign_schnorr(self, msg, aux_randomness=b"\x00" * 32):
        """BIP340 signing."""
        d = self.d if self.public_key.point[1] % 2 == 0 else N - self.d
        px = self.public_key.point[0].to_bytes(32, "big")
        t = (d ^ int.from_bytes(_tagged("BIP0340/aux", aux_randomness), "big")).to_bytes(32, "big")
        k = int.from_bytes(_tagged("BIP0340/nonce", t + px + msg), "big") % N
        if k == 0:
            raise ValueError("nonce is zero")
        R = _mul(k, G)
        if R[1] % 2:
            k = N - k
        e = int.from_bytes(_tagged("BIP0340/challenge", R[0].to_bytes(32, "big") + px + msg), "big") % N
        return R[0].to_bytes(32, "big") + ((k + e * d) % N).to_bytes(32, "big")


# --------------------------------------------------------------------------- selection

PURE = os.environ.get("ES8_PURE") == "1"
if not PURE:
    try:
        from coincurve import PrivateKey, PublicKey, PublicKeyXOnly
        BACKEND = "coincurve"
    except ImportError:
        PURE = True
if PURE:
    PrivateKey, PublicKey, PublicKeyXOnly = _PrivateKey, _PublicKey, _PublicKeyXOnly
    BACKEND = "pure-python"


def ecdsa_sign(key, digest, extra_entropy=None):
    """Low-S DER ECDSA over a 32-byte digest, RFC6979 nonce, optional 32-byte extra entropy."""
    if BACKEND == "coincurve":
        if extra_entropy is None:
            return key.sign(digest, hasher=None)
        from coincurve._libsecp256k1 import ffi, lib
        return key.sign(digest, hasher=None,
                        custom_nonce=(lib.secp256k1_nonce_function_rfc6979,
                                      ffi.new("unsigned char[32]", extra_entropy)))
    return key.sign(digest, hasher=None, extra_entropy=extra_entropy)


def check_fallback(rounds=50):
    """Compare the fallback with coincurve byte for byte (needs coincurve)."""
    import coincurve
    from coincurve._libsecp256k1 import ffi, lib
    for i in range(1, rounds + 1):
        sk = hashlib.sha256(b"key" + bytes([i])).digest()
        msg = hashlib.sha256(b"msg" + bytes([i])).digest()
        ent = hashlib.sha256(b"ent" + bytes([i])).digest()
        a, b = coincurve.PrivateKey(sk), _PrivateKey(sk)
        assert a.public_key.format() == b.public_key.format()
        assert a.public_key.format(False) == b.public_key.format(False)
        assert a.sign(msg, hasher=None) == b.sign(msg)
        assert a.sign(msg, hasher=None, custom_nonce=(lib.secp256k1_nonce_function_rfc6979,
                                                     ffi.new("unsigned char[32]", ent))) == b.sign(msg, extra_entropy=ent)
        assert a.sign_schnorr(msg, ent) == b.sign_schnorr(msg, ent)
        sig = a.sign(msg, hasher=None)
        assert _PublicKey(a.public_key.format()).verify(sig, msg)
        assert not _PublicKey(a.public_key.format()).verify(sig, bytes(32))
        x = a.public_key.format()[1:]
        assert _PublicKeyXOnly(x).verify(a.sign_schnorr(msg, ent), msg)
    return rounds
