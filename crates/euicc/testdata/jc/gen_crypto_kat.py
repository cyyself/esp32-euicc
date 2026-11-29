#!/usr/bin/env python3
"""Known answers for the javacard.security / javacardx.crypto natives
(rjcvm/src/jc/api_crypto.rs), from Python's hashlib / hmac / zlib and
the `cryptography` package.

usage: /usr/bin/python3 crates/euicc/testdata/jc/gen_crypto_kat.py > crates/euicc/testdata/jc/crypto_kat.txt

Lines (hex fields):
  digest|ALG|message|hash
  cipher|ALG|key type|key|iv|mode|input|output        (mode 1 decrypt, 2 encrypt)
  mac|ALG|key type|key|iv|message|mac
  ecdsa|ALG|private S|public W|message|DER signature  (verified by the card)
  ecdh|private S|peer W|shared x
  rsa|n|e|d|p|q|dp|dq|qinv
  rsasig|ALG|message|signature                       (PKCS#1 v1.5: deterministic)
  rsaraw|input|output                                 (input^e mod n)
  crc|ALG|init|data|value                             (JC: reflected, no complement)
"""
import hashlib
import hmac
import random
import zlib

from cryptography.hazmat.primitives import cmac, hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa, utils
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

try:
    from cryptography.hazmat.decrepit.ciphers.algorithms import TripleDES
except ImportError:  # older cryptography
    TripleDES = algorithms.TripleDES

rng = random.Random(20261126)


def rb(n):
    return bytes(rng.randrange(256) for _ in range(n))


def h(b):
    return b.hex()


out = []
w = out.append

# ---------------------------------------------------------------- digests
MD = {1: hashlib.sha1, 2: hashlib.md5, 4: hashlib.sha256, 5: hashlib.sha384, 6: hashlib.sha512, 7: hashlib.sha224}
for alg, f in MD.items():
    for m in (b'', b'abc', rb(1000)):
        w('digest|%d|%s|%s' % (alg, h(m), f(m).hexdigest()))


# ---------------------------------------------------------------- block ciphers
def ecb(kind, key, data, enc):
    algo = algorithms.AES(key) if kind == 'aes' else TripleDES(key * 3 if len(key) == 8 else key)
    c = Cipher(algo, modes.ECB())
    x = c.encryptor() if enc else c.decryptor()
    return x.update(data) + x.finalize()


def cbc(kind, key, iv, data, enc):
    algo = algorithms.AES(key) if kind == 'aes' else TripleDES(key * 3 if len(key) == 8 else key)
    c = Cipher(algo, modes.CBC(iv))
    x = c.encryptor() if enc else c.decryptor()
    return x.update(data) + x.finalize()


def pad(data, p, bs):
    if p == 'M1':
        return data + b'\0' * ((-len(data)) % bs if data else bs)
    if p == 'M2':
        d = data + b'\x80'
        return d + b'\0' * ((-len(d)) % bs)
    if p == 'PKCS5':
        n = bs - len(data) % bs
        return data + bytes([n]) * n
    return data


# (ALG, family, CBC, padding)
CIPHERS = [(1, 'des', True, None), (2, 'des', True, 'M1'), (3, 'des', True, 'M2'), (4, 'des', True, 'PKCS5'),
           (5, 'des', False, None), (6, 'des', False, 'M1'), (7, 'des', False, 'M2'), (8, 'des', False, 'PKCS5'),
           (13, 'aes', True, None), (14, 'aes', False, None), (22, 'aes', True, 'M1'), (23, 'aes', True, 'M2'),
           (24, 'aes', True, 'PKCS5'), (25, 'aes', False, 'M1'), (26, 'aes', False, 'M2'), (27, 'aes', False, 'PKCS5')]
for alg, fam, is_cbc, p in CIPHERS:
    bs = 16 if fam == 'aes' else 8
    for kl in ((16, 24, 32) if fam == 'aes' else (8, 16, 24)):
        ktype = 15 if fam == 'aes' else 3
        key = rb(kl)
        iv = rb(bs) if is_cbc else b''
        for n in ((3 * bs,) if p is None else (0, 5, bs, 2 * bs + 3)):
            pt = rb(n)
            padded = pad(pt, p, bs)
            ct = cbc(fam, key, iv, padded, True) if is_cbc else ecb(fam, key, padded, True)
            w('cipher|%d|%d|%s|%s|2|%s|%s' % (alg, ktype, h(key), h(iv), h(pt), h(ct)))
            if p != 'M1':  # M1 decryption keeps the zeros
                w('cipher|%d|%d|%s|%s|1|%s|%s' % (alg, ktype, h(key), h(iv), h(ct), h(pt)))


# ---------------------------------------------------------------- MACs
def cbc_mac(fam, key, iv, data):
    return cbc(fam, key, iv, data, True)[-(16 if fam == 'aes' else 8):]


for alg, ln, p in [(1, 4, None), (2, 8, None), (3, 4, 'M1'), (4, 8, 'M1'), (5, 4, 'M2'), (6, 8, 'M2'), (7, 4, 'PKCS5'),
                   (8, 8, 'PKCS5')]:
    for kl in (8, 16, 24):
        key = rb(kl)
        for n in ((8, 24) if p is None else (0, 7, 8, 21)):
            if p == 'M1' and n == 0:
                continue
            m = rb(n)
            iv = rb(8) if n == 8 else bytes(8)
            w('mac|%d|3|%s|%s|%s|%s' % (alg, h(key), h(iv), h(m), h(cbc_mac('des', key, iv, pad(m, p, 8))[:ln])))
# ISO 9797-1 MAC algorithm 3 (retail MAC): single DES with K1, the last block 3DES
for alg, ln, p in [(19, 4, 'M2'), (20, 8, 'M2'), (47, 4, 'M1'), (48, 8, 'M1')]:
    for kl in (16, 24):
        key = rb(kl)
        for n in (1, 8, 13, 16, 40):
            m = rb(n)
            d = pad(m, p, 8)
            k1, k2 = key[:8], key[8:16]
            k3 = key[16:24] if kl == 24 else k1
            hq = cbc('des', k1, bytes(8), d, True)[-8:]
            mac = ecb('des', k3, ecb('des', k2, hq, False), True)
            w('mac|%d|3|%s||%s|%s' % (alg, h(key), h(m), h(mac[:ln])))
for kl in (16, 24, 32):
    key = rb(kl)
    for n in (16, 48):
        m = rb(n)
        w('mac|18|15|%s||%s|%s' % (h(key), h(m), h(cbc_mac('aes', key, bytes(16), m))))
    for n in (0, 16, 20, 64):
        m = rb(n)
        c = cmac.CMAC(algorithms.AES(key))
        c.update(m)
        w('mac|49|15|%s||%s|%s' % (h(key), h(m), h(c.finalize())))
for alg, f in [(24, hashlib.sha1), (25, hashlib.sha256), (26, hashlib.sha384), (27, hashlib.sha512), (28, hashlib.md5)]:
    for kl in (5, 20, 64):
        key = rb(kl)
        for n in (0, 50, 200):
            m = rb(n)
            w('mac|%d|21|%s||%s|%s' % (alg, h(key), h(m), hmac.new(key, m, f).hexdigest()))

# ---------------------------------------------------------------- ECDSA, ECDH (P-256)
for alg, hh in [(17, hashes.SHA1()), (33, hashes.SHA256()), (34, hashes.SHA384()), (37, hashes.SHA224()),
                (38, hashes.SHA512())]:
    k = ec.derive_private_key(rng.randrange(1, 2 ** 255), ec.SECP256R1())
    s = k.private_numbers().private_value.to_bytes(32, 'big')
    pw = k.public_key().public_bytes(serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint)
    m = rb(70)
    sig = k.sign(m, ec.ECDSA(hh))
    w('ecdsa|%d|%s|%s|%s|%s' % (alg, h(s), h(pw), h(m), h(sig)))
for _ in range(3):
    a = ec.derive_private_key(rng.randrange(1, 2 ** 255), ec.SECP256R1())
    b = ec.derive_private_key(rng.randrange(1, 2 ** 255), ec.SECP256R1())
    bw = b.public_key().public_bytes(serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint)
    x = a.exchange(ec.ECDH(), b.public_key())
    w('ecdh|%s|%s|%s' % (h(a.private_numbers().private_value.to_bytes(32, 'big')), h(bw), h(x)))

# ---------------------------------------------------------------- RSA (1024)
k = rsa.generate_private_key(public_exponent=65537, key_size=1024)
pn = k.private_numbers()
n, e = pn.public_numbers.n, pn.public_numbers.e
B = lambda v, L=128: v.to_bytes(L, 'big')
w('rsa|%s|%s|%s|%s|%s|%s|%s|%s' % (h(B(n)), h(B(e, 3)), h(B(pn.d)), h(B(pn.p, 64)), h(B(pn.q, 64)), h(B(pn.dmp1, 64)),
                                   h(B(pn.dmq1, 64)), h(B(pn.iqmp, 64))))
for alg, hh in [(10, hashes.SHA1()), (40, hashes.SHA256()), (11, hashes.MD5()), (42, hashes.SHA512())]:
    m = rb(33)
    w('rsasig|%d|%s|%s' % (alg, h(m), h(k.sign(m, padding.PKCS1v15(), hh))))
x = int.from_bytes(rb(128), 'big') % n
w('rsaraw|%s|%s' % (h(B(x)), h(B(pow(x, e, n)))))


# ---------------------------------------------------------------- CRC
def crc(alg, init, data):
    poly, v = (0x8408, init) if alg == 1 else (0xEDB88320, init)
    for b in data:
        v ^= b
        for _ in range(8):
            v = v >> 1 ^ poly if v & 1 else v >> 1
    return v


for data in (b'123456789', rb(100)):
    for alg, inits in ((1, (0, 0xFFFF)), (2, (0, 0xFFFFFFFF))):
        for init in inits:
            w('crc|%d|%x|%s|%x' % (alg, init, h(data), crc(alg, init, data)))
# anchors: X.25 FCS and zlib CRC-32 are the complements with all-ones initial values
assert crc(1, 0xFFFF, b'123456789') ^ 0xFFFF == 0x906E
assert crc(2, 0xFFFFFFFF, b'123456789') ^ 0xFFFFFFFF == zlib.crc32(b'123456789') == 0xCBF43926
print('\n'.join(out))
