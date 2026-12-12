#!/usr/bin/env python3
"""Build the John the Ripper hash ($DPAPImk$) of a DPAPI masterkey file (same format as DPAPImk2john, local context)."""
import sys, struct
mkf, sid = sys.argv[1], sys.argv[2]
d = open(mkf, 'rb').read()
mklen = struct.unpack_from('<Q', d, 96)[0]
mk = d[128:128 + mklen]
ver, salt = struct.unpack_from('<I', mk, 0)[0], mk[4:20]
rounds, halg, ealg = struct.unpack_from('<III', mk, 20)
assert (ver, halg, ealg) == (2, 0x800e, 0x6610)          # v2, SHA-512, AES-256
ct = mk[32:]
print('$DPAPImk$2*1*%s*aes256*sha512*%d*%s*%d*%s' % (sid, rounds, salt.hex(), len(ct) * 2, ct.hex()))
