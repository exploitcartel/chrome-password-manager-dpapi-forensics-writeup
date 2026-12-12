#!/usr/bin/env python3
"""Undo transfer.exe: AES-CBC with the key and IV found inside the .NET binary."""
import sys
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives import padding
KEY = b'PjoM95MpBdz85Kk7ewcXSLWCoAr7mRj1'   # 32 bytes -> AES-256
IV  = b'lR3soZqkaWZ9ojTX'                    # 16 bytes
src, dst = sys.argv[1], sys.argv[2]
data = open(src, 'rb').read()
dec = Cipher(algorithms.AES(KEY), modes.CBC(IV)).decryptor()
plain = dec.update(data) + dec.finalize()
un = padding.PKCS7(128).unpadder()
plain = un.update(plain) + un.finalize()
open(dst, 'wb').write(plain)
print('File decrypted and saved successfully.  (%d bytes)' % len(plain))
