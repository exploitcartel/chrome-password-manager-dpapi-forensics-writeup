import sys, json, base64
ls = json.load(open(sys.argv[1]))
raw = base64.b64decode(ls['os_crypt']['encrypted_key'])
print('prefix      :', raw[:5])
print('blob length :', len(raw) - 5, 'bytes (DPAPI blob, needs the user masterkey)')
open(sys.argv[2], 'wb').write(raw[5:])
print('saved       :', sys.argv[2])
