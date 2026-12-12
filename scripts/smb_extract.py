#!/usr/bin/env python3
"""Reassemble the SMB2 session of traffic.pcapng and carve the transferred files (pure Python, nothing is executed)."""
import sys, struct, collections, os
import pcap_lib as L
pcap, outdir = sys.argv[1], sys.argv[2]
streams = L.load_streams(pcap)
print('TCP streams with payload:')
for k, pk in sorted(streams.items(), key=lambda kv: -sum(len(p[4]) for p in kv[1])):
    n = sum(len(p[4]) for p in pk)
    if n: print('  %s:%d <-> %s:%d  packets=%d  bytes=%d' % (k[0][0], k[0][1], k[1][0], k[1][1], len(pk), n))
key = [k for k in streams if any(e[1] == 445 for e in k)][0]
pk = streams[key]
cli = ('10.0.2.19', 50166)
srv = [e for e in key if e != cli][0]
def reasm(ep):
    seen = {}
    for n, ts, s, seq, data in pk:
        if s == ep: seen.setdefault(seq, data)
    out = bytearray(); exp = None
    for q in sorted(seen):
        if exp is None: exp = q
        if q > exp: out += b'\0' * (q - exp); exp = q
        d = seen[q]
        if q < exp: d = d[exp - q:]
        out += d; exp += len(d)
    return bytes(out)
cb, sb = reasm(cli), reasm(srv)
def frames(buf):
    i = 0
    while i + 4 <= len(buf):
        ln = struct.unpack('>I', buf[i:i+4])[0] & 0xffffff
        yield buf[i+4:i+4+ln]; i += 4 + ln
def split(m):
    out = []; i = 0
    while True:
        nxt = struct.unpack_from('<I', m, i + 20)[0]
        out.append(m[i:i+nxt] if nxt else m[i:])
        if not nxt: break
        i += nxt
    return out
def hdr(m): return struct.unpack_from('<H', m, 12)[0], struct.unpack_from('<I', m, 16)[0], struct.unpack_from('<Q', m, 24)[0]
cm = [x for f in frames(cb) for x in split(f)]
sm = [x for f in frames(sb) for x in split(f)]
names = {}; fid_name = {}; trees = []
for m in cm:
    c, fl, mid = hdr(m)
    if c == 5:
        no, nl = struct.unpack_from('<HH', m, 64 + 44); names[mid] = m[no:no+nl].decode('utf-16le')
    if c == 3:
        po, pl = struct.unpack_from('<HH', m, 64 + 4); t = m[po:po+pl].decode('utf-16le')
        if t not in trees: trees.append(t)
for m in sm:
    c, fl, mid = hdr(m)
    if c == 5 and fl & 1 and struct.unpack_from('<I', m, 8)[0] == 0 and mid in names:
        fid_name[m[64+64:64+80]] = names[mid]
print('\nSMB2 tree connects:'); [print('  ' + t) for t in trees]
writes = collections.defaultdict(dict); reads = {}; rdata = collections.defaultdict(dict)
for m in cm:
    c, fl, mid = hdr(m)
    if c == 9:
        do, ln, off = struct.unpack_from('<HIQ', m, 64 + 2); writes[fid_name.get(m[64+16:64+32], '?')][off] = m[do:do+ln]
    if c == 8:
        ln, off = struct.unpack_from('<IQ', m, 64 + 4); reads[mid] = (m[64+16:64+32], off)
for m in sm:
    c, fl, mid = hdr(m)
    if c == 8 and fl & 1 and mid in reads and struct.unpack_from('<I', m, 8)[0] == 0:
        do = m[64+2]; ln = struct.unpack_from('<I', m, 64+4)[0]; fid, off = reads[mid]
        rdata[fid_name.get(fid, '?')][off] = m[do:do+ln]
os.makedirs(outdir, exist_ok=True)
print('\nFiles seen in the SMB session:')
def dump(tag, store, prefix):
    for name, ch in store.items():
        size = max(o + len(d) for o, d in ch.items()); buf = bytearray(size)
        for o, d in ch.items(): buf[o:o+len(d)] = d
        if name in ('srvsvc', 'wkssvc'): continue
        open(os.path.join(outdir, prefix + name), 'wb').write(bytes(buf))
        print('  %-5s %-16s %10d bytes' % (tag, name, size))
dump('READ', rdata, 'server_')
dump('WRITE', writes, '')
