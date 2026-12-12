import struct, re, datetime, collections
# ---------- pcapng parsing ----------
def blocks(path):
    data = open(path, 'rb').read(); i = 0
    while i < len(data):
        btype, blen = struct.unpack_from('<II', data, i)
        yield btype, data[i + 8:i + blen - 4]
        i += blen

def packets(path):
    n = 0
    for btype, body in blocks(path):
        if btype == 6:  # Enhanced Packet Block
            _, th, tl, cap, _ = struct.unpack_from('<IIIII', body, 0)
            n += 1
            yield n, ((th << 32) | tl) / 1e6, body[20:20 + cap]

def parse_frame(fr):
    if len(fr) < 14: return None
    et = struct.unpack('>H', fr[12:14])[0]; p = fr[14:]
    r = {'et': et}
    if et == 0x0800:
        ihl = (p[0] & 15) * 4; total = struct.unpack('>H', p[2:4])[0]
        r['proto'] = p[9]; r['src'] = '.'.join(map(str, p[12:16])); r['dst'] = '.'.join(map(str, p[16:20]))
        pl = p[ihl:total]  # total length removes Ethernet padding bytes
    else:
        return r
    if r['proto'] == 6 and len(pl) >= 20:
        sp, dp, seq = struct.unpack('>HHI', pl[:8]); off = (pl[12] >> 4) * 4
        r.update(sp=sp, dp=dp, seq=seq, flags=pl[13], data=pl[off:])
    return r

def utc(ts):
    return datetime.datetime.fromtimestamp(ts, datetime.timezone.utc).strftime('%Y-%m-%d %I:%M:%S %p UTC')

def load_streams(path):
    """Return {(endpointA, endpointB): [(packet_no, ts, src_endpoint, seq, payload), ...]}"""
    streams = collections.defaultdict(list)
    for n, ts, fr in packets(path):
        r = parse_frame(fr)
        if r and r.get('proto') == 6 and r.get('data'):
            key = tuple(sorted([(r['src'], r['sp']), (r['dst'], r['dp'])]))
            streams[key].append((n, ts, (r['src'], r['sp']), r['seq'], r['data']))
    return streams

def reassemble(pkts, src):
    seen = {}
    for n, ts, s, seq, data in pkts:
        if s == src: seen.setdefault(seq, data)
    return b''.join(seen[q] for q in sorted(seen))

def split_http(buf):
    out = []; i = 0
    while i < len(buf):
        j = buf.index(b'\r\n\r\n', i)
        head = buf[i:j].decode('latin1')
        m = re.search(r'Content-Length: (\d+)', head)
        n = int(m.group(1)) if m else 0
        out.append((head, buf[j + 4:j + 4 + n])); i = j + 4 + n
    return out

