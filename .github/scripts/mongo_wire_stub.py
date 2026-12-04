#!/usr/bin/env python3
"""A MongoDB wire-protocol stub for the HTTP smoke test. It is NOT MongoDB, and it uses no third-party code.

usage: python3 -I mongo_wire_stub.py <port> [--compressors snappy,zlib,zstd]

It answers only what No2SQL's read path asks for: the handshake (hello / isMaster over OP_QUERY and
OP_MSG, with compression negotiation), ping, endSessions, killCursors, listDatabases, listCollections and
find, from a small fixed dataset ("shop" with customers, products and orders). No auth, no writes.

Compressed messages (OP_COMPRESSED) are supported for snappy (own decoder, literal-only encoder, which
is valid snappy), zlib (zlib module) and zstd (compression.zstd, Python 3.14 or later; without it zstd is
not offered). On stderr it prints "ready <port>" once listening, then "compressed <name> <count>" for
each compressed reply, so a caller can tell which compressor the driver used.
"""
import asyncio, datetime, struct, sys, zlib

try:
    from compression import zstd
except ImportError:  # Python before 3.14
    zstd = None

argv = sys.argv[1:]
PORT = int(argv[0])
OFFERED = argv[argv.index('--compressors') + 1].split(',') if '--compressors' in argv else ['snappy', 'zlib', 'zstd']
SERVER = [c for c in OFFERED if c != 'zstd' or zstd is not None]
IDS = {'snappy': 1, 'zlib': 2, 'zstd': 3}
NAMES = {v: k for k, v in IDS.items()}
COUNTS = {}
OP_REPLY, OP_QUERY, OP_MSG, OP_COMPRESSED = 1, 2004, 2013, 2012


# ---- BSON: only the types this dataset and the driver's commands use ----
class ObjectId(bytes):
    pass

class Int64(int):
    pass

def _cstr(s):
    return s.encode() + b'\x00'

def encode(doc):
    out = bytearray()
    for key, value in doc.items():
        k = _cstr(key)
        if isinstance(value, bool):
            out += b'\x08' + k + (b'\x01' if value else b'\x00')
        elif isinstance(value, Int64):
            out += b'\x12' + k + struct.pack('<q', value)
        elif isinstance(value, int):
            out += (b'\x10' + k + struct.pack('<i', value)) if -2**31 <= value < 2**31 else (b'\x12' + k + struct.pack('<q', value))
        elif isinstance(value, float):
            out += b'\x01' + k + struct.pack('<d', value)
        elif isinstance(value, str):
            b = value.encode()
            out += b'\x02' + k + struct.pack('<i', len(b) + 1) + b + b'\x00'
        elif isinstance(value, ObjectId):
            out += b'\x07' + k + bytes(value)
        elif isinstance(value, datetime.datetime):
            ms = int((value.replace(tzinfo=datetime.timezone.utc) - datetime.datetime(1970, 1, 1, tzinfo=datetime.timezone.utc)).total_seconds() * 1000)
            out += b'\x09' + k + struct.pack('<q', ms)
        elif value is None:
            out += b'\x0a' + k
        elif isinstance(value, dict):
            out += b'\x03' + k + encode(value)
        elif isinstance(value, (list, tuple)):
            out += b'\x04' + k + encode({str(i): v for i, v in enumerate(value)})
        else:
            raise TypeError(f'cannot encode {type(value).__name__}')
    return struct.pack('<i', len(out) + 5) + bytes(out) + b'\x00'

def decode(buf, pos=0):
    end = pos + struct.unpack_from('<i', buf, pos)[0] - 1
    pos += 4
    doc = {}
    while pos < end:
        t = buf[pos]; pos += 1
        z = buf.index(b'\x00', pos); key = buf[pos:z].decode(); pos = z + 1
        if t == 0x01: doc[key] = struct.unpack_from('<d', buf, pos)[0]; pos += 8
        elif t == 0x02:
            n = struct.unpack_from('<i', buf, pos)[0]; doc[key] = buf[pos + 4:pos + 3 + n].decode(); pos += 4 + n
        elif t in (0x03, 0x04):
            n = struct.unpack_from('<i', buf, pos)[0]; sub = decode(buf, pos); pos += n
            doc[key] = list(sub.values()) if t == 0x04 else sub
        elif t == 0x05:
            n = struct.unpack_from('<i', buf, pos)[0]; doc[key] = bytes(buf[pos + 5:pos + 5 + n]); pos += 5 + n
        elif t == 0x07: doc[key] = ObjectId(buf[pos:pos + 12]); pos += 12
        elif t == 0x08: doc[key] = buf[pos] == 1; pos += 1
        elif t == 0x09: doc[key] = struct.unpack_from('<q', buf, pos)[0]; pos += 8
        elif t == 0x0a: doc[key] = None
        elif t == 0x10: doc[key] = struct.unpack_from('<i', buf, pos)[0]; pos += 4
        elif t == 0x11: doc[key] = struct.unpack_from('<Q', buf, pos)[0]; pos += 8
        elif t == 0x12: doc[key] = struct.unpack_from('<q', buf, pos)[0]; pos += 8
        elif t == 0x13: doc[key] = bytes(buf[pos:pos + 16]); pos += 16
        else: raise ValueError(f'unsupported BSON type 0x{t:02x} for {key!r}')
    return doc


# ---- snappy (raw format): full decoder, literal-only encoder ----
def _varint(buf, pos):
    shift = result = 0
    while True:
        b = buf[pos]; pos += 1
        result |= (b & 0x7f) << shift
        if b < 0x80: return result, pos
        shift += 7

def snappy_decompress(buf):
    size, pos = _varint(buf, 0)
    out = bytearray()
    while pos < len(buf):
        tag = buf[pos]; pos += 1
        kind = tag & 3
        if kind == 0:
            n = tag >> 2
            if n >= 60:
                extra = n - 59; n = int.from_bytes(buf[pos:pos + extra], 'little'); pos += extra
            n += 1
            out += buf[pos:pos + n]; pos += n
            continue
        if kind == 1:
            length = 4 + ((tag >> 2) & 7); offset = ((tag >> 5) << 8) | buf[pos]; pos += 1
        elif kind == 2:
            length = 1 + (tag >> 2); offset = int.from_bytes(buf[pos:pos + 2], 'little'); pos += 2
        else:
            length = 1 + (tag >> 2); offset = int.from_bytes(buf[pos:pos + 4], 'little'); pos += 4
        if offset == 0 or offset > len(out): raise ValueError('bad snappy offset')
        for _ in range(length):  # copies may overlap, so byte by byte
            out.append(out[-offset])
    if len(out) != size: raise ValueError('snappy size mismatch')
    return bytes(out)

def snappy_compress(data):
    out = bytearray()
    n = len(data)
    while True:  # length as varint
        b = n & 0x7f; n >>= 7
        out.append(b | (0x80 if n else 0))
        if not n: break
    for i in range(0, len(data), 65536):
        chunk = data[i:i + 65536]; m = len(chunk) - 1
        if m < 60: out.append(m << 2)
        elif m < 256: out += bytes([60 << 2, m])
        else: out += bytes([61 << 2]) + m.to_bytes(2, 'little')
        out += chunk
    return bytes(out)

def decompress(cid, raw, size):
    if cid == 1: return snappy_decompress(raw)
    if cid == 2: return zlib.decompress(raw)
    if cid == 3 and zstd is not None: return zstd.decompress(raw)
    raise ValueError(f'unsupported compressor id {cid}')

def compress(cid, data):
    return snappy_compress(data) if cid == 1 else zlib.compress(data) if cid == 2 else zstd.compress(data)


# ---- dataset and commands ----
def oid(n): return ObjectId(n.to_bytes(12, 'big'))
T0 = datetime.datetime(2026, 1, 15, 9, 30, 0)
DATA = {
    'shop': {
        'customers': [{'_id': oid(0x64a000000000000000000001 + i), 'name': f'Customer {i}', 'email': f'c{i}@example.com',
                       'tier': ['gold', 'silver'][i % 2], 'createdAt': T0 + datetime.timedelta(days=i),
                       'address': {'city': ['Pune', 'Austin', 'Leeds'][i % 3], 'zip': f'{41000 + i}'}} for i in range(6)],
        'products': [{'_id': oid(0x64b000000000000000000001 + i), 'sku': f'SKU-{100 + i}', 'name': f'Product {i}',
                      'price': 9.99 + i, 'inStock': i % 2 == 0, 'tags': ['a', 'b'][: (i % 2) + 1]} for i in range(5)],
        'orders': [{'_id': oid(0x64c000000000000000000001 + i), 'customerId': oid(0x64a000000000000000000001 + (i % 6)),
                    'productId': oid(0x64b000000000000000000001 + (i % 5)), 'quantity': 1 + i % 3,
                    'total': round(19.5 + i * 1.25, 2), 'status': ['new', 'paid', 'shipped'][i % 3],
                    'placedAt': T0 + datetime.timedelta(hours=i), 'note': None if i % 4 else "gift's wrap; rush"} for i in range(12)],
    },
    'admin': {}, 'config': {}, 'local': {},
}
connections = 0

def handle(cmd):
    global connections
    name = next(iter(cmd)); low = name.lower(); db = cmd.get('$db', 'admin')
    if low in ('hello', 'ismaster'):
        connections += 1
        doc = {'ismaster': True, 'isWritablePrimary': True, 'helloOk': True, 'maxBsonObjectSize': 16777216,
               'maxMessageSizeBytes': 48000000, 'maxWriteBatchSize': 100000,
               'localTime': datetime.datetime.now(datetime.timezone.utc).replace(tzinfo=None),
               'minWireVersion': 0, 'maxWireVersion': 21, 'readOnly': False, 'connectionId': connections, 'ok': 1.0}
        agreed = [c for c in (cmd.get('compression') or []) if c in SERVER]
        if agreed: doc['compression'] = agreed
        return doc
    if low in ('ping', 'endsessions', 'killcursors'):
        return {'ok': 1.0}
    if low == 'listdatabases':
        return {'databases': [{'name': n, 'sizeOnDisk': Int64(4096), 'empty': not c} for n, c in DATA.items()],
                'totalSize': Int64(16384), 'ok': 1.0}
    if low == 'listcollections':
        batch = [{'name': n, 'type': 'collection', 'options': {}, 'info': {'readOnly': False},
                  'idIndex': {'v': 2, 'key': {'_id': 1}, 'name': '_id_'}} for n in DATA.get(db, {})]
        return {'cursor': {'id': Int64(0), 'ns': f'{db}.$cmd.listCollections', 'firstBatch': batch}, 'ok': 1.0}
    if low == 'find':
        docs = list(DATA.get(db, {}).get(cmd[name], []))
        if cmd.get('limit'): docs = docs[:abs(cmd['limit'])]
        return {'cursor': {'id': Int64(0), 'ns': f'{db}.{cmd[name]}', 'firstBatch': docs}, 'ok': 1.0}
    print(f'unsupported command {name}', file=sys.stderr, flush=True)
    return {'ok': 0.0, 'errmsg': f"no such command: '{name}'", 'code': 59, 'codeName': 'CommandNotFound'}

async def serve(reader, writer):
    try:
        while True:
            head = await reader.readexactly(16)
            length, request_id, _, opcode = struct.unpack('<iiii', head)
            body = await reader.readexactly(length - 16)
            cid = None
            if opcode == OP_COMPRESSED:
                opcode, size, cid = struct.unpack_from('<iiB', body, 0)
                body = decompress(cid, body[9:], size)
                if len(body) != size: raise ValueError('uncompressed size mismatch')
            if opcode == OP_QUERY:
                pos = body.index(b'\x00', 4) + 1 + 8
                reply_op, payload = OP_REPLY, struct.pack('<iqii', 8, 0, 0, 1) + encode(handle(decode(body, pos)))
            elif opcode == OP_MSG:
                if body[4] != 0: raise ValueError('first OP_MSG section is not a body')
                reply_op, payload = OP_MSG, struct.pack('<i', 0) + b'\x00' + encode(handle(decode(body, 5)))
            else:
                raise ValueError(f'unsupported opcode {opcode}')
            if cid is not None:
                payload = struct.pack('<iiB', reply_op, len(payload), cid) + compress(cid, payload)
                reply_op = OP_COMPRESSED
                COUNTS[cid] = COUNTS.get(cid, 0) + 1
                print(f'compressed {NAMES[cid]} {COUNTS[cid]}', file=sys.stderr, flush=True)
            writer.write(struct.pack('<iiii', 16 + len(payload), 0, request_id, reply_op) + payload)
            await writer.drain()
    except (asyncio.IncompleteReadError, ConnectionResetError):
        pass
    except Exception as e:  # a stub bug must be visible, not a hang
        print(f'stub error: {type(e).__name__}: {e}', file=sys.stderr, flush=True)
    finally:
        writer.close()

async def main():
    server = await asyncio.start_server(serve, '127.0.0.1', PORT)
    print(f'ready {PORT} compressors={",".join(SERVER)}', file=sys.stderr, flush=True)
    async with server:
        await server.serve_forever()

if __name__ == '__main__':
    assert snappy_decompress(snappy_compress(b'abc' * 50000)) == b'abc' * 50000
    asyncio.run(main())
