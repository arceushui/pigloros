"""BLAKE3 (32-byte output, no key), because hashlib does not have it.

Used for one thing only: the contract's check that a saved export's member 0
hashes to repro_manifest.digest. Every other digest is treated as opaque.
"""
import struct

_IV = (0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A, 0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x5BE0CD19)
_ORDER = (2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8)
_CHUNK_START, _CHUNK_END, _PARENT, _ROOT = 1, 2, 4, 8
_M = 0xFFFFFFFF


def _mix(s, a, b, c, d, x, y):
    s[a] = (s[a] + s[b] + x) & _M
    t = s[d] ^ s[a]
    s[d] = ((t >> 16) | (t << 16)) & _M
    s[c] = (s[c] + s[d]) & _M
    t = s[b] ^ s[c]
    s[b] = ((t >> 12) | (t << 20)) & _M
    s[a] = (s[a] + s[b] + y) & _M
    t = s[d] ^ s[a]
    s[d] = ((t >> 8) | (t << 24)) & _M
    s[c] = (s[c] + s[d]) & _M
    t = s[b] ^ s[c]
    s[b] = ((t >> 7) | (t << 25)) & _M


def _compress(chaining, words, counter, length, flags):
    s = [*chaining, *_IV[:4], counter & _M, counter >> 32, length, flags]
    m = words
    for _ in range(7):
        _mix(s, 0, 4, 8, 12, m[0], m[1])
        _mix(s, 1, 5, 9, 13, m[2], m[3])
        _mix(s, 2, 6, 10, 14, m[4], m[5])
        _mix(s, 3, 7, 11, 15, m[6], m[7])
        _mix(s, 0, 5, 10, 15, m[8], m[9])
        _mix(s, 1, 6, 11, 12, m[10], m[11])
        _mix(s, 2, 7, 8, 13, m[12], m[13])
        _mix(s, 3, 4, 9, 14, m[14], m[15])
        m = [m[i] for i in _ORDER]
    return [s[i] ^ s[i + 8] for i in range(8)]


def _words(block):
    return struct.unpack("<16I", block.ljust(64, b"\0"))


def _chunk(data, counter, root):
    chaining = _IV
    blocks = range(0, max(len(data), 1), 64)
    for offset in blocks:
        block = data[offset:offset + 64]
        flags = _CHUNK_START if offset == 0 else 0
        if offset == blocks[-1]:
            flags |= _CHUNK_END | root
        chaining = _compress(chaining, _words(block), counter, len(block), flags)
    return chaining


def _subtree(data, counter, root):
    if len(data) <= 1024:
        return _chunk(data, counter, root)
    # The left side takes the largest power of two of whole chunks.
    left = 1024
    while left * 2 < len(data):
        left *= 2
    words = _subtree(data[:left], counter, 0) + _subtree(data[left:], counter + left // 1024, 0)
    return _compress(_IV, words, 0, 64, _PARENT | root)


def hexdigest(data):
    return struct.pack("<8I", *_subtree(bytes(data), 0, _ROOT)).hex()
