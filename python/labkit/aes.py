"""AES-128 for one 16-byte block at a time, in plain Python.

For this classroom game only. It is slow, and its running time depends on the key, so never use it
to protect real data. tests/test_kit.py compares it with RFC 3602 and with OpenSSL.
"""

import struct


def _double(value):
    """Multiply by 2 in the number system that AES uses for bytes."""
    value <<= 1
    return value ^ 0x11B if value > 0xFF else value


def _make_tables():
    """Build the AES tables from their definition instead of listing 256 numbers."""
    powers = [1]  # The powers of 3 reach every byte value except 0.
    while len(powers) < 255:
        powers.append(powers[-1] ^ _double(powers[-1]))
    logs = {value: index for index, value in enumerate(powers)}

    def times(a, b):
        return powers[(logs[a] + logs[b]) % 255] if a and b else 0

    box, back_box = [0] * 256, [0] * 256
    for value in range(256):
        inverse = powers[-logs[value]] if value else 0
        result = 0x63
        for turn in range(5):
            result ^= (inverse << turn | inverse >> 8 - turn) & 0xFF
        box[value], back_box[result] = result, value

    def turned(from_box, factors):
        """One table for each row: replace a byte and spread it over its column."""
        words = [struct.unpack(">I", bytes(times(byte, factor) for factor in factors))[0] for byte in from_box]
        return [[(word >> 8 * row | word << 32 - 8 * row) & 0xFFFFFFFF for word in words] for row in range(4)]

    return box, back_box, turned(box, (2, 1, 1, 3)), turned(back_box, (14, 9, 13, 11))


_BOX, _BACK_BOX, _FORWARD, _BACKWARD = _make_tables()


def _replace(word):
    return _BOX[word >> 24] << 24 | _BOX[word >> 16 & 255] << 16 | _BOX[word >> 8 & 255] << 8 | _BOX[word & 255]


def _run(block, round_keys, tables, box, step):
    """All 10 rounds. `step` is the direction in which the rows are shifted."""
    a = [word ^ key for word, key in zip(struct.unpack(">4I", block), round_keys[0])]
    t0, t1, t2, t3 = tables
    for keys in round_keys[1:-1]:
        a = [
            t0[a[i] >> 24] ^ t1[a[(i + step) % 4] >> 16 & 255] ^ t2[a[i - 2] >> 8 & 255] ^ t3[a[(i - step) % 4] & 255] ^ keys[i]
            for i in range(4)
        ]
    return struct.pack(">4I", *(
        (box[a[i] >> 24] << 24 | box[a[(i + step) % 4] >> 16 & 255] << 16 | box[a[i - 2] >> 8 & 255] << 8 | box[a[(i - step) % 4] & 255])
        ^ round_keys[-1][i]
        for i in range(4)
    ))


class AES128:
    """One 16-byte key, ready to encrypt or decrypt single blocks."""

    def __init__(self, key):
        words = list(struct.unpack(">4I", key))
        constant = 1
        while len(words) < 44:
            word = words[-1]
            if len(words) % 4 == 0:
                word = _replace((word << 8 | word >> 24) & 0xFFFFFFFF) ^ constant << 24
                constant = _double(constant)
            words.append(words[-4] ^ word)
        self._keys = [words[i:i + 4] for i in range(0, 44, 4)]
        self._back_keys = None

    def encrypt(self, block):
        return _run(block, self._keys, _FORWARD, _BOX, 1)

    def decrypt(self, block):
        if self._back_keys is None:
            t0, t1, t2, t3 = _BACKWARD
            middle = [
                [t0[_BOX[w >> 24]] ^ t1[_BOX[w >> 16 & 255]] ^ t2[_BOX[w >> 8 & 255]] ^ t3[_BOX[w & 255]] for w in keys]
                for keys in self._keys[1:-1]
            ]
            self._back_keys = [self._keys[-1], *reversed(middle), self._keys[0]]
        return _run(block, self._back_keys, _BACKWARD, _BACK_BOX, -1)
