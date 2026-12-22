"""Worked solution: change the previous block until the padding is valid, one byte at a time.

The server decrypts a block to 16 bytes, the intermediate value, and XORs them with the
previous block. We choose the previous block. So one yes about the padding tells us one
byte of the intermediate value.
"""

BLOCK = 16


def recover(oracle) -> bytes:
    info = oracle.info()
    iv = info["iv"]
    c1, c2 = blocks(info["ciphertext"], BLOCK)
    # The real previous block of C1 is the IV. The real previous block of C2 is C1.
    padded = read_block(oracle, iv, c1) + read_block(oracle, c1, c2)
    # The last byte says how many padding bytes to cut off.
    return padded[:-padded[-1]]


def read_block(oracle, previous, block):
    intermediate = bytearray(BLOCK)
    for position in range(BLOCK - 1, -1, -1):  # from the last byte to the first
        padding = BLOCK - position  # 1 for the last byte, then 2, 3, ... 16
        # The bytes after this one are known, so we can make each of them decrypt to `padding`.
        tail = bytes(known ^ padding for known in intermediate[position + 1:])
        # Try every value for this byte. The bytes before it stay as they were.
        tests = [previous[:position] + bytes([value]) + tail for value in range(256)]
        good = accepted(oracle, tests, block)
        if position == BLOCK - 1:
            # The last byte may now be 01, or it may be the end of real padding such as 02 02.
            # Change the byte before it and ask again: only 01 is still valid.
            changed = [test[:14] + bytes([test[14] ^ 1]) + test[15:] for test in good]
            good = accepted(oracle, changed, block)
        if good:
            # Now this byte decrypts to `padding`, and it is the intermediate byte XOR our value.
            intermediate[position] = good[0][position] ^ padding
        # Without any yes, this byte stays unknown (0). That happens when a server checks a MAC first.
    return xor(intermediate, previous)


def accepted(oracle, tests, block):
    """Send all tests in one call and keep the ones that the server accepts."""
    if not tests:
        return []
    answers = oracle.query([test + block for test in tests])
    return [test for test, yes in zip(tests, answers) if yes]
