"""Read a secret message by asking a server one question: do you accept this pair of blocks?

oracle.info() returns a dictionary:
    "iv"          16 bytes
    "ciphertext"  32 bytes, two blocks: C1 and C2
oracle.query(pairs) takes a list of 1 to 256 pairs and returns a list of True or False.
    A pair is 32 bytes: a previous block, then the ciphertext block to decrypt.
    True means that the server accepts the pair. The leaky server accepts a pair
    when the decrypted block ends in valid padding.
You may send 10,000 pairs per game.

Return the message as bytes, without its padding. It has 18 to 30 characters:
capital letters and digits.
"""


def recover(oracle) -> bytes:
    info = oracle.info()
    iv = info["iv"]
    c1, c2 = blocks(info["ciphertext"], 16)

    # An example: two pairs in one call. The first pair is what the server itself made.
    # In the second pair, the last byte of the previous block is changed.
    changed = c1[:15] + bytes([c1[15] ^ 1])
    answers = oracle.query([c1 + c2, changed + c2])
    print("unchanged:", answers[0], "  changed:", answers[1])

    # TODO: use many more pairs to find every byte of both blocks.
    message = b"?" * 18
    return message
