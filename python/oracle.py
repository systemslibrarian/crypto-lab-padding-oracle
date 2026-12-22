"""The server and the rules of the game, in plain Python.

This is an independent version of the game on the page. It uses the same AES-128-CBC, the same
padding, the same MAC, the same limits and the same results. The AES code is in labkit/aes.py.
"""

import hashlib
import hmac
import secrets
from typing import NamedTuple

from labkit.aes import AES128
from labkit.helpers import xor

EXERCISES = ("leaky-server", "encrypt-then-mac")
BLOCK = 16
PAIR_BYTES = 32
INFO_LIMIT = 8
MAX_BATCH = 256
PAIR_BUDGET = 10_000
MAX_CALLS = 1_000
MAX_ANSWER = 16_384  # the page takes at most this many bytes in one value
ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"
SHORTEST_MESSAGE, LONGEST_MESSAGE = 18, 30


class Result(NamedTuple):
    won: bool
    title: str
    detail: str


class Secret(NamedTuple):
    """Everything that a new game draws. Your program sees only the IV and the ciphertext."""

    message: bytes
    aes_key: bytes
    iv: bytes
    mac_key: bytes


def fresh_secret():
    length = SHORTEST_MESSAGE + secrets.randbelow(LONGEST_MESSAGE - SHORTEST_MESSAGE + 1)
    message = "".join(secrets.choice(ALPHABET) for _ in range(length)).encode("ascii")
    return Secret(message, secrets.token_bytes(16), secrets.token_bytes(16), secrets.token_bytes(32))


def add_padding(message):
    """PKCS#7: add n bytes of the value n, so that the length becomes a multiple of 16."""
    count = BLOCK - len(message) % BLOCK
    return message + bytes([count]) * count


def valid_padding(block):
    count = block[-1]
    return 1 <= count <= BLOCK and block.endswith(bytes([count]) * count)


def cbc_encrypt(key, iv, padded):
    cipher, previous, out = AES128(key), iv, []
    for start in range(0, len(padded), BLOCK):
        previous = cipher.encrypt(xor(padded[start:start + BLOCK], previous))
        out.append(previous)
    return b"".join(out)


def explain(answer, message, server):
    """Name the first thing that went wrong."""
    if answer == message:
        return Result(True, "Message recovered", f"your {len(answer)} bytes are the secret message; pairs sent: {server.pairs_sent}")
    if server.exercise == "encrypt-then-mac":
        return Result(False, "The message does not match", f"the server refused {server.mac_rejections} of your {server.pairs_sent} pairs before it decrypted anything")
    if not answer:
        return Result(False, "No message", "you returned no bytes; the message is 18 to 30 characters long")
    if answer == add_padding(message):
        return Result(False, "The padding is still attached", "the last byte says how many padding bytes to cut off")
    common = min(len(answer), len(message))
    if common > BLOCK and len(answer) != len(message) and answer[:common] == message[:common]:
        return Result(False, "The message ends at the wrong place", f"your answer has {len(answer)} bytes and the message has {len(message)}; the last byte of the decrypted second block says how many padding bytes to cut off")
    if answer[:BLOCK] == message[:BLOCK]:
        return Result(False, "Only the first block is right", "in the last block, two values for the last byte give valid padding; only one of them makes that byte 01")
    right = sum(a == b for a, b in zip(answer, message))
    return Result(False, "The message does not match", f"{right} of the {len(message)} bytes are at the right place")


class Server:
    """The server that your program asks. It knows the keys."""

    def __init__(self, exercise, secret):
        self.exercise = exercise
        self.iv = secret.iv
        self.ciphertext = cbc_encrypt(secret.aes_key, secret.iv, add_padding(secret.message))
        self.pairs_sent = self.mac_rejections = 0
        self._cipher = AES128(secret.aes_key)
        self._mac_key = secret.mac_key
        self._decrypted = {}
        first, second = self.iv + self.ciphertext[:BLOCK], self.ciphertext
        self._tags = {self._mac(first), self._mac(second)}

    def _mac(self, pair):
        return hmac.digest(self._mac_key, pair, hashlib.sha256)

    def accepts(self, pair):
        """True when the server accepts a pair: a previous block, then the block to decrypt."""
        self.pairs_sent += 1
        if self.exercise == "encrypt-then-mac" and self._mac(pair) not in self._tags:
            self.mac_rejections += 1
            return False
        previous, block = pair[:BLOCK], pair[BLOCK:]
        # AES in plain Python is slow, so every block goes through it only once per game.
        if block not in self._decrypted:
            self._decrypted[block] = self._cipher.decrypt(block)
        return valid_padding(xor(self._decrypted[block], previous))


class Game:
    """One fresh game. Your program receives this object as `oracle`."""

    def __init__(self, exercise, secret=None):
        if exercise not in EXERCISES:
            raise ValueError(f"choose one of: {', '.join(EXERCISES)}")
        self._secret = secret or fresh_secret()
        self._server = Server(exercise, self._secret)
        self._info_calls = self._query_calls = self._pairs = 0

    def info(self, *arguments):
        """The IV (16 bytes) and the ciphertext (32 bytes, two blocks)."""
        # The same checks in the same order as the page. The page cannot tell info() from
        # info([]) or info(None), so neither does this.
        self._info_calls += 1
        if self._info_calls > INFO_LIMIT:
            raise RuntimeError(f"this game allows at most {INFO_LIMIT} calls to info()")
        empty = all(value is None or (isinstance(value, (list, tuple)) and not len(value)) for value in arguments)
        if len(arguments) > 1 or not empty:
            raise TypeError("Call oracle.info() with nothing between the parentheses.")
        return {"iv": self._server.iv, "ciphertext": self._server.ciphertext}

    def query(self, *arguments):
        """Send a list of 1 to 256 pairs. Returns one True or False for each pair."""
        # query(a, b) arrives on the page as the list [a, b], so it does here too.
        pairs = arguments[0] if len(arguments) == 1 else arguments
        self._query_calls += 1
        if self._query_calls > MAX_CALLS:
            raise RuntimeError(f"This game allows at most {MAX_CALLS} calls to oracle.query(). Put many pairs into one list: one call takes up to {MAX_BATCH}.")
        if not isinstance(pairs, (list, tuple)):
            raise TypeError("oracle.query() takes a list of pairs. For one pair, write oracle.query([previous + block]).")
        if not pairs:
            raise ValueError("oracle.query() needs at least one pair in its list.")
        if len(pairs) > MAX_BATCH:
            raise ValueError(f"One call to oracle.query() takes at most {MAX_BATCH} pairs, but you sent {len(pairs)}. Split them into several calls.")
        self._pairs += len(pairs)
        if self._pairs > PAIR_BUDGET:
            raise RuntimeError(f"Over budget: this game allows {PAIR_BUDGET} pairs in total, and this call brings your total to {self._pairs}.")
        for index, pair in enumerate(pairs):
            if not isinstance(pair, bytes):
                raise TypeError(f"Each pair must be bytes, but item {index} of your list is something else (the first item is item 0).")
            if len(pair) != PAIR_BYTES:
                raise ValueError(f"Each pair must be exactly {PAIR_BYTES} bytes: the previous block, then the ciphertext block. Item {index} of your list has {len(pair)} bytes (the first item is item 0).")
        return [self._server.accepts(pair) for pair in pairs]

    def finish(self, answer):
        if isinstance(answer, bytes):
            if len(answer) > MAX_ANSWER:
                raise ValueError(f"recover(oracle) returned {len(answer)} bytes, but an answer may have at most {MAX_ANSWER}. The message has {SHORTEST_MESSAGE} to {LONGEST_MESSAGE} characters.")
            return explain(answer, self._secret.message, self._server)
        if isinstance(answer, str):
            raise TypeError('recover(oracle) returned text, but it must return bytes. Turn text into bytes with text.encode("ascii").')
        if isinstance(answer, (int, float)) and not isinstance(answer, bool):
            raise TypeError("recover(oracle) returned a number, but it must return the message as bytes.")
        if isinstance(answer, (list, tuple)):
            raise TypeError("recover(oracle) returned a list, but it must return bytes. Turn a list of numbers into bytes with bytes(numbers).")
        raise TypeError("recover(oracle) must return the message as bytes.")


def create_game(exercise):
    return Game(exercise)
