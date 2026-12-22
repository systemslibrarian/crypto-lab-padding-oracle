"""Checks for the take-home kit. Run from this folder's parent: python3 -m unittest discover -s tests"""

import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.dont_write_bytecode = True

import oracle  # noqa: E402
import run_game  # noqa: E402
from labkit.aes import AES128  # noqa: E402

FIXTURE = json.loads((ROOT / "fixtures" / "padding-recovery.json").read_text(encoding="utf-8"))
TRAP = FIXTURE["games"]["real_padding_comes_first"]
LUCKY = FIXTURE["games"]["byte_01_comes_first"]
SOLUTION = (ROOT / "solutions" / "leaky_server.py").read_text(encoding="utf-8")


def without(source, old, new):
    """The solution with one idea taken out."""
    if source.count(old) != 1:
        raise AssertionError(f"the solution no longer contains exactly once: {old}")
    return source.replace(old, new)


# The control never sets the known bytes to the next padding value, so only last bytes can be found.
CONTROL = without(SOLUTION, "tail = bytes(known ^ padding for known in intermediate[position + 1:])", "tail = previous[position + 1:]")
# This one takes the first valid value for the last byte, without the second question.
NAIVE = without(SOLUTION, "good = accepted(oracle, changed, block)", "pass")


def secret(game):
    return oracle.Secret(game["message"].encode("ascii"), *(bytes.fromhex(game[name]) for name in ("aes_key", "iv", "mac_key")))


def new_game(game=TRAP, exercise="leaky-server"):
    return oracle.Game(exercise, secret(game))


def load(source):
    """Compile a program the way run_game.py does, from text instead of a file."""
    code = compile(source, "<program>", "exec")
    namespace = {"__name__": "__student__"}
    namespace.update({name: getattr(run_game.helpers, name) for name in run_game.helpers.__all__})
    exec(code, namespace)
    return namespace["recover"]


def play(source, game):
    """Play one game with fixed values through the same door as run_game.py."""
    seen, errors = run_game.open_oracle(game)
    answer = load(source)(seen)
    if errors:
        raise errors[0]
    return game.finish(run_game.as_sent(answer))


class ServerTests(unittest.TestCase):
    def test_aes_and_cbc_reproduce_the_published_and_the_openssl_values(self):
        for case in FIXTURE["rfc3602"].values():
            key, iv, text, expected = (bytes.fromhex(case[name]) for name in ("key", "iv", "plaintext", "ciphertext"))
            self.assertEqual(oracle.cbc_encrypt(key, iv, text), expected)
            self.assertEqual(run_game.helpers.xor(AES128(key).decrypt(expected[:16]), iv), text[:16])
        for game in (TRAP, LUCKY):
            server = new_game(game)._server
            self.assertEqual(server.ciphertext.hex(), game["ciphertext"])
            self.assertEqual({tag.hex() for tag in server._tags}, set(game["mac_tags"]))
            self.assertEqual(32 - len(game["message"]), game["padding_bytes"])

    def test_every_last_byte_gets_the_answer_that_openssl_gives(self):
        for game in (TRAP, LUCKY):
            played = new_game(game)
            info = played.info()
            c1, c2 = info["ciphertext"][:16], info["ciphertext"][16:]
            changed = c1[:14] + bytes([c1[14] ^ 1]) + c1[15:]
            for previous, block, expected in (
                (info["iv"], c1, game["valid_last_bytes_block_1"]),
                (c1, c2, game["valid_last_bytes_block_2"]),
                (changed, c2, [game["last_byte_that_makes_01"]]),
            ):
                answers = played.query([previous[:15] + bytes([value]) + block for value in range(256)])
                self.assertEqual([value for value, yes in enumerate(answers) if yes], expected)

    def test_the_mac_server_accepts_only_the_pairs_it_made_itself(self):
        game = new_game(exercise="encrypt-then-mac")
        iv, both = game.info().values()
        c1, c2 = both[:16], both[16:]
        makes_01 = c1[:15] + bytes([TRAP["last_byte_that_makes_01"]])
        self.assertEqual(game.query([iv + c1, c1 + c2, makes_01 + c2, c2 + c1]), [False, True, False, False])
        self.assertEqual((game._server.pairs_sent, game._server.mac_rejections), (4, 2))
        self.assertEqual(new_game().query([makes_01 + c2]), [True])

    def test_valid_padding_is_n_bytes_of_the_value_n(self):
        text = b"ABCDEFGHJKLMNPQR"
        for count in range(1, 17):
            self.assertTrue(oracle.valid_padding(text[count:] + bytes([count]) * count))
        for ending in (b"\x00", b"\x02", b"\x03\x02", b"\x02\x03\x03", b"\x11", b"\x10"):
            self.assertFalse(oracle.valid_padding(text[len(ending):] + ending))
        self.assertEqual(oracle.add_padding(b"A" * 30)[-3:], b"A\x02\x02")
        self.assertEqual(oracle.add_padding(b"A" * 16), b"A" * 16 + b"\x10" * 16)


class GameTests(unittest.TestCase):
    def test_only_the_exact_message_wins_and_the_titles_say_why_not(self):
        message = TRAP["message"].encode("ascii")
        for answer, title in (
            (message, "Message recovered"),
            (message + b"\x02\x02", "The padding is still attached"),
            (message + b"\x02", "The message ends at the wrong place"),
            (message[:29], "The message ends at the wrong place"),
            (message[:17], "The message ends at the wrong place"),
            (message[:28] + b"?", "Only the first block is right"),
            (message[:16], "Only the first block is right"),
            (message[:15], "The message does not match"),
            (message.lower(), "The message does not match"),
            (bytes(30), "The message does not match"),
            (b"", "No message"),
        ):
            result = new_game().finish(answer)
            self.assertEqual((result.won, result.title), (answer == message, title), answer)
        self.assertIn("5 of the 30 bytes", new_game().finish(message[:5] + b"??").detail)
        for answer in (b"", message[:16], bytes(30)):
            self.assertIn("refused 0 of your 0 pairs", new_game(exercise="encrypt-then-mac").finish(answer).detail)
        self.assertTrue(new_game(exercise="encrypt-then-mac").finish(message).won)
        self.assertEqual(new_game().finish(bytes(oracle.MAX_ANSWER)).title, "The message does not match")
        with self.assertRaisesRegex(ValueError, "at most 16384"):  # the page takes no longer answer
            new_game().finish(bytes(oracle.MAX_ANSWER + 1))

    def test_every_game_is_new_and_info_gives_no_secret(self):
        made = [oracle.fresh_secret() for _ in range(300)]
        for part in range(4):
            self.assertEqual(len({each[part] for each in made}), 300)
        self.assertEqual({len(each.message) for each in made}, set(range(18, 31)))
        self.assertEqual(set(b"".join(each.message for each in made)), set(oracle.ALPHABET.encode("ascii")))
        facts = new_game().info()
        self.assertEqual({name: value.hex() for name, value in facts.items()}, {"iv": TRAP["iv"], "ciphertext": TRAP["ciphertext"]})

    def test_wrong_types_wrong_lengths_and_limits_stop_the_game(self):
        for wrong in (None, "text", 7, 1.5, True, [77, 69], (b"a", b"b"), {"message": b"a"}):
            with self.assertRaises(TypeError):
                new_game().finish(wrong)
        pair = bytes(32)
        for wrong, says in (
            ((pair,), "takes a list"), ((None,), "takes a list"), ((7,), "takes a list"), (("text",), "takes a list"), (({},), "takes a list"),
            ((), "at least one pair"), (([],), "at least one pair"),
            (([pair] * 257,), "at most 256 pairs, but you sent 257"),
            (([pair, [1, 2]],), "item 1 of your list"), ((pair, None), "item 1 of your list"),
            (([pair, pair, bytes(16)],), "Item 2 of your list has 16 bytes"), (([bytes(33)],), "has 33 bytes"),
        ):
            game = new_game()
            with self.assertRaisesRegex((TypeError, ValueError), says):
                game.query(*wrong)
            self.assertEqual(game._server.pairs_sent, 0)
        self.assertEqual(new_game().query(pair, pair), [False, False])  # as on the page, a list of two

        game = new_game()
        for _ in range(39):
            game.query([pair] * 256)
        game.query([pair] * 16)
        self.assertEqual(game._server.pairs_sent, oracle.PAIR_BUDGET)
        with self.assertRaisesRegex(RuntimeError, "10000 pairs in total"):
            game.query([7])  # the total is looked at before the items, as on the page
        game = new_game()
        for _ in range(oracle.MAX_CALLS):
            game.query([pair])
        with self.assertRaisesRegex(RuntimeError, "at most 1000 calls"):
            game.query("text")  # the number of calls is looked at first, as on the page

        for wrong in (("please",), (False,), (None, None), ([1],), (b"",), (0,), ({},)):
            with self.assertRaises(TypeError):
                new_game().info(*wrong)
        game = new_game()
        for empty in ((), (None,), ([],), ((),), (), (), (), ()):  # as on the page, these all mean no argument
            game.info(*empty)
        with self.assertRaisesRegex(RuntimeError, "at most 8 calls"):
            game.info("please")

    def test_the_program_sees_only_info_and_query_and_a_caught_error_still_ends_the_game(self):
        game = oracle.create_game("leaky-server")
        self.assertEqual([name for name in dir(game) if not name.startswith("_")], ["finish", "info", "query"])
        cheat = without(SOLUTION, "    iv = info", "    try:\n        oracle.query([])\n    except ValueError:\n        pass\n    iv = info")
        with self.assertRaisesRegex(ValueError, "at least one pair"):
            play(cheat, new_game())


class ProgramTests(unittest.TestCase):
    def test_the_solution_wins_and_the_control_and_starter_do_not(self):
        for _ in range(5):
            result = run_game.play(load(SOLUTION), "leaky-server")
            self.assertTrue(result.won)
            self.assertIn(f"pairs sent: {FIXTURE['solution_pairs']}", result.detail)
            self.assertFalse(run_game.play(load(CONTROL), "leaky-server").won)
            closed = run_game.play(load(SOLUTION), "encrypt-then-mac")
            self.assertEqual((closed.won, closed.title), (False, "The message does not match"))

    def test_a_program_may_also_await_the_oracle_as_on_the_page(self):
        source = "async def recover(oracle):\n    info = await oracle.info()\n    return (await oracle.query([info['ciphertext']])) and b'x'\n"
        self.assertEqual(run_game.play(load(source), "leaky-server").title, "The message does not match")

    def test_the_first_valid_last_byte_is_not_always_the_right_one(self):
        self.assertEqual(play(NAIVE, new_game(TRAP)).title, "Only the first block is right")
        self.assertTrue(play(NAIVE, new_game(LUCKY)).won)
        self.assertTrue(play(SOLUTION, new_game(TRAP)).won)
        self.assertTrue(play(SOLUTION, new_game(LUCKY)).won)

    def test_the_command_line_picks_the_exercise_and_counts(self):
        for folder, extra, line in (
            ("solutions", [], "leaky-server: 2/2 wins"),
            ("starters", [], "leaky-server: 0/2 wins"),
            ("solutions", ["--exercise", "encrypt-then-mac"], "encrypt-then-mac: 0/2 wins"),
        ):
            command = [sys.executable, "-B", str(ROOT / "run_game.py"), str(ROOT / folder / "leaky_server.py"), "--trials", "2", *extra]
            done = subprocess.run(command, capture_output=True, text=True, check=True, cwd=ROOT)
            self.assertIn(line, done.stdout)


if __name__ == "__main__":
    unittest.main()
