# Padding Oracle Python kit

This kit plays the same games as the
[Challenge on the page](https://systemslibrarian.github.io/crypto-lab-padding-oracle/#challenge),
on your own computer. You need Python 3.10 or newer. There is nothing to install.

## Start here

1. Open `starters/leaky_server.py` and read it. It splits the ciphertext into its two blocks and
   sends the server two example pairs.
2. Run it. It returns eighteen question marks, so it wins no games yet.

   ```sh
   python3 run_game.py starters/leaky_server.py
   ```

3. Change the program until it wins.
4. Then run the same program against a server that checks a MAC (message authentication code) before
   it decrypts:

   ```sh
   python3 run_game.py starters/leaky_server.py --exercise encrypt-then-mac
   ```

On Windows, type `py` instead of `python3`.

## The two exercises

On the page, the first exercise is called "Read a message from a server that leaks padding validity".
The second is called "Run the same attack against Encrypt-then-MAC".

| Exercise | What the server does with your pair | What your program returns |
| --- | --- | --- |
| `leaky-server` | decrypts the block and says whether it ends in valid padding | the secret message, as bytes |
| `encrypt-then-mac` | checks a MAC first and refuses every pair that it did not make itself | the same, but here no program should win |

A block is 16 bytes. The secret message has 18 to 30 characters, so the ciphertext always has two
blocks, C1 and C2. The server uses AES-128 in CBC mode: it decrypts a block to 16 bytes, called the
intermediate value, and XORs them with the previous block. The previous block of C1 is the IV.

PKCS#7 padding fills the last block: n bytes, each with the value n. One missing byte is filled with
`01`, two missing bytes with `02 02`, and so on.

- `oracle.info()` returns a dictionary with `iv` (16 bytes) and `ciphertext` (32 bytes). You may call
  it up to 8 times per game.
- `oracle.query(pairs)` takes a list of 1 to 256 pairs and returns a list with one `True` or `False`
  for each pair. A pair is 32 bytes: the previous block, then the block to decrypt. You may send
  10,000 pairs per game, in at most 1,000 calls.

Every game makes a new message, a new key and a new IV. You win when you return exactly the secret
message, as bytes and without its padding. You have one answer per game.

`run_game.py` prints what happened in each game, then your success rate with a 95% interval.
Add `--trials 20` to play more games.

As on the page, your program runs in its own Python process and gets only the methods of the oracle.
The secret values stay in the other process. Your program may use 4 seconds for each game. An error, a
broken rule or more time than that ends the whole run, and the stopped game is not a win and not a loss.

## What is in the kit

- `starters/`: the program for you to finish.
- `solutions/`: one worked answer. Try it yourself first.
- `oracle.py`: the two servers and the rules of the game.
- `run_game.py`: plays the games and counts the wins.
- `labkit/`: the AES code that the servers use, small helper functions, and the code that runs your
  program in its own process. You do not need to read it.
- `tests/` and `fixtures/`: checks for the kit itself. Run them with
  `python3 -m unittest discover -s tests`.

The servers here are small teaching programs. Real software should use a maintained and reviewed
library with authenticated encryption, such as AES-GCM.
