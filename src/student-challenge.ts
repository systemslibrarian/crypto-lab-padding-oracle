import 'crypto-lab-hidden-bit/experiments/style.css';
import {
  mountStudentWorkspace,
  type StudentExercise,
  type StudentWorkspace,
} from 'crypto-lab-hidden-bit/experiments';

import solution from '../python/solutions/leaky_server.py?raw';
import starter from '../python/starters/leaky_server.py?raw';
import {
  INFO_LIMIT,
  LONGEST_MESSAGE,
  MAX_BATCH,
  MAX_CALLS,
  PAIR_BUDGET,
  PAIR_BYTES,
  SHORTEST_MESSAGE,
  createPaddingRecoveryChallenge,
} from './challenge/padding-recovery.ts';
import { HINTS } from './challenge-hints.ts';

/** The shared panel can also run JavaScript. This lab offers Python only, so this is never shown. */
const UNUSED_JAVASCRIPT = 'async function attack() { return new Uint8Array(1); }';

const count = (value: number): string => value.toLocaleString('en-US');

const RECOVERY_SUCCESS = 'Recovery success is the share of fresh games you won. A game counts as won when you return exactly the secret message of that game, without its padding. The result is about this lab’s two small servers. It does not mean that AES is broken, and it says nothing about any real server.';

const INPUT_HINT = `Return the secret message as bytes, without its padding. It has ${SHORTEST_MESSAGE} to ${LONGEST_MESSAGE} characters.`;

const API_HINT = `def recover(oracle) -> bytes. oracle.info() returns a dictionary with "iv" (16 bytes) and "ciphertext" (32 bytes). oracle.query(pairs) takes a list of 1 to ${MAX_BATCH} pairs and returns a list of True or False. A pair is ${PAIR_BYTES} bytes: the previous block, then the ciphertext block to decrypt.`;

const BUDGET = `You may send ${count(PAIR_BUDGET)} pairs per game, in at most ${count(MAX_CALLS)} calls to oracle.query(). Calling oracle.info() is free, up to ${INFO_LIMIT} times. You get one answer per game.`;

const VAUDENAY = { href: 'https://doi.org/10.1007/3-540-46035-7_35', label: 'Vaudenay (2002), the paper that described this attack' };

export const leakyServer: StudentExercise<Uint8Array> = {
  id: 'padding-oracle-leaky-server',
  label: 'Read a message from a server that leaks padding validity',
  description:
    'You send pairs of blocks, and the leaky CBC server decrypts the second block of each pair. It never shows you the plaintext. It only says whether the decrypted block ends in valid padding.',
  inputHint: INPUT_HINT,
  apiHint: API_HINT,
  metric: { kind: 'recovery', explanation: RECOVERY_SUCCESS },
  card: {
    construction:
      'AES-128 in CBC mode with PKCS#7 padding. The tabs before this one attack the same leaky server. The server decrypts a ciphertext block to 16 bytes, the intermediate value, and XORs them with the previous block. PKCS#7 padding fills the last block with n bytes of the value n: 01, or 02 02, or 03 03 03, and so on.',
    game:
      'You receive the IV and two ciphertext blocks. Send the server pairs of blocks: a previous block that you choose, then a ciphertext block. The server answers each pair with True (valid padding) or False. Return the whole message.',
    budget: BUDGET,
    predict:
      'Before you run anything, work out how many pairs you need to find one byte, one block and both blocks.',
    notes: [`One call can carry up to ${MAX_BATCH} pairs, one for every value that a byte can have.`],
    links: [
      VAUDENAY,
      { href: 'https://datatracker.ietf.org/doc/html/rfc5652#section-6.3', label: 'RFC 5652, section 6.3, the padding rule' },
    ],
  },
  starter: UNUSED_JAVASCRIPT,
  python: { starter, apiHint: API_HINT },
  worked: {
    source: UNUSED_JAVASCRIPT,
    pythonSource: solution,
    title: 'Make the padding valid, one byte at a time',
    prediction: 'Every fresh game is won: 100% success, with 8,195 pairs per game.',
    explanation:
      'We choose the previous block, so we choose what each decrypted byte is XORed with. For the last byte we try all 256 values. One of them makes the byte 01, which is valid padding. This value XOR 01 is the last byte of the intermediate value. Then we make the last byte 02 and look for the value that makes the ending 02 02, and so on. When all 16 bytes of the intermediate value are known, we XOR them with the real previous block and get the plaintext. The last byte of a block needs one more question. In the last block, a second value also gives valid padding: the one that leaves the real padding as it is. So we change the byte before it and ask again. Only 01 stays valid. The Encrypt-then-MAC server in the second exercise refuses a changed pair before it decrypts anything, so it gives no such answers.',
  },
  hints: HINTS['padding-oracle-leaky-server'],
  createGame: () => createPaddingRecoveryChallenge('leaky-server'),
};

export const encryptThenMac: StudentExercise<Uint8Array> = {
  id: 'padding-oracle-encrypt-then-mac',
  label: 'Run the same attack against Encrypt-then-MAC',
  description:
    'This server checks a MAC (message authentication code) over every pair before it decrypts. It refuses every pair that it did not make itself.',
  inputHint: INPUT_HINT,
  apiHint: API_HINT,
  metric: { kind: 'recovery', explanation: RECOVERY_SUCCESS },
  card: {
    construction:
      'The same encryption and the same padding. This server also has a secret MAC key. A MAC is a short tag, and only someone with the key can compute it. The server made a MAC over each of its own two pairs: the IV with block 1, and block 1 with block 2. When a pair arrives, the server first computes its MAC and compares it with these two. Only a pair that passes is decrypted.',
    game:
      'You receive the same kind of values as in the first exercise, and you can ask the same questions. Now False can also mean that the MAC check failed. Run your program from the first exercise here without changing it.',
    budget: BUDGET,
    predict: 'Before you run, decide how often your program from the first exercise will recover the message here.',
    notes: ['You send no MAC here, because the server keeps its own two MACs. In a real protocol, the sender sends the MAC together with the ciphertext.'],
    links: [
      { href: 'https://datatracker.ietf.org/doc/html/rfc7366#section-3', label: 'RFC 7366, section 3, Encrypt-then-MAC in TLS' },
      { href: 'https://doi.org/10.6028/nist.sp.800-38a', label: 'NIST SP 800-38A, the CBC mode' },
    ],
  },
  starter: UNUSED_JAVASCRIPT,
  python: { starter, apiHint: API_HINT },
  worked: {
    source: UNUSED_JAVASCRIPT,
    pythonSource: solution,
    title: 'The same program, against a server that checks a MAC first',
    prediction: 'No fresh game is won: 0% success.',
    explanation:
      'This is the program from the first exercise, unchanged. To make a MAC for a changed pair you need the secret MAC key. So the server refuses every changed pair, whatever its padding would be. It decrypts only the two pairs that it made itself, and the answers to those two are the same in every game. So no answer depends on the message. The server still uses CBC mode and the same padding. The fix is the order: check the MAC first, then decrypt.',
  },
  hints: HINTS['padding-oracle-encrypt-then-mac'],
  createGame: () => createPaddingRecoveryChallenge('encrypt-then-mac'),
};

export function mountPaddingOracleChallenge(panel: HTMLElement): StudentWorkspace {
  panel.classList.add('student-workspace');
  return mountStudentWorkspace(panel, {
    exercises: [leakyServer, encryptThenMac],
    kind: 'Recover',
    level: 'Intermediate',
    heading: 'Challenge',
    kicker: 'STUDENT-WRITTEN PYTHON',
    goal: 'Recover a secret message from yes/no answers about its padding.',
    intro:
      'In the tabs before this one, the lab ran the padding oracle attack for you. Here you write the attack yourself in Python and measure how often it works. The first server is the leaky one: it tells you whether the padding is valid. The second server checks a MAC (message authentication code) before it decrypts. The same program should fail there.',
    rules:
      `Every game makes a new secret message of ${SHORTEST_MESSAGE} to ${LONGEST_MESSAGE} characters (capital letters and digits), a new AES key and a new IV. The server encrypts the message to two blocks. You win a game when you return exactly that message, without its padding. The lab counts pairs, not calls: a list of 256 pairs counts as 256. An exception, a wrong return type, too many pairs or a timeout stops the run as an error. It is never counted as a win.`,
    runtimeHint:
      'Every game starts your program again from the beginning, with a new message and new keys. Your Python runs inside this page, in a separate worker. A program that needs more than 4 seconds is stopped, and the next run starts clean.',
    traceHint:
      'This shows what your program sent, what the server answered and what the lab decided about your message. The keys are never shown to your program.',
    languages: ['python'],
    classroom: {
      title: 'A classroom experiment',
      steps: [
        'Write down how many pairs you expect to need for one byte, for one block and for the whole message.',
        'Run the starter without changing it. Explain why the unchanged pair is accepted and the changed pair is not.',
        'Find only the last byte of each block first. In the second block, two different values give valid padding. Explain where the second one comes from.',
        'Finish the program. Predict how often it would win if it always used the first valid value for the last byte. Then remove your extra check and measure it with 20 games.',
        'Switch to the second exercise and run the same program. Explain why no answer helps you there.',
      ],
      handIn: 'Hand in your program, the exported results of both exercises, the number of pairs it sends per game and one sentence that answers the last step.',
    },
    defaultTrials: 10,
    maxTrials: 20,
    pythonKit: { href: 'padding-oracle-python-kit.zip', label: 'Download the Python kit' },
    exportFilename: 'padding-oracle-challenge.json',
    onMount: (mounted) => {
      // A game of this attack has more than 30 calls. The list scrolls in its own box, which the
      // keyboard can reach, so that the parts after it stay near.
      const transcript = mounted.querySelector<HTMLElement>('#student-trace');
      if (!transcript) return;
      transcript.tabIndex = 0;
      transcript.setAttribute('role', 'region');
      transcript.setAttribute('aria-label', 'Calls of the last completed game');
    },
  });
}
