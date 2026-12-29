import type { StudentHints } from 'crypto-lab-hidden-bit/experiments';

/**
 * Three hints per Challenge exercise, by exercise id. The shared panel opens them
 * one at a time, above the worked solution, and only when the student asks.
 * `look` only points at something, `idea` names the property, and `outline` gives
 * the method in words. No hint is code.
 */
export const HINTS = {
  'padding-oracle-leaky-server': {
    look: 'The server XORs the decrypted block with the previous block, and you choose the previous block. If you change one byte of it, what changes in the result?',
    idea: 'Try all 256 values for the last byte of the previous block. When the server says True, the decrypted block usually ends in 01. Then your value XOR 01 is the last byte of the intermediate value.',
    outline: 'Work from the last byte to the first. Set the bytes you already know so that they decrypt to the next padding value, and try 256 values for the byte before them. For the last byte, also change the byte before it and ask again, so that real padding such as 02 02 does not fool you. XOR the intermediate value with the real previous block. Do this for both blocks, and remove the padding.',
  },
  'padding-oracle-encrypt-then-mac': {
    look: 'False can now mean two different things. Which check does the server do first?',
    idea: 'You cannot make a MAC for a changed pair, so the server refuses every changed pair before it looks at the padding. Its answers no longer depend on the message.',
    outline: 'Run your program from the first exercise without changing it. It should win no games, and here that is the right result. Then explain what the server’s answers would have to depend on to help you.',
  },
} as const satisfies Readonly<Record<string, StudentHints>>;
