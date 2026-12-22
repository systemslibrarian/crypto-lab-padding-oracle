/**
 * Challenge game: read a secret message from yes/no answers about its padding.
 *
 * Every game makes a new secret message and lets the lab's own server encrypt it (oracle.ts:
 * AES-128-CBC with PKCS#7 padding, a new key and a new IV). The student's program receives the IV
 * and the ciphertext. It may send the server pairs of blocks, many in one list, and it learns for
 * each pair whether the server accepted it. In the first exercise that is the leaky server: a yes
 * means valid padding. In the second it is the lab's Encrypt-then-MAC server, which refuses every
 * changed pair before it decrypts anything. The program returns the message without its padding.
 */

import {
  createBudgetedGame,
  hexString,
  type KitJudgement,
  type StudentGame,
  type WireValue,
} from 'crypto-lab-hidden-bit/experiments';

import {
  BLOCK_SIZE,
  applyPKCS7,
  createOracleSession,
  fromBytes,
  queryOracle,
  toBytes,
  type OracleMode,
  type OracleSession,
} from '../oracle.ts';

/** Which of the lab's servers answers: the leaky one, or the Encrypt-then-MAC one. */
export type Server = 'leaky-server' | 'encrypt-then-mac';

const MODES: Readonly<Record<Server, OracleMode>> = { 'leaky-server': 'leaky', 'encrypt-then-mac': 'etm' };

/** `oracle.info()` is free and always returns the same values within one game. */
export const INFO_LIMIT = 8;
/** A pair is the previous block, then the ciphertext block that the server decrypts. */
export const PAIR_BYTES = 2 * BLOCK_SIZE;
/** One call may carry one pair for every value that a byte can have. */
export const MAX_BATCH = 256;
/** Pairs per game. The lab's own attack needs at most 4,098 for each of the two blocks. */
export const PAIR_BUDGET = 10_000;
/** The page can pass on 1,024 calls of all kinds in one game, so this limit is reached first. */
export const MAX_CALLS = 1_000;

/** 32 characters that are easy to tell apart, so one random byte picks one without any bias. */
export const ALPHABET = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789';
/** 18 to 30 characters: always two blocks, with 2 to 14 bytes of padding. */
export const SHORTEST_MESSAGE = 18;
export const LONGEST_MESSAGE = 30;

/** A new secret message. Every length and every character is equally likely. */
export function freshMessage(): string {
  const lengths = LONGEST_MESSAGE - SHORTEST_MESSAGE + 1;
  const pick = new Uint8Array(1);
  // Bytes above the last whole group of 13 are drawn again, so that no length is preferred.
  do crypto.getRandomValues(pick); while (pick[0]! >= 256 - (256 % lengths));
  const random = crypto.getRandomValues(new Uint8Array(SHORTEST_MESSAGE + (pick[0]! % lengths)));
  return Array.from(random, (byte) => ALPHABET[byte % ALPHABET.length]).join('');
}

const sameBytes = (a: Uint8Array, b: Uint8Array): boolean => a.length === b.length && a.every((byte, index) => byte === b[index]);

export interface RecoveryEvaluation {
  /** The answer is the secret message, every byte of it and nothing more. */
  readonly won: boolean;
  /** The answer is the right message with its padding still at the end. */
  readonly paddingAttached: boolean;
  /** Longer than the first block and right as far as it goes, but with too many or too few bytes at the end. */
  readonly cutWrong: boolean;
  /** The first 16 bytes are right. */
  readonly firstBlockRight: boolean;
  /** How many bytes of the message stand at the right place in the answer. */
  readonly bytesRight: number;
}

/** Compare one answer with the secret message. Only the exact message wins. */
export function evaluateRecovery(answer: Uint8Array, message: Uint8Array): RecoveryEvaluation {
  const common = Math.min(answer.length, message.length);
  return {
    won: sameBytes(answer, message),
    paddingAttached: sameBytes(answer, applyPKCS7(message)),
    cutWrong: common > BLOCK_SIZE && answer.length !== message.length && sameBytes(answer.subarray(0, common), message.subarray(0, common)),
    firstBlockRight: sameBytes(answer.subarray(0, BLOCK_SIZE), message.subarray(0, BLOCK_SIZE)),
    bytesRight: message.filter((byte, index) => byte === answer[index]).length,
  };
}

/** Say what happened in plain words, naming the first thing that went wrong. */
export function explainRecovery(
  answer: Uint8Array,
  result: RecoveryEvaluation,
  session: OracleSession,
): { readonly title: string; readonly detail: string } {
  if (result.won) {
    return {
      title: 'Message recovered',
      detail: `Your ${answer.length} bytes are exactly the secret message. Pairs sent: ${session.queryCount}. For each one, the server said only yes or no.`,
    };
  }
  if (session.mode === 'etm') {
    return {
      title: 'The message does not match',
      detail: `This server checks a MAC first and refuses every pair that it did not make itself, before it decrypts anything. It refused ${session.macRejections} of your ${session.queryCount} pairs. So its answers say nothing about the secret message.`,
    };
  }
  if (answer.length === 0) {
    return { title: 'No message', detail: 'You returned no bytes. The secret message is 18 to 30 characters long.' };
  }
  if (result.paddingAttached) {
    return {
      title: 'The padding is still attached',
      detail: 'The message is right, but its padding is still at the end. The last byte says how many padding bytes there are. Cut off that many bytes.',
    };
  }
  if (result.cutWrong) {
    return {
      title: 'The message ends at the wrong place',
      detail: `The characters are right, but your answer has ${answer.length} bytes and the message has ${session.plaintext.length}. The last byte of the decrypted second block says how many padding bytes there are. Cut off exactly that many bytes.`,
    };
  }
  if (result.firstBlockRight) {
    return {
      title: 'Only the first block is right',
      detail: 'The first 16 bytes are right, but the second block is not. In the last block, two different values for the last byte give valid padding. Only one of them makes that byte 01. Find out which one before you use it.',
    };
  }
  return {
    title: 'The message does not match',
    detail: `Your answer has ${result.bytesRight} of the ${session.plaintext.length} bytes of the secret message at the right place.`,
  };
}

function readMessage(raw: unknown): Uint8Array {
  if (raw instanceof Uint8Array) return raw;
  if (typeof raw === 'string') {
    throw new Error('recover(oracle) returned text, but it must return bytes. Turn text into bytes with text.encode("ascii").');
  }
  if (typeof raw === 'number') throw new Error('recover(oracle) returned a number, but it must return the message as bytes.');
  if (Array.isArray(raw)) {
    throw new Error('recover(oracle) returned a list, but it must return bytes. Turn a list of numbers into bytes with bytes(numbers).');
  }
  throw new Error('recover(oracle) must return the message as bytes.');
}

/** One line for the pairs of a call. A whole list of 256 pairs would fill many screens. */
export function showPairs(pairs: readonly Uint8Array[]): string {
  const [first, ...rest] = pairs.map((pair) => `${hexString(pair.subarray(0, BLOCK_SIZE))} + ${hexString(pair.subarray(BLOCK_SIZE))}`);
  if (rest.length < 2) return [first, ...rest].join(' , ');
  return `${pairs.length} pairs. First: ${first}. Last: ${rest.at(-1)}.`;
}

/** One line for the answers of a call, with the places in the list where the server said True. */
export function showAnswers(answers: readonly boolean[]): string {
  if (answers.length <= 2) return answers.map((yes) => (yes ? 'True' : 'False')).join(' , ');
  const places = answers.flatMap((yes, index) => (yes ? [index] : []));
  if (places.length === 0) return `False for all ${answers.length} pairs.`;
  if (places.length === answers.length) return `True for all ${answers.length} pairs.`;
  const shown = `${places.slice(0, 8).join(', ')}${places.length > 8 ? ' and more' : ''}`;
  return `True for item ${shown}. False for the other ${answers.length - places.length}. The first item is item 0.`;
}

export interface PaddingRecoveryOptions {
  /** A fixed session for tests. Real games always make a new message, key and IV. */
  readonly session?: OracleSession;
}

/** One fresh game for the browser Challenge. */
export async function createPaddingRecoveryChallenge(
  server: Server,
  options: PaddingRecoveryOptions = {},
): Promise<StudentGame<Uint8Array>> {
  const session = options.session ?? await createOracleSession(toBytes(freshMessage()), MODES[server]);
  let calls = 0;
  let sent = 0;
  /** What the page shows under "Last completed game" for each call of query(). */
  const shown: { readonly input: string; readonly output: string }[] = [];

  const game = createBudgetedGame<Uint8Array>({
    budget: PAIR_BUDGET,
    publicLimit: INFO_LIMIT,
    methods: {
      info: {
        counted: false,
        run(argument: unknown): WireValue {
          const empty = argument === null || argument === undefined || (Array.isArray(argument) && argument.length === 0);
          if (!empty) throw new Error('Call oracle.info() with nothing between the parentheses.');
          return { iv: session.iv, ciphertext: session.ciphertext };
        },
      },
      query: {
        counted: true,
        cost(argument: unknown): number {
          calls += 1;
          if (calls > MAX_CALLS) {
            throw new Error(`This game allows at most ${MAX_CALLS} calls to oracle.query(). Put many pairs into one list: one call takes up to ${MAX_BATCH}.`);
          }
          if (!Array.isArray(argument)) {
            throw new Error('oracle.query() takes a list of pairs. For one pair, write oracle.query([previous + block]).');
          }
          if (argument.length === 0) throw new Error('oracle.query() needs at least one pair in its list.');
          if (argument.length > MAX_BATCH) {
            throw new Error(`One call to oracle.query() takes at most ${MAX_BATCH} pairs, but you sent ${argument.length}. Split them into several calls.`);
          }
          // The shared budget below has the same limit, but its message speaks of queries. Here the lab counts pairs.
          sent += argument.length;
          if (sent > PAIR_BUDGET) {
            throw new Error(`Over budget: this game allows ${PAIR_BUDGET} pairs in total, and this call brings your total to ${sent}.`);
          }
          return argument.length;
        },
        async run(argument: unknown): Promise<WireValue> {
          const pairs = (argument as readonly unknown[]).map((pair, index) => {
            if (!(pair instanceof Uint8Array)) {
              throw new Error(`Each pair must be bytes, but item ${index} of your list is something else (the first item is item 0).`);
            }
            if (pair.length !== PAIR_BYTES) {
              throw new Error(`Each pair must be exactly ${PAIR_BYTES} bytes: the previous block, then the ciphertext block. Item ${index} of your list has ${pair.length} bytes (the first item is item 0).`);
            }
            return pair;
          });
          const answers = await Promise.all(pairs.map((pair) => queryOracle(session, pair.slice(0, BLOCK_SIZE), pair.slice(BLOCK_SIZE))));
          const valid = answers.map((answer) => answer.valid);
          shown.push({ input: showPairs(pairs), output: showAnswers(valid) });
          return valid;
        },
      },
    },
    parseResult: readMessage,
    judge(answer: Uint8Array): KitJudgement {
      const result = evaluateRecovery(answer, session.plaintext);
      return {
        won: result.won,
        ...explainRecovery(answer, result, session),
        record: {
          exercise: server,
          iv: hexString(session.iv),
          ciphertext: hexString(session.ciphertext),
          returned: hexString(answer),
          secret_message: fromBytes(session.plaintext),
          bytes_right: result.bytesRight,
          pairs_sent: session.queryCount,
          padding_checks: session.paddingChecks,
          mac_rejections: session.macRejections,
        },
      };
    },
  });

  return {
    ...game,
    async finish(answer: Uint8Array) {
      const outcome = await game.finish(answer);
      let call = 0;
      return { ...outcome, queries: outcome.queries.map((entry) => (entry.method === 'query' ? { ...entry, ...shown[call++] } : entry)) };
    },
  };
}
