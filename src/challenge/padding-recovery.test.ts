import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';
import type { StudentGame } from 'crypto-lab-hidden-bit/experiments';

import { BLOCK_SIZE, encryptWithSession, fromHex, queryOracle, toBytes, xorBytes, type OracleSession } from '../oracle.ts';
import {
  ALPHABET,
  INFO_LIMIT,
  LONGEST_MESSAGE,
  MAX_BATCH,
  MAX_CALLS,
  PAIR_BUDGET,
  PAIR_BYTES,
  SHORTEST_MESSAGE,
  createPaddingRecoveryChallenge,
  evaluateRecovery,
  explainRecovery,
  freshMessage,
  showAnswers,
  showPairs,
  type Server,
} from './padding-recovery.ts';

interface FixtureGame {
  readonly aes_key: string;
  readonly iv: string;
  readonly mac_key: string;
  readonly message: string;
  readonly ciphertext: string;
  readonly padding_bytes: number;
  readonly valid_last_bytes_block_1: readonly number[];
  readonly valid_last_bytes_block_2: readonly number[];
  readonly last_byte_that_makes_01: number;
  readonly mac_tags: readonly string[];
}

const fixture = JSON.parse(readFileSync(new URL('../../python/fixtures/padding-recovery.json', import.meta.url), 'utf8')) as {
  readonly games: { readonly real_padding_comes_first: FixtureGame; readonly byte_01_comes_first: FixtureGame };
  readonly solution_pairs: number;
};
const trap = fixture.games.real_padding_comes_first;
const lucky = fixture.games.byte_01_comes_first;

/** One of the fixture's sessions, with OpenSSL's ciphertext and tags instead of new random values. */
async function fixtureSession(game: FixtureGame, server: Server = 'leaky-server'): Promise<OracleSession> {
  const bytes = (hex: string) => new Uint8Array(fromHex(hex));
  return {
    key: await crypto.subtle.importKey('raw', bytes(game.aes_key), 'AES-CBC', false, ['encrypt', 'decrypt']),
    iv: bytes(game.iv),
    ciphertext: bytes(game.ciphertext),
    plaintext: toBytes(game.message),
    queryCount: 0,
    mode: server === 'leaky-server' ? 'leaky' : 'etm',
    macKey: await crypto.subtle.importKey('raw', bytes(game.mac_key), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']),
    legitTags: new Set(game.mac_tags),
    paddingChecks: 0,
    macRejections: 0,
  };
}

/** Whole attacks take a few seconds on a busy computer. */
const SLOW = 60_000;

type Game = StudentGame<Uint8Array>;
const info = async (game: Game) => await game.oracles.info!([]) as { iv: Uint8Array; ciphertext: Uint8Array };
const ask = async (game: Game, pairs: unknown) => await game.oracles.query!(pairs) as boolean[];
const pairOf = (previous: Uint8Array, block: Uint8Array) => {
  const pair = new Uint8Array(PAIR_BYTES);
  pair.set(previous, 0);
  pair.set(block, BLOCK_SIZE);
  return pair;
};
const finish = async (game: Game, answer: unknown) => await game.finish(game.parseResult(answer));

/**
 * The attack of the worked program, written again here. `check` is the second question about the
 * last byte, and `known` sets the bytes that are already known to the next padding value.
 */
async function attack(game: Game, { check = true, known = true } = {}): Promise<Uint8Array> {
  const { iv, ciphertext } = await info(game);
  const padded: number[] = [];
  for (const [previous, block] of [[iv, ciphertext.slice(0, 16)], [ciphertext.slice(0, 16), ciphertext.slice(16)]] as const) {
    const middle = new Uint8Array(BLOCK_SIZE);
    for (let position = 15; position >= 0; position -= 1) {
      const padding = 16 - position;
      const tests = Array.from({ length: 256 }, (_, value) => {
        const test = previous.slice();
        if (known) for (let index = position + 1; index < 16; index += 1) test[index] = middle[index]! ^ padding;
        test[position] = value;
        return test;
      });
      const answers = await ask(game, tests.map((test) => pairOf(test, block)));
      let hits = tests.filter((_, value) => answers[value]);
      if (check && position === 15 && hits.length > 0) {
        const again = await ask(game, hits.map((test) => pairOf(test.map((byte, index) => (index === 14 ? byte ^ 1 : byte)), block)));
        hits = hits.filter((_, index) => again[index]);
      }
      if (hits.length > 0) middle[position] = hits[0]![position]! ^ padding;
    }
    padded.push(...xorBytes(middle, previous));
  }
  return Uint8Array.from(padded.slice(0, padded.length - padded.at(-1)!));
}

describe('the padding Challenge', () => {
  it('pins the limits, the size of a pair and what info() discloses', async () => {
    expect([INFO_LIMIT, PAIR_BYTES, MAX_BATCH, PAIR_BUDGET, MAX_CALLS]).toEqual([8, 32, 256, 10_000, 1_000]);
    expect([SHORTEST_MESSAGE, LONGEST_MESSAGE, ALPHABET]).toEqual([18, 30, 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789']);
    const game = await createPaddingRecoveryChallenge('leaky-server', { session: await fixtureSession(trap) });
    expect(Object.keys(game.oracles)).toEqual(['info', 'query']);
    const facts = await info(game);
    expect(Object.keys(facts)).toEqual(['iv', 'ciphertext']);
    expect([facts.iv, facts.ciphertext]).toEqual([fromHex(trap.iv), fromHex(trap.ciphertext)]);
    // An empty argument in any form is no argument, and the values stay the same.
    for (const empty of [null, undefined, []]) expect(await game.oracles.info!(empty)).toEqual(facts);
  });

  it('agrees with OpenSSL about the ciphertexts and about every last byte', async () => {
    for (const expected of [trap, lucky]) {
      const session = await fixtureSession(expected);
      expect(await encryptWithSession(session.key, session.iv, session.plaintext)).toEqual(session.ciphertext);
      expect(32 - expected.message.length).toBe(expected.padding_bytes);
      const game = await createPaddingRecoveryChallenge('leaky-server', { session });
      const [first, second] = [session.ciphertext.slice(0, 16), session.ciphertext.slice(16)];
      const accepted = async (previous: Uint8Array, block: Uint8Array) => {
        const answers = await ask(game, Array.from({ length: 256 }, (_, value) => pairOf(Uint8Array.of(...previous.slice(0, 15), value), block)));
        return answers.flatMap((valid, value) => (valid ? [value] : []));
      };
      expect(await accepted(session.iv, first)).toEqual(expected.valid_last_bytes_block_1);
      expect(await accepted(first, second)).toEqual(expected.valid_last_bytes_block_2);
      // With byte 14 changed too, only the value that makes the last byte 01 is still accepted.
      const changed = Uint8Array.of(...first.slice(0, 14), first[14]! ^ 1, first[15]!);
      expect(await accepted(changed, second)).toEqual([expected.last_byte_that_makes_01]);
    }
  });

  it('the Encrypt-then-MAC server accepts only the pairs it made itself', async () => {
    const session = await fixtureSession(trap, 'encrypt-then-mac');
    const game = await createPaddingRecoveryChallenge('encrypt-then-mac', { session });
    const [first, second] = [session.ciphertext.slice(0, 16), session.ciphertext.slice(16)];
    const makes01 = Uint8Array.of(...first.slice(0, 15), trap.last_byte_that_makes_01);
    // Both pairs of the server pass the MAC check. Block 1 alone has no valid padding, block 2 has.
    expect(await ask(game, [pairOf(session.iv, first), pairOf(first, second), pairOf(makes01, second), pairOf(second, first)])).toEqual([false, true, false, false]);
    expect([session.paddingChecks, session.macRejections]).toEqual([2, 2]);
  });

  it('the attack wins fresh games with the leaky server and none with Encrypt-then-MAC', async () => {
    for (let round = 0; round < 2; round += 1) {
      const open = await createPaddingRecoveryChallenge('leaky-server');
      const won = await finish(open, await attack(open));
      expect([won.won, won.title]).toEqual([true, 'Message recovered']);
      expect((won.record as { pairs_sent: number }).pairs_sent).toBe(fixture.solution_pairs);

      const closed = await createPaddingRecoveryChallenge('encrypt-then-mac');
      const lost = await finish(closed, await attack(closed));
      expect(lost.won).toBe(false);
      const record = lost.record as { pairs_sent: number; mac_rejections: number; padding_checks: number };
      expect(record.pairs_sent).toBe(record.mac_rejections + record.padding_checks);
      expect(record.mac_rejections).toBeGreaterThan(8_000);
    }
  }, SLOW);

  it('without the second question the last block is right only when 01 comes first', async () => {
    for (const [expected, wins] of [[trap, false], [lucky, true]] as const) {
      const naive = await createPaddingRecoveryChallenge('leaky-server', { session: await fixtureSession(expected) });
      const outcome = await finish(naive, await attack(naive, { check: false }));
      expect([outcome.won, outcome.title]).toEqual([wins, wins ? 'Message recovered' : 'Only the first block is right']);
      const careful = await createPaddingRecoveryChallenge('leaky-server', { session: await fixtureSession(expected) });
      expect((await finish(careful, await attack(careful))).won).toBe(true);
    }
  }, SLOW);

  it('never wins when the known bytes keep their old value', async () => {
    const game = await createPaddingRecoveryChallenge('leaky-server');
    const outcome = await finish(game, await attack(game, { known: false }));
    expect([outcome.won, outcome.title]).toEqual([false, 'The message does not match']);
  }, SLOW);

  it('makes a new message, key and IV for every game', async () => {
    // One after another, as on the page. Games made at the same moment would hide a session that is kept for the next game.
    const games: Game[] = [];
    for (let made = 0; made < 4; made += 1) games.push(await createPaddingRecoveryChallenge('leaky-server'));
    const facts = await Promise.all(games.map(info));
    const records = (await Promise.all(games.map((game) => finish(game, new Uint8Array(1))))).map((outcome) => outcome.record as { secret_message: string });
    expect(new Set(facts.map((each) => String(each.iv))).size).toBe(4);
    expect(new Set(facts.map((each) => String(each.ciphertext))).size).toBe(4);
    expect(new Set(records.map((each) => each.secret_message)).size).toBe(4);
    for (const each of facts) expect([each.iv.length, each.ciphertext.length]).toEqual([16, 32]);
  });

  it('draws every length and every character of the message with the same chance', () => {
    const lengths = new Map<number, number>();
    const characters = new Map<string, number>();
    const rounds = 26_000;
    for (let round = 0; round < rounds; round += 1) {
      const message = freshMessage();
      lengths.set(message.length, (lengths.get(message.length) ?? 0) + 1);
      for (const character of message) characters.set(character, (characters.get(character) ?? 0) + 1);
    }
    expect([...lengths.keys()].sort((a, b) => a - b)).toEqual(Array.from({ length: 13 }, (_, index) => 18 + index));
    expect([...characters.keys()].sort()).toEqual([...ALPHABET].sort());
    // Each length is expected 2,000 times (standard deviation 43), each character about 19,500 times (138).
    // Seven standard deviations: a fair draw stays inside all of these limits but for one run in a billion.
    for (const count of lengths.values()) expect(Math.abs(count - rounds / 13)).toBeLessThan(7 * 43);
    const total = [...characters.values()].reduce((sum, count) => sum + count, 0);
    for (const count of characters.values()) expect(Math.abs(count - total / 32)).toBeLessThan(7 * 138);
  });

  it('is won by the exact message and by nothing else', () => {
    const message = toBytes(trap.message);
    const judged = (answer: Uint8Array) => evaluateRecovery(answer, message);
    expect(judged(message)).toEqual({ won: true, paddingAttached: false, cutWrong: false, firstBlockRight: true, bytesRight: 30 });
    expect(judged(Uint8Array.of(...message, 2, 2))).toMatchObject({ won: false, paddingAttached: true, firstBlockRight: true, bytesRight: 30 });
    expect(judged(Uint8Array.of(...message, 2))).toEqual({ won: false, paddingAttached: false, cutWrong: true, firstBlockRight: true, bytesRight: 30 });
    expect(judged(message.slice(0, 29))).toEqual({ won: false, paddingAttached: false, cutWrong: true, firstBlockRight: true, bytesRight: 29 });
    expect(judged(message.slice(0, 17))).toMatchObject({ won: false, cutWrong: true });
    // One block alone is the first block, not a wrong cut, and a wrong byte is not a wrong cut either.
    expect(judged(message.slice(0, 16))).toEqual({ won: false, paddingAttached: false, cutWrong: false, firstBlockRight: true, bytesRight: 16 });
    expect(judged(Uint8Array.of(...message.slice(0, 28), 0))).toMatchObject({ won: false, cutWrong: false, firstBlockRight: true });
    expect(judged(message.slice(0, 15))).toMatchObject({ won: false, firstBlockRight: false, bytesRight: 15 });
    expect(judged(toBytes(trap.message.toLowerCase()))).toMatchObject({ won: false, firstBlockRight: false, bytesRight: 3 });
    const lastWrong = message.slice();
    lastWrong[29]! ^= 1;
    expect(judged(lastWrong)).toEqual({ won: false, paddingAttached: false, cutWrong: false, firstBlockRight: true, bytesRight: 29 });
    for (const constant of [new Uint8Array(0), new Uint8Array(30), fromHex(trap.iv), fromHex(trap.ciphertext)]) {
      expect(judged(constant).won).toBe(false);
    }
  });

  it('names the first thing that went wrong in plain words', async () => {
    const session = await fixtureSession(trap);
    await queryOracle(session, session.iv, session.ciphertext.slice(0, 16));
    const say = (answer: Uint8Array, from = session) => explainRecovery(answer, evaluateRecovery(answer, from.plaintext), from);
    const message = session.plaintext;
    expect(say(message)).toEqual({
      title: 'Message recovered',
      detail: 'Your 30 bytes are exactly the secret message. Pairs sent: 1. For each one, the server said only yes or no.',
    });
    expect(say(new Uint8Array(0))).toEqual({ title: 'No message', detail: 'You returned no bytes. The secret message is 18 to 30 characters long.' });
    const attached = say(Uint8Array.of(...message, 2, 2));
    expect(attached.title).toBe('The padding is still attached');
    expect(attached.detail).toContain('Cut off that many bytes');
    for (const cut of [message.slice(0, 29), Uint8Array.of(...message, 2)]) {
      expect(say(cut)).toEqual({
        title: 'The message ends at the wrong place',
        detail: `The characters are right, but your answer has ${cut.length} bytes and the message has 30. The last byte of the decrypted second block says how many padding bytes there are. Cut off exactly that many bytes.`,
      });
    }
    const half = say(message.slice(0, 16));
    expect(half.title).toBe('Only the first block is right');
    expect(half.detail).toContain('two different values for the last byte give valid padding');
    expect(say(Uint8Array.of(...message.slice(0, 5), 0))).toEqual({
      title: 'The message does not match',
      detail: 'Your answer has 5 of the 30 bytes of the secret message at the right place.',
    });

    const closed = await fixtureSession(trap, 'encrypt-then-mac');
    await queryOracle(closed, closed.iv, closed.ciphertext.slice(0, 16));
    await queryOracle(closed, closed.iv, closed.ciphertext.slice(16));
    const refused = say(message.slice(0, 16), closed);
    expect(refused.title).toBe('The message does not match');
    expect(refused.detail).toContain('It refused 1 of your 2 pairs.');
    expect(say(message, closed).title).toBe('Message recovered');
    expect(say(new Uint8Array(0), closed)).toEqual(refused);
  });

  it('stops the game when an answer is not bytes', async () => {
    const game = await createPaddingRecoveryChallenge('leaky-server', { session: await fixtureSession(trap) });
    expect(() => game.parseResult(trap.message)).toThrow(/returned text/);
    expect(() => game.parseResult(7)).toThrow(/returned a number/);
    expect(() => game.parseResult([77, 69])).toThrow(/returned a list/);
    for (const wrong of [null, undefined, true, { message: toBytes(trap.message) }]) {
      expect(() => game.parseResult(wrong)).toThrow(/must return the message as bytes/);
    }
    expect((await finish(game, toBytes(trap.message))).won).toBe(true);
  });

  it('stops the game on a wrong list, a wrong pair or an argument to info()', async () => {
    const pair = new Uint8Array(PAIR_BYTES);
    const refused = async (argument: unknown, says: RegExp, method: 'info' | 'query' = 'query') => {
      const session = await fixtureSession(trap);
      const game = await createPaddingRecoveryChallenge('leaky-server', { session });
      await expect(game.oracles[method]!(argument)).rejects.toThrow(says);
      expect(session.queryCount).toBe(0);
      await expect(game.oracles.info!([])).rejects.toThrow(/has ended/);
    };
    await refused(pair, /takes a list of pairs/);
    for (const wrong of [null, 7, 'text', { pair }]) await refused(wrong, /takes a list of pairs/);
    await refused([], /at least one pair/);
    await refused(Array.from({ length: MAX_BATCH + 1 }, () => pair), /at most 256 pairs, but you sent 257/);
    for (const wrong of [[1, 2], 'text', 7, null, [pair]]) await refused([pair, wrong], /must be bytes, but item 1/);
    await refused([pair, pair, new Uint8Array(16)], /exactly 32 bytes.*Item 2 of your list has 16 bytes/);
    await refused([new Uint8Array(33)], /Item 0 of your list has 33 bytes/);
    for (const wrong of ['please', false, 0, [null], pair]) await refused(wrong, /nothing between the parentheses/, 'info');
  });

  it('counts every pair, and stops the game at each limit', async () => {
    const pair = new Uint8Array(PAIR_BYTES);
    const full = Array.from({ length: MAX_BATCH }, () => pair);
    const start = async () => {
      const session = await fixtureSession(trap);
      return { session, game: await createPaddingRecoveryChallenge('leaky-server', { session }) };
    };
    const { session, game } = await start();
    for (let sent = 0; sent + MAX_BATCH <= PAIR_BUDGET; sent += MAX_BATCH) expect(await ask(game, full)).toHaveLength(MAX_BATCH);
    await ask(game, full.slice(0, 16));
    expect(session.queryCount).toBe(PAIR_BUDGET);
    // The total is looked at before the items, so a wrong item here does not hide it.
    await expect(ask(game, [7])).rejects.toThrow('Over budget: this game allows 10000 pairs in total, and this call brings your total to 10001.');
    expect(session.queryCount).toBe(PAIR_BUDGET);

    const single = await start();
    for (let call = 0; call < MAX_CALLS; call += 1) await ask(single.game, [pair]);
    // The number of calls is looked at first, before the list.
    await expect(single.game.oracles.query!('text')).rejects.toThrow(/at most 1000 calls to oracle.query\(\).*up to 256/);

    const curious = await start();
    for (let call = 0; call < INFO_LIMIT; call += 1) await info(curious.game);
    await expect(info(curious.game)).rejects.toThrow(/at most 8 calls/);
  }, SLOW);

  it('records the answer, the secret message and what the server did', async () => {
    const game = await createPaddingRecoveryChallenge('encrypt-then-mac', { session: await fixtureSession(trap, 'encrypt-then-mac') });
    const { iv, ciphertext } = await info(game);
    await ask(game, [pairOf(iv, ciphertext.slice(0, 16)), pairOf(iv, ciphertext.slice(16)), pairOf(ciphertext.slice(16), iv)]);
    const outcome = await finish(game, toBytes('MEET'));
    expect(outcome.record).toEqual({
      exercise: 'encrypt-then-mac',
      iv: trap.iv,
      ciphertext: trap.ciphertext,
      returned: '4d454554',
      secret_message: trap.message,
      bytes_right: 4,
      pairs_sent: 3,
      padding_checks: 1,
      mac_rejections: 2,
    });
  });

  it('shows each call in one short line', async () => {
    const game = await createPaddingRecoveryChallenge('leaky-server', { session: await fixtureSession(trap) });
    const { iv, ciphertext } = await info(game);
    const [first, second] = [ciphertext.slice(0, 16), ciphertext.slice(16)];
    await ask(game, [pairOf(first, second), pairOf(iv, first)]);
    await ask(game, Array.from({ length: 256 }, (_, value) => pairOf(Uint8Array.of(...first.slice(0, 15), value), second)));
    const outcome = await finish(game, toBytes(trap.message));
    const [c1, c2] = [trap.ciphertext.slice(0, 32), trap.ciphertext.slice(32)];
    expect(outcome.queries).toEqual([
      { method: 'info (public)', input: '', output: `iv: ${trap.iv} ; ciphertext: ${trap.ciphertext}` },
      { method: 'query', input: `${c1} + ${c2} , ${trap.iv} + ${c1}`, output: 'True , False' },
      {
        method: 'query',
        input: `256 pairs. First: ${c1.slice(0, 30)}00 + ${c2}. Last: ${c1.slice(0, 30)}ff + ${c2}.`,
        output: 'True for item 88, 91. False for the other 254. The first item is item 0.',
      },
    ]);
    expect(showPairs([pairOf(iv, first)])).toBe(`${trap.iv} + ${c1}`);
    expect(showAnswers([true])).toBe('True');
    expect(showAnswers([false, false, false])).toBe('False for all 3 pairs.');
    expect(showAnswers([true, true, true])).toBe('True for all 3 pairs.');
    expect(showAnswers([...Array<boolean>(9).fill(true), false])).toBe('True for item 0, 1, 2, 3, 4, 5, 6, 7 and more. False for the other 1. The first item is item 0.');
  });
});
