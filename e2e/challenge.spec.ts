import { readFileSync } from 'node:fs';
import AxeBuilder from '@axe-core/playwright';
import { expect, test, type Page } from '@playwright/test';
import { HINTS } from '../src/challenge-hints';

const program = (path: string): string =>
  readFileSync(new URL(`../python/${path}`, import.meta.url), 'utf8');

/* ---------- This lab ---------- */

const LAB = {
  kind: 'Recover',
  level: 'Intermediate',
  kit: 'padding-oracle-python-kit.zip',
  reading: '#further-reading',
  readingItems: 2,
  define: 'def recover(oracle) -> bytes:',
  /** Programs that break a rule of the game, and words the error must contain. */
  misuse: [
    { body: 'return "SECRET"', says: /returned text, but it must return bytes/ },
    { body: 'return [83, 69]', says: /returned a list/ },
    { body: 'return oracle.info("please")["iv"]', says: /nothing between the parentheses/ },
    { body: 'return bytes(oracle.query(bytes(32)))', says: /takes a list of pairs/ },
    { body: 'return bytes(oracle.query([bytes(32), bytes(16)]))', says: /Item 1 of your list has 16 bytes/ },
    { body: 'return bytes(oracle.query([bytes(32)] * 257))', says: /at most 256 pairs, but you sent 257/ },
    { body: 'for _ in range(40):\n        oracle.query([bytes(32)] * 256)\n    return b""', says: /allows 10000 pairs in total/ },
    { body: 'for _ in range(1001):\n        oracle.query([bytes(32)])\n    return b""', says: /at most 1000 calls/ },
    { body: 'return [oracle.info() for _ in range(9)][0]["iv"]', says: /at most 8 calls/ },
  ],
};

const SOLUTION = program('solutions/leaky_server.py');

/** The solution with one line changed. It fails when that line is no longer there exactly once. */
function changed(line: string, to: string): string {
  if (SOLUTION.split(line).length !== 2) throw new Error(`the solution no longer contains exactly once: ${line}`);
  return SOLUTION.replace(line, to);
}

/**
 * The control never sets the bytes it knows to the next padding value. So it can find only the last
 * byte of a block, and 15 bytes of the first block stay unknown: it wins no game (chance 2^-120).
 */
const EXERCISES = [
  {
    id: 'padding-oracle-leaky-server',
    starter: program('starters/leaky_server.py'),
    solution: SOLUTION,
    control: changed('tail = bytes(known ^ padding for known in intermediate[position + 1:])', 'tail = previous[position + 1:]'),
    controlSays: 'The message does not match',
  },
];

/**
 * The second exercise is the fixed server. Its worked program is the first exercise's solution,
 * unchanged. The server refuses every changed pair before it decrypts, so no answer depends on the
 * message and the program wins no game. The shared loop below expects every listed solution to win,
 * so this exercise has its own test here.
 */
const FIXED_SERVER = { id: 'padding-oracle-encrypt-then-mac', starter: EXERCISES[0]!.starter, program: SOLUTION };

test.describe('Python Challenge, this lab', () => {
  test.describe.configure({ timeout: 180_000 });

  test(`${FIXED_SERVER.id}: the first solution wins no game, and the panel says why`, async ({ page }) => {
    await page.goto('./#challenge');
    await page.locator('#student-exercise').selectOption(FIXED_SERVER.id);
    await expect(page.locator('#student-code')).toHaveValue(FIXED_SERVER.starter);
    expect(await wins(page, FIXED_SERVER.starter)).toBe(0);
    await expect(page.locator('#student-trial')).toContainText('It refused 1 of your 2 pairs.');
    expect(await wins(page, FIXED_SERVER.program)).toBe(0);
    await expect(page.locator('#student-trial')).toContainText('The message does not match');
    await expect(page.locator('#student-trial')).toContainText('before it decrypts anything');
    await expect(page.locator('#student-success')).toHaveText(/^0/);

    await page.locator('#student-worked summary').click();
    await expect(page.locator('#student-worked-code')).toHaveText(FIXED_SERVER.program);
    await expect(page.locator('#student-reference-values')).toHaveText('No fresh game is won: 0% success.');
  });

  test('the result counts every pair, and the page states the same number', async ({ page }) => {
    await page.goto('./#challenge');
    await page.locator('#student-code').fill(SOLUTION);
    await page.locator('#student-step').click();
    await expect(page.locator('#student-trial')).toContainText('Message recovered', { timeout: 120_000 });
    // 2 blocks x 16 bytes x 256 values, one check for block 1 and two for block 2.
    await expect(page.locator('#student-trial')).toContainText('Pairs sent: 8195.');
    // One info() call, 32 lists and the two extra questions, one short line each, in a box that
    // the keyboard can scroll.
    // A list this long starts folded; its summary says how many calls it holds.
    await expect(page.locator('#student-transcript')).not.toHaveAttribute('open');
    await expect(page.locator('#student-transcript-summary')).toHaveText('Oracle transcript (35 queries)');
    await page.locator('#student-transcript-summary').click();
    const calls = page.getByRole('region', { name: 'Calls of the last completed game' });
    await expect(calls.locator('.student-query')).toHaveCount(35);
    await expect(calls.locator('.student-query').nth(1)).toContainText('256 pairs. First: ');
    await expect(calls.locator('.student-query').nth(1)).toContainText('False for the other 255.');
    await calls.focus();
    await page.keyboard.press('End');
    await expect(calls.locator('.student-query').last()).toBeInViewport();
    await page.locator('#student-worked summary').click();
    await expect(page.locator('#student-reference-values')).toContainText('with 8,195 pairs per game');
    // A program looks as it is typed: no box around each line, and -> and == are not drawn as one sign.
    await expect(page.locator('#student-worked-code')).toHaveCSS('border-top-width', '0px');
    for (const code of ['#student-worked-code', '#student-code', '#student-code-help']) {
      await expect(page.locator(code)).toHaveCSS('font-variant-ligatures', 'none');
    }
  });

  test('the first valid last byte is not always the right one', async ({ page }) => {
    // Without the second question, the program picks between two valid values in the last block and
    // is right in exactly half of all games. It wins all 20 or none of 20 once in 500,000 runs.
    await page.goto('./#challenge');
    const won = await wins(page, changed('good = accepted(oracle, changed, block)', 'pass'), 20);
    expect(won).toBeGreaterThan(0);
    expect(won).toBeLessThan(20);
  });
});

test.describe('Python Challenge, the tab', () => {
  const challengeTab = (page: Page) => page.getByRole('tab', { name: 'Challenge', exact: true });
  /** Distance in pixels from the bottom of the sticky site header to the top of the panel. */
  const belowHeader = (page: Page): Promise<number> => page.evaluate(() =>
    document.querySelector('#challenge')!.getBoundingClientRect().top
      - document.querySelector('.cl-topbar')!.getBoundingClientRect().bottom);

  for (const width of [1280, 380]) {
    test(`a Challenge link and a shared-program link show the panel’s title below the site header at ${width} pixels`, async ({ page, context }) => {
      await page.setViewportSize({ width, height: 800 });
      await page.goto('./#challenge');
      await expect(page.locator('#student-code')).toBeVisible();
      await expect.poll(() => belowHeader(page)).toBeLessThan(60);
      expect(await belowHeader(page)).toBeGreaterThanOrEqual(0);

      await page.locator('#student-share').click();
      const shared = await context.newPage();
      await shared.setViewportSize({ width, height: 800 });
      await shared.goto(await page.locator('#student-share-link').inputValue());
      await expect(shared.locator('#student-share-status')).toContainText('Loaded a shared program');
      await expect(challengeTab(shared)).toHaveAttribute('aria-selected', 'true');
      await expect.poll(() => belowHeader(shared)).toBeLessThan(60);
      expect(await belowHeader(shared)).toBeGreaterThanOrEqual(0);
      // Another tab takes the shared program out of the address, so a reload does not open it again.
      await shared.getByRole('tab', { name: 'Defenses' }).click();
      expect(new URL(shared.url()).hash).toBe('');
    });
  }

  test('Challenge is the last tab, a change of tab keeps the program, and the address follows the tab', async ({ page }) => {
    await page.goto('.');
    await expect(page.getByRole('tab')).toHaveCount(7);
    // The exhibit strip numbers every tab, the Challenge too; its name stays "Challenge" (the number is aria-hidden).
    await expect(page.getByRole('tab').last()).toHaveText('07 Challenge');
    await expect(page.locator('#challenge')).toBeEmpty();
    await challengeTab(page).click();
    await expect(page).toHaveURL(/#challenge$/);
    await page.locator('#student-code').fill('# my own program');
    await page.getByRole('tab', { name: 'Defenses' }).click();
    await expect(page.locator('#panel-challenge')).toBeHidden();
    await expect(page.locator('#panel-6')).toBeVisible();
    expect(new URL(page.url()).hash).toBe('');

    // The keyboard reaches the new tab, and the address follows it there too.
    await page.keyboard.press('ArrowRight');
    await expect(challengeTab(page)).toBeFocused();
    await expect(page).toHaveURL(/#challenge$/);
    await expect(page.locator('#student-code')).toHaveValue('# my own program');
    await page.keyboard.press('Home');
    await expect(page.locator('#panel-1')).toBeVisible();
    expect(new URL(page.url()).hash).toBe('');
    await page.keyboard.press('End');
    await expect(page.locator('#panel-challenge')).toBeVisible();
    await page.keyboard.press('ArrowRight');
    await expect(page.locator('#panel-1')).toBeVisible();
  });
});

/* ---------- The same in every lab ---------- */

const FIRST = EXERCISES[0]!;
const RUNTIME = { timeout: 120_000 };

/** Start a run and wait for that run, not an earlier one, to finish. */
async function run(page: Page, source: string, trials = 10): Promise<string> {
  const state = page.locator('#student-state');
  const previous = await state.getAttribute('data-run-id');
  await page.locator('#student-code').fill(source);
  await page.locator('#student-trials').fill(String(trials));
  await page.locator('#student-run').click();
  await expect(state).not.toHaveAttribute('data-run-id', previous ?? '', RUNTIME);
  await expect(state).toHaveAttribute('data-state', /^(complete|error)$/, RUNTIME);
  return (await state.getAttribute('data-state'))!;
}

async function wins(page: Page, source: string, trials = 10): Promise<number> {
  const state = await run(page, source, trials);
  expect(state, await page.locator('#student-state').innerText()).toBe('complete');
  await expect(page.locator('#student-completed')).toHaveText(String(trials));
  return Number(await page.locator('#student-wins').textContent());
}

async function expectError(page: Page, source: string, says: string | RegExp): Promise<void> {
  expect(await run(page, source)).toBe('error');
  await expect(page.locator('#student-state')).toContainText(says);
  await expect(page.locator('#student-wins')).toHaveText('0');
}

test.describe('Python Challenge', () => {
  test.describe.configure({ timeout: 180_000 });

  test('the panel has the shared layout and loads no Python before the first run', async ({ page }) => {
    const runtimeRequests: string[] = [];
    page.on('request', (request) => {
      if (request.url().includes('/pyodide/')) runtimeRequests.push(request.url());
    });
    await page.goto('.');
    await expect(page.locator('.cl-hero + .challenge-callout a')).toHaveText(
      '🎯 Challenge — write your own attack in Python and measure it →',
    );
    await page.locator('.challenge-callout a').click();
    await expect(page).toHaveURL(/#challenge$/);
    await expect(page.locator('#challenge h2').first()).toHaveText('Challenge');
    await expect(page.locator('#challenge h2').first()).toBeInViewport();
    await expect(page.locator('.challenge-kind')).toHaveText(LAB.kind);
    await expect(page.locator('.challenge-level')).toHaveText(LAB.level);
    // The panel stands after every exhibit and before the page's footer and its reading list.
    expect(await page.evaluate((reading) => {
      const panel = document.querySelector('#challenge')!;
      const before = (selector: string) =>
        Boolean(panel.compareDocumentPosition(document.querySelector(selector)!) & Node.DOCUMENT_POSITION_FOLLOWING);
      return { count: document.querySelectorAll('#challenge').length, footer: before('footer'), reading: before(reading) };
    }, LAB.reading)).toEqual({ count: 1, footer: true, reading: true });
    // The reading list keeps every entry that it had. Later additions are welcome.
    expect(await page.locator(`${LAB.reading} li`).count()).toBeGreaterThanOrEqual(LAB.readingItems);
    await expect(page.locator('#challenge')).toHaveAttribute('data-runner-release', '2026.12.29.1');
    await expect(page.locator('#challenge')).toHaveAttribute('data-pyodide-version', '314.0.8');
    expect(
      await page.locator('[data-challenge-part]').evaluateAll((nodes) =>
        nodes.map((node) => (node as HTMLElement).dataset.challengePart),
      ),
    ).toEqual(['title', 'goal', 'intro', 'reference', 'editor', 'execution', 'results', 'solution', 'share', 'kit']);

    for (const exercise of EXERCISES) {
      if (EXERCISES.length > 1) await page.locator('#student-exercise').selectOption(exercise.id);
      await expect(page.locator('#student-code')).toHaveValue(exercise.starter);
      expect(exercise.starter).toContain(LAB.define);
    }
    const kit = page.locator('#student-python-kit a');
    await expect(kit).toHaveAttribute('href', LAB.kit);
    const file = await page.request.get(new URL(LAB.kit, page.url()).href);
    expect(file.status()).toBe(200);
    expect((await file.body()).subarray(0, 2).toString()).toBe('PK');
    expect(runtimeRequests).toEqual([]);
  });

  test('earlier Challenge links open the same panel', async ({ page }) => {
    for (const anchor of ['student-adversary', 'attack-challenge']) {
      await page.goto(`./#${anchor}`);
      await expect(page).toHaveURL(/#challenge$/);
      await expect(page.locator('#challenge h2').first()).toBeInViewport();
    }
    await page.evaluate(() => { location.hash = '#attack-challenge'; });
    await expect(page).toHaveURL(/#challenge$/);
  });

  for (const exercise of EXERCISES) {
    test(`${exercise.id}: the solution wins every game, the starter and the control win none`, async ({ page }) => {
      await page.goto('./#challenge');
      if (EXERCISES.length > 1) await page.locator('#student-exercise').selectOption(exercise.id);
      expect(await wins(page, exercise.starter)).toBe(0);
      expect(await wins(page, exercise.control)).toBe(0);
      await expect(page.locator('#student-trial')).toContainText(exercise.controlSays);
      expect(await wins(page, exercise.solution)).toBe(10);
      await expect(page.locator('#student-success')).toHaveText(/100/);

      // The solution on the page is the program that was just measured.
      await page.locator('#student-worked summary').click();
      await expect(page.locator('#student-worked-code')).toHaveText(exercise.solution);
      await page.locator('#student-load-worked').click();
      await expect(page.locator('#student-code')).toHaveValue(exercise.solution);
    });
  }

  test('a result stays until the program really changes, and every run is new', async ({ page }) => {
    await page.goto('./#challenge');
    const state = page.locator('#student-state');
    expect(await wins(page, FIRST.solution)).toBe(10);
    const first = (await state.getAttribute('data-run-id'))!;
    await page.locator('#student-code').dispatchEvent('input');
    await page.locator('#student-trials').dispatchEvent('input');
    await expect(state).toHaveAttribute('data-state', 'complete');
    await expect(state).toHaveAttribute('data-run-id', first);

    await page.locator('#student-code').fill(`${FIRST.solution}\n# a real change\n`);
    await expect(state).toHaveAttribute('data-state', 'retired');
    await expect(state).toContainText('Run again');

    await page.locator('#student-run').click();
    await expect(state).not.toHaveAttribute('data-run-id', first);
    const second = (await state.getAttribute('data-run-id'))!;
    await page.locator('#student-run').dispatchEvent('click');
    await expect(state).toHaveAttribute('data-state', 'complete', RUNTIME);
    await expect(state).toHaveAttribute('data-run-id', second);
  });

  test('breaking a rule of the game is an error, never a win, and the next run is clean', async ({ page }) => {
    await page.goto('./#challenge');
    for (const { body, says } of LAB.misuse) {
      await expectError(page, `${LAB.define}\n    ${body}\n`, says);
    }
    expect(await wins(page, FIRST.solution)).toBe(10);
  });

  test('exceptions, missing answers and endless loops are named, and the next run is clean', async ({ page }) => {
    await page.goto('./#challenge');
    await expectError(page, `${LAB.define}\n    raise RuntimeError("student marker")\n`, 'student marker');
    await expectError(page, `${LAB.define}\n    pass\n`, 'finished without returning anything');
    await expectError(page, `${LAB.define}\n    while True:\n        pass\n`, 'exceeded its 4000 ms time limit');
    expect(await wins(page, FIRST.solution)).toBe(10);
  });

  test('when Python cannot load, the page says so and still offers the kit', async ({ page }) => {
    await page.route('**/pyodide/**', (route) => route.abort());
    await page.goto('./#challenge');
    await expectError(page, FIRST.solution, 'Python could not be loaded');
    await expect(page.locator('#student-python-kit a')).toBeVisible();
  });

  test('shared links carry the program without running it, and bad links are refused', async ({ page, context }) => {
    await page.goto('./#challenge');
    await page.locator('#student-code').fill(FIRST.control);
    await page.locator('#student-share').click();
    const link = await page.locator('#student-share-link').evaluate((node) =>
      (node as HTMLInputElement).value || (node as HTMLAnchorElement).href || node.textContent || '',
    );
    expect(link).toContain('#share=');

    await page.locator('#student-code').fill(`# ${'x'.repeat(9000)}\n${FIRST.control}`);
    await page.locator('#student-share').click();
    await expect(page.locator('#student-share-status')).toContainText('too long to share as a link');
    await expect(page.locator('#student-share-link')).toBeHidden();

    for (const [url, opened] of [[link, true], [`${page.url().split('#')[0]}#share=not-really-base64!!`, false]] as const) {
      const other = await context.newPage();
      const requested: string[] = [];
      other.on('request', (request) => requested.push(request.url()));
      await other.goto(url);
      if (opened) await expect(other.locator('#student-code')).toHaveValue(FIRST.control);
      else await expect(other.locator('#student-share-status')).toContainText('damaged');
      await expect(other.locator('#student-completed')).toHaveText('0');
      expect(requested.some((request) => request.includes('/pyodide/'))).toBe(false);
      await other.close();
    }
  });

  for (const [name, width] of [['desktop', 1280], ['phone', 380], ['small phone', 320]] as const) {
    test(`the finished panel passes axe and fits a ${name} screen`, async ({ page }) => {
      await page.setViewportSize({ width, height: 900 });
      await page.goto('./#challenge');
      expect(await wins(page, FIRST.solution)).toBe(10);
      await page.locator('#student-worked summary').click();
      const results = await new AxeBuilder({ page }).include('#challenge').include(LAB.reading).analyze();
      expect(results.violations).toEqual([]);
      const tooWide = await page.locator(`#challenge, ${LAB.reading}`).evaluateAll((nodes) =>
        nodes.filter((node) => node.scrollWidth > node.clientWidth + 1).map((node) => node.id),
      );
      expect(tooWide).toEqual([]);
      expect(await page.evaluate(() => document.documentElement.scrollWidth - innerWidth)).toBeLessThanOrEqual(0);
    });
  }
});

test('every exercise has its own three hints, opened one at a time above the solution', async ({ page }) => {
  await page.goto('./#challenge');
  const exercise = page.locator('#student-exercise');
  await expect(exercise).toBeVisible();
  const items = page.locator('#student-hint-list > li');
  const next = page.locator('#student-hint-next');
  const ids = await exercise.locator('option').evaluateAll((all) => all.map((option) => (option as HTMLOptionElement).value));
  expect([...ids].sort()).toEqual(Object.keys(HINTS).sort());
  for (const [id, hints] of Object.entries(HINTS)) {
    await exercise.selectOption(id);
    await expect(items).toHaveCount(0);
    for (const [index, text] of [hints.look, hints.idea, hints.outline].entries()) {
      await next.click();
      await expect(items).toHaveCount(index + 1);
      await expect(items.last().locator('p')).toHaveText(text);
    }
    await expect(next).toBeHidden();
  }
  expect(await page.locator('#student-hints').evaluate((hints) => hints.nextElementSibling?.id)).toBe('student-worked');
});
