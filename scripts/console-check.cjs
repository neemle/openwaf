// The console is a page, and a page fails in ways curl cannot see: a typo in the
// inline script, a fetch that 401s, a table that renders nothing while the
// summary looks fine. This drives it in a real Chromium and fails the run when
// the page is wrong, or when the page throws.
//
// Run it through scripts/console-smoke.sh, which starts the stack and seeds the
// state the assertions look for. It needs playwright-core: point PLAYWRIGHT_CORE
// at it, or install it locally and it resolves by name.

const EDGE = process.env.EDGE_URL || 'http://127.0.0.1:8080';
const TOKEN = process.env.OPENWAF_ADMIN_TOKEN || '';
const SCREENSHOT = process.env.SCREENSHOT || '';
const SEED_SOURCE = process.env.SEED_SOURCE || '';
const SEED_BLOCK = process.env.SEED_BLOCK || '';

let chromium;
try {
  chromium = (process.env.PLAYWRIGHT_CORE
    ? require(process.env.PLAYWRIGHT_CORE)
    : require('playwright-core')).chromium;
} catch (e) {
  console.error('playwright-core is not resolvable. Set PLAYWRIGHT_CORE=/path/to/playwright-core,');
  console.error('or install it. This gate does not skip quietly: a run that asserts nothing');
  console.error('and reports success is worse than no gate at all.');
  process.exit(2);
}

const failures = [];
const check = (name, ok, detail) => {
  console.log(`  ${ok ? 'ok  ' : 'FAIL'} ${name}${detail ? '  — ' + detail : ''}`);
  if (!ok) failures.push(name);
};

(async () => {
  const browser = await chromium.launch({ headless: true });
  const page = await browser.newPage({ viewport: { width: 1280, height: 1100 } });
  const jsProblems = [];
  page.on('pageerror', (e) => jsProblems.push('pageerror: ' + e.message));
  page.on('console', (m) => { if (m.type() === 'error') jsProblems.push('console.error: ' + m.text()); });

  await page.goto(`${EDGE}/admin`, { waitUntil: 'domcontentloaded' });
  await page.fill('#token', TOKEN);
  await page.click('#save');
  await page.waitForFunction(
    () => /refreshed/.test(document.getElementById('status').textContent),
    null, { timeout: 15000 });

  const summary = (await page.textContent('#summary')).replace(/\s+/g, ' ').trim();
  const cells = (sel) => page.$$eval(sel, (rows) => rows.map((tr) => [...tr.children].map((td) => td.textContent)));
  const streakRows = await cells('#streaks tbody tr');
  const blockRows = await cells('#blocks tbody tr');
  const obsRows = await page.$$eval('#obs tbody tr', (r) => r.length);
  const countryRows = await page.$$eval('#countries tbody tr', (r) => r.length);
  const html = await page.content();
  if (SCREENSHOT) await page.screenshot({ path: SCREENSHOT, fullPage: true });

  check('the page authenticates and reads the state', /mode Enforce/.test(summary), summary);
  check('a standing streak is listed as current/threshold, not as a historical maximum',
    streakRows.some((r) => r[0] === SEED_SOURCE && /2 \/ 3/.test(r[1] || '')),
    JSON.stringify(streakRows.map((r) => [r[0], r[1]])));
  check('the operator block is listed with its reason',
    blockRows.some((r) => r[0] === SEED_BLOCK && /console gate/.test(r[2] || '')),
    JSON.stringify(blockRows.map((r) => [r[0], r[2]])));
  check('durable observations are listed', obsRows > 0, `${obsRows} rows`);
  check('the per-country summary is listed', countryRows > 0, `${countryRows} rows`);
  check('the token never appears in the markup', !html.includes(TOKEN));
  check('the page threw no javascript', jsProblems.length === 0, jsProblems.join(' | '));

  await browser.close();
  if (failures.length) {
    console.error(`console check: ${failures.length} assertion(s) failed`);
    process.exit(1);
  }
  console.log('console check: all assertions passed');
})().catch((e) => { console.error('console check failed to run:', e.message); process.exit(1); });
