import test from 'node:test';
import assert from 'node:assert/strict';
import { addHeadingIds, byNewest, chunk, esc, isDate, jsonForScript, parsePost, related, slugify } from './lib.mjs';

test('parsePost reads quotes, lists and the body', () => {
  const { data, body } = parsePost('---\ntitle: "A: b"\ndate: 2026-01-02\ndescription: d\ntags: [Life, "Road Trip"]\n---\nHi', 'f');
  assert.equal(data.title, 'A: b');
  assert.deepEqual(data.tags, ['Life', 'Road Trip']);
  assert.equal(body, 'Hi');
});
test('parsePost rejects missing fields, bad dates and bad headers', () => {
  assert.throws(() => parsePost('no header', 'f'), /header/);
  assert.throws(() => parsePost('---\ntitle: x\ndate: 2026-01-02\n---\n', 'f'), /description/);
  assert.throws(() => parsePost('---\ntitle: x\ndate: 2026-02-30\ndescription: d\n---\n', 'f'), /real date/);
});
test('isDate', () => { assert.ok(isDate('2024-02-29')); assert.ok(!isDate('2026-02-29')); });
test('slugify handles punctuation and other scripts', () => {
  assert.equal(slugify('  C++ & Life! '), 'c-life');
  assert.equal(slugify('ಜೀವನ'), 'ಜೀವನ');
});
test('escaping', () => {
  assert.equal(esc('<a "b">'), '&lt;a &quot;b&quot;&gt;');
  assert.ok(!jsonForScript('</script>').includes('</script>'));
});
test('chunk always has one page', () => { assert.equal(chunk([], 5).length, 1); assert.equal(chunk([1, 2, 3], 2).length, 2); });
test('related ranks by shared tags', () => {
  const p = (slug, date, tags) => ({ slug, date, tags });
  const all = [p('a', '2026-01-01', ['x', 'y']), p('b', '2026-01-02', ['x']), p('c', '2026-01-01', ['X', 'y']), p('d', '2026-01-03', ['z'])];
  assert.deepEqual(related(all[0], all).map((x) => x.slug), ['c', 'b']);
  assert.equal([...all].sort(byNewest)[0].slug, 'd');
});
test('heading ids are unique', () => {
  const { html, toc } = addHeadingIds('<h2>Day</h2><h2>Day</h2><h3>X</h3>');
  assert.deepEqual(toc.map((t) => t.id), ['day', 'day-2']);
  assert.match(html, /<h3 id="x">/);
});
