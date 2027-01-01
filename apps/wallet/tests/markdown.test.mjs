// node --test apps/wallet/tests/markdown.test.mjs
// The window's own files, with just enough of a document to see what they make of a message.
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import test from 'node:test'
import vm from 'node:vm'

const escape = (s) => s.replace(/&/g, '&amp;').replace(/</g, '&lt;')
class Node {
  constructor(tag) { Object.assign(this, { tag, className: '', attributes: {}, children: [] }) }
  append(...children) { this.children.push(...children) }
  setAttribute(name, value) { this.attributes[name] = value }
  set textContent(text) { this.children = [text] }
  get classList() { return { add: (name) => { this.className += ` ${name}` } } }
  get inner() { return this.children.map((c) => (typeof c === 'string' ? escape(c) : String(c))).join('') }
  toString() {
    const attributes = Object.entries({ ...(this.className ? { class: this.className } : {}), ...this.attributes }).map(([k, v]) => ` ${k}="${v}"`).join('')
    return `<${this.tag}${attributes}>${this.inner}</${this.tag}>`
  }
}
const window = { document: { createElement: (tag) => new Node(tag) } }
window.window = window.self = window.globalThis = window
vm.createContext(window)
for (const file of ['marked.js', 'markdown.js']) vm.runInContext(readFileSync(new URL(`../ui/${file}`, import.meta.url), 'utf8'), window)
const shown = (text) => window.markdown(text)

test('what agents write', () => {
  assert.equal(shown('I have reserved "Two Left Skis".\n\n**Details:**\n*   **Code:** 81B9E898\n*   Until: `2027-01-04`').inner,
    '<p>I have reserved "Two Left Skis".</p><p><strong>Details:</strong></p><ul><li><strong>Code:</strong> 81B9E898</li><li>Until: <code>2027-01-04</code></li></ul>')
  assert.equal(shown('# A\n### B\n\n---').inner, '<h4>A</h4><h6>B</h6><hr></hr>')
  assert.equal(shown('3. a\n4. b').inner, '<ol start="3"><li>a</li><li>b</li></ol>')
  assert.equal(shown('- [x] a\n- [ ] b').inner, '<ul><li>☑ a</li><li>☐ b</li></ul>')
  assert.equal(shown('```js\nif (a < b) *c*\n```').inner, '<pre><code>if (a &lt; b) *c*</code></pre>')
  assert.equal(shown('|a|b|\n|-|-:|\n|1|*2*|').inner,
    '<div class="table"><table><thead><tr><th>a</th><th class="right">b</th></tr></thead><tbody><tr><td>1</td><td class="right"><em>2</em></td></tr></tbody></table></div>')
  assert.equal(shown('one\ntwo &amp; 3 \\*').inner, '<p>one\ntwo &amp; 3 *</p>')
  assert.equal(shown('Processing your request…').inner, '<p>Processing your request…</p>')
})

test('a message can do nothing', () => {
  const allowed = /^(div|span|p|br|hr|strong|em|del|code|pre|h[456]|blockquote|ul|ol|li|table|thead|tbody|tr|th|td)$/
  const look = (node) => {
    if (typeof node === 'string') return
    assert.match(node.tag, allowed)
    assert.ok(Object.keys(node.attributes).every((name) => name === 'start'))
    node.children.forEach(look)
  }
  for (const text of ['<script>alert(1)</script>', '<img src=x onerror=alert(1)>', 'a <b onclick="x()">b</b>', '[a](javascript:alert(1))', '![a](https://spy.example/x.png)', '<https://a.example>', '[a]: javascript:x\n\n[a]', '<!-- x -->', '> <iframe src="https://a.example">'])
    look(shown(text))
  assert.equal(shown('<img src=x onerror=alert(1)>').inner, '&lt;img src=x onerror=alert(1)>')
  assert.match(shown('![a cat](https://spy.example/x.png)').inner, /\[a cat\] \(https:\/\/spy\.example\/x\.png\)/)
})

test('a link shows where it leads', () => {
  assert.equal(shown('[https://bank.example](https://evil.example)').inner, '<p><span class="link">https://bank.example</span> (https://evil.example)</p>')
  assert.equal(shown('see https://a.example').inner, '<p>see <span class="link">https://a.example</span></p>')
})

test('what is made to be slow, or too deep, is shown as it is', () => {
  for (const text of ['*a_'.repeat(10_000), '>'.repeat(1_400) + 'a', '- '.repeat(5_000) + 'a', 'a'.repeat(40_000)]) {
    const before = Date.now()
    const made = shown(text)
    assert.ok(Date.now() - before < 1_000)
    assert.equal(made.className, 'text')
    assert.equal(made.inner, escape(text))
  }
})
