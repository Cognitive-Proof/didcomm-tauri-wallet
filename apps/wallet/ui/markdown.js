// Messages with Markdown, as AI agents write them. marked (marked.js, v18.4.5) only reads the text. The elements are made
// here, one kind at a time, so nothing of a peer's message is ever taken as HTML: tags in it are shown as they were written.
// Nothing is fetched either, and links can't be clicked: an image is its description, and a link shows where it leads.
'use strict'

{
  // Beyond these a message is shown as it is. marked can take seconds over many unmatched marks
  const MAX_CHARS = 32_000
  const MAX_MARKS = 1_500
  const MAX_DEPTH = 30

  const ENTITIES = { amp: '&', lt: '<', gt: '>', quot: '"', '#39': "'", nbsp: '\u00a0' }
  const plain = (text) => text.replace(/&(amp|lt|gt|quot|#39|nbsp);/g, (_, name) => ENTITIES[name])

  const make = (tag, ...children) => {
    const node = document.createElement(tag)
    node.append(...children)
    return node
  }

  function link(token, depth) {
    const shown = token.text === token.href || `mailto:${token.text}` === token.href || `http://${token.text}` === token.href
    const label = make('span', ...draw(token.tokens, depth))
    label.className = 'link'
    return shown ? [label] : [label, ` (${token.href})`]
  }

  function table(token, depth) {
    const row = (cells, tag) => make('tr', ...cells.map((cell) => {
      const made = make(tag, ...draw(cell.tokens, depth))
      if (cell.align === 'right' || cell.align === 'center') made.className = cell.align
      return made
    }))
    const made = make('div', make('table', make('thead', row(token.header, 'th')), make('tbody', ...token.rows.map((cells) => row(cells, 'td')))))
    made.className = 'table'
    return made
  }

  function list(token, depth) {
    const made = make(token.ordered ? 'ol' : 'ul', ...token.items.map((item) => make('li', ...draw(item.tokens, depth))))
    if (token.ordered && Number.isSafeInteger(token.start)) made.setAttribute('start', token.start)
    return made
  }

  /** What to append for one token: elements and text. */
  function one(token, depth) {
    switch (token.type) {
      case 'space': case 'def': return []
      case 'text': return token.tokens ? draw(token.tokens, depth) : [plain(token.text)]
      case 'escape': return [token.text]
      case 'br': return [make('br')]
      case 'hr': return [make('hr')]
      case 'strong': case 'em': case 'del': return [make(token.type, ...draw(token.tokens, depth))]
      case 'codespan': return [make('code', token.text)]
      case 'code': return [make('pre', make('code', token.text))]
      case 'paragraph': return [make('p', ...draw(token.tokens, depth))]
      // The window has headings of its own: these start below them
      case 'heading': return [make(`h${Math.min(token.depth + 3, 6)}`, ...draw(token.tokens, depth))]
      case 'blockquote': return [make('blockquote', ...draw(token.tokens, depth))]
      case 'list': return [list(token, depth)]
      case 'checkbox': return [token.checked ? '☑ ' : '☐ ']
      case 'table': return [table(token, depth)]
      case 'link': return link(token, depth)
      case 'image': return [`[${token.text || 'image'}] (${token.href})`]
      // HTML, and what a later version may add
      default: return [token.raw]
    }
  }

  function draw(tokens, depth) {
    if (depth > MAX_DEPTH) throw new Error('nested too deeply')
    return (tokens ?? []).flatMap((token) => one(token, depth + 1))
  }

  /** An element with the message: formatted if that can be done, else as it was written. */
  window.markdown = (text) => {
    const made = document.createElement('div')
    made.className = 'text'
    try {
      if (text.length > MAX_CHARS || (text.match(/[*_~`[\]<>|]/g)?.length ?? 0) > MAX_MARKS) throw new Error('too much')
      made.append(...draw(window.marked.marked.lexer(text), 0))
      made.classList.add('markdown')
    } catch {
      made.textContent = text
    }
    return made
  }
}
