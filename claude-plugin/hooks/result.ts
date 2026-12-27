import { scrub, mint, valuesIn, TAG, type MaskOptions, type Scan } from './vault.ts'

// Masking a tool's result: every string in it, keys included, plus its text
// and context. A value found only by its field name, or only in the result
// read as JSON, is put back where it sits in the result.

type WalkState = { incomplete: boolean }
const MAX_DEPTH = 64
const CONTEXT_MAX = 1024

// `name: value` for each short one-line field, so a rule keyed on the field
// name (`password: …`) still fires on a value stored apart from its name.
function fields(value: unknown, out: string[] = [], depth = 0): string[] {
  if (value === null || typeof value !== 'object' || depth >= MAX_DEPTH) return out
  for (const [k, v] of Object.entries(value)) {
    if (typeof v === 'string' || typeof v === 'number' || typeof v === 'bigint') {
      const line = `${k}: ${v}`
      if (line.length <= CONTEXT_MAX && !line.includes('\n')) out.push(line)
    } else fields(v, out, depth + 1)
  }
  return out
}

// Every string in plain data, object keys included. A part it cannot rewrite
// (too deep, not plain data, a number that holds a hidden value) sets
// `incomplete`, and the result is then withheld whole.
export function walk(value: unknown, fn: (s: string) => string, st: WalkState, depth = 0): unknown {
  if (typeof value === 'string') return fn(value)
  if (typeof value === 'number' || typeof value === 'bigint') {
    if (fn(String(value)) !== String(value)) st.incomplete = true
    return value
  }
  if (value === null || typeof value !== 'object') return value
  if (ArrayBuffer.isView(value) || value instanceof ArrayBuffer) return value
  if (depth >= MAX_DEPTH) {
    st.incomplete = true
    return value
  }
  if (Array.isArray(value)) return value.map((v) => walk(v, fn, st, depth + 1))
  const proto = Object.getPrototypeOf(value)
  if (proto !== Object.prototype && proto !== null) {
    st.incomplete = true
    return value
  }
  const out: Record<string, unknown> = {}
  for (const [k, v] of Object.entries(value as Record<string, unknown>)) out[fn(k)] = walk(v, fn, st, depth + 1)
  return out
}

// Each value in quotes after `=` or `:`, or in backticks anywhere, that crosses
// a line break and touches raw[from, to), without its quotes. A rule that stops
// at the line break misses the rest of one. One with no closing quote (cut-off
// output) ends at `to`.
function quotedLines(raw: string, from: number, to: number): { start: number; end: number }[] {
  const pairs = (opener: RegExp, inside: boolean) => {
    const out: { start: number; end: number; closed: boolean }[] = []
    opener.lastIndex = raw.lastIndexOf('\n', from - 1) + 1
    for (let m = opener.exec(raw); m && opener.lastIndex <= to; m = opener.exec(raw)) {
      const start = opener.lastIndex
      const q = m[1]!
      // Quotes that do not end the value match first, as longer pieces: `\'`,
      // `'\''`, `'"'"'` and `''`. Nor does one the value goes on right after.
      const closer = new RegExp(q.length === 3 ? `\\\\[^]|${q}` : `\\\\[^]|${q}\\\\.${q}|${q}"'"${q}|${q}${q}|${q}(?![\\w\\\\$"'\`])`, 'g')
      closer.lastIndex = start
      let c = closer.exec(raw)
      while (c && c[0] !== q) c = closer.exec(raw)
      const end = c?.index ?? to
      out.push({ start, end, closed: c !== null })
      if (!inside) opener.lastIndex = Math.max(start, end + 1)
    }
    return out
  }
  const crosses = (p: { start: number; end: number }) => p.end > from && /[\r\n]/.test(raw.slice(p.start, p.end))
  // `$'…'` is a shell string, `f'…'` or `rb'…'` a Python one. Openers inside a
  // value count too: a quote paired wrongly must not swallow the next opener.
  const out = pairs(/[=:]>?\s*(?:\$|[bfru]{1,2})?("""|'''|["'`])/gi, true).filter(crosses)
  // Code can stand before a template literal (`= x || `, a tag, a call), so its
  // backtick needs no `=` or `:`. A Markdown fence's three are not one. Which
  // two belong together is a guess (don`t), so if any pair crosses a line,
  // or one is left over and they all span one, everything from the first
  // backtick on is hidden.
  const bare = pairs(/(?<!`)(`)(?!``)/g, false)
  const [first, last] = [bare[0], bare.at(-1)]
  if (first && last && (bare.some(crosses) || (!last.closed && crosses({ start: first.start, end: last.end })))) {
    out.push({ start: first.start, end: Math.max(to, last.end), closed: last.closed })
  }
  return out.map((p) => ({ start: Math.max(p.start, from), end: p.end }))
}

// Hides `head` where `run` starts in `raw`, and any quoted value of several
// lines in `run`, in `masked`, the same text with some parts hidden already.
// By position: a head can be a plain word (`true`) that must stay visible
// everywhere else.
type Head = { run: string; head: string; label: string }
function hideHeads(raw: string, masked: string, heads: Head[], tags: Set<string>): string {
  const here = heads.filter((h) => raw.includes(h.run))
  if (here.length === 0) return masked
  // Where each part hidden already sits in `raw`.
  const valueOf = new Map([...valuesIn(masked, { literals: true })].map(([v, t]) => [t, v]))
  const parts: { start: number; end: number; tag?: string; label: string }[] = []
  let pos = 0
  let cur = 0
  for (const m of masked.matchAll(TAG)) {
    const value = valueOf.get(m[0])
    const start = pos + m.index - cur
    // Placeholder text the raw string itself holds.
    if (value === undefined || !raw.startsWith(value, start)) continue
    parts.push({ start, end: start + value.length, tag: m[0], label: m[0].slice(1, -10) })
    pos = start + value.length
    cur = m.index + m[0].length
  }
  if (raw.slice(pos) !== masked.slice(cur)) throw new Error('redact: a hidden value cannot be placed')
  const hide = (start: number, end: number, label: string) => {
    if (parts.some((p) => p.start <= start && p.end >= end)) return
    for (const p of parts.filter((p) => p.start < end && p.end > start)) {
      start = Math.min(start, p.start)
      end = Math.max(end, p.end)
      parts.splice(parts.indexOf(p), 1)
    }
    parts.push({ start, end, label })
  }
  for (const { run, head, label } of here) {
    for (let i = raw.indexOf(run); i >= 0; i = raw.indexOf(run, i + run.length)) {
      for (const q of quotedLines(raw, i, i + run.length)) hide(q.start, q.end, label)
      const end = i + head.length
      // The string's own scan found the value here and ended it at its closing
      // quote or comma, which the JSON view reads as part of it.
      if (parts.some((p) => p.start === i && p.end <= end && /^["'`,;)}\]\s]*$/.test(raw.slice(p.end, end)))) continue
      if (head) hide(i, end, label)
    }
  }
  let out = ''
  let at = 0
  for (const p of parts.sort((a, b) => a.start - b.start)) {
    out += raw.slice(at, p.start) + (p.tag ?? mint(p.label, raw.slice(p.start, p.end), tags))
    at = p.end
  }
  return out + raw.slice(at)
}

// What a tool gave back. `text` is read only when `isError` is set.
export type ToolOutput = { result?: unknown; text?: string; context?: string[]; isError?: boolean }

// Either why the result must be withheld, or the result masked. With no tags,
// nothing was found and the output can pass as it was. `error` is the masked
// error text of an errored result, when there is one to send.
export type MaskedOutput =
  | { withhold: string }
  | { tags: Set<string>; result: unknown; context?: string[]; error?: string }

// Scans the result three ways in one run: its fields as `name: value` lines,
// the whole result as JSON, and each string on its own. Throws when the scan
// fails, or when a value cannot be mapped back into the result safely; the
// caller withholds then.
export async function maskResult(scan: Scan, r: ToolOutput, mask: MaskOptions = {}): Promise<MaskedOutput> {
  const strings: string[] = []
  const st: WalkState = { incomplete: false }
  walk(r.result, (s) => (strings.push(s), s), st)
  // Part of the result could not be read (too deep, or not plain data), so
  // it was never scanned: withhold the whole result rather than pass it raw.
  if (st.incomplete) return { withhold: 'redact: part of this result could not be scanned (too deep, or not plain data), so it was withheld. Narrow the call and retry.' }
  if (r.text !== undefined) strings.push(r.text)
  for (const c of r.context ?? []) strings.push(c)
  const unique = [...new Set(strings)]
  const named = fields(r.result).join('\n')
  // Keep JSON structure for contextual rules, including fields too long or
  // multiline for `fields`. Its escaped values are decoded before rewriting.
  // The values of `NAME=value` list entries, as in Docker's `Env`.
  const entries: string[] = []
  const structured = typeof r.result === 'object' && r.result !== null
    ? JSON.stringify(r.result, function (this: unknown, _key, value) {
        if (typeof value === 'string' && Array.isArray(this) && /^[\w.-]+=/.test(value)) entries.push(value.slice(value.indexOf('=') + 1))
        return typeof value === 'bigint' ? String(value) : value
      })
    : ''
  const texts = [named, structured, ...unique]
  const { masked, tags } = await scrub(scan, texts, mask)
  if (tags.size === 0) return { tags, result: r.result, context: r.context }

  const leaves = masked.slice(2)
  const lookup = new Map(unique.map((s, i) => [s, leaves[i] ?? s]))
  // Values this scan found with their field name, longest first. A placeholder
  // already in the result (a subagent's answer) was not found here.
  const inContext = [...valuesIn(masked[0] ?? '')].filter(([, t]) => tags.has(t))
  // A field's whole value is one secret, however many lines it has.
  const isWhole = (v: string) => [...unique, ...entries].some((s) => s.trim() === v.trim())
  // So is one between a pair of quotes. A rule for a quoted value can stop at a
  // line break, so the string's own scan may miss it.
  const isQuoted = (v: string) => unique.some((s) => {
    for (let i = s.indexOf(v); i >= 0; i = s.indexOf(v, i + 1)) {
      if (i > 0 && /["'`]/.test(s[i - 1]!) && s[i + v.length] === s[i - 1]) return true
    }
    return false
  })
  const heads: Head[] = []
  for (const [raw, tag] of valuesIn(masked[1] ?? '')) {
    if (!tags.has(tag)) continue
    // A match that cuts through JSON syntax (ends mid-escape) cannot be mapped safely.
    let value: string
    try {
      value = JSON.parse(`"${raw}"`)
    } catch {
      return { withhold: 'redact: a match in this result ran into its JSON syntax, so it could not be mapped back and the result was withheld. Narrow the call and retry.' }
    }
    const label = tag.slice(1, -10)
    // A line break here is the two characters `\n`, so a rule that stops at
    // the end of a line ran on. Only the line it started on, and a quoted value
    // of several lines, stay hidden: each string's own scan, where a line break
    // is one, decides the rest.
    const head = /^[^\r\n]*/.exec(value)![0].trimEnd()
    if (/[\r\n]/.test(value) && !isWhole(value) && !isQuoted(value) && unique.some((s) => s.includes(value))) {
      // Nothing on that line, or only a YAML block's `|`, is no value.
      heads.push({ run: value, head: /^[|>][-+0-9]*$/.test(head) ? '' : head, label })
      continue
    }
    inContext.push([value, mint(label, value, tags)])
  }
  inContext.sort(([a], [b]) => b.length - a.length)
  // Where a hidden value can be put back: the whole string, or inside it when
  // it is long enough not to match by chance.
  const sitsIn = (s: string, v: string) => s === v || (v.length >= 4 && s.includes(v))
  const replaceAll = (s: string, found: [string, string][]): string => {
    let out = s
    for (const [v, tag] of found) out = out === v ? tag : v.length >= 4 ? out.split(v).join(tag) : out
    return out
  }
  // One that sits in no single string (it ran from a name into its value) cannot be put back,
  // unless a string's own scan already hid it there (a short project name inside a URL).
  const placed = ([v, tag]: [string, string]) => unique.some((s) => sitsIn(s, v) || (s.includes(v) && lookup.get(s)!.includes(tag)))
  if (!inContext.every(placed)) return { withhold: 'redact: a hidden value in this result could not be put back in place, so the result was withheld. Narrow the call and retry.' }
  const fix = (s: string): string => hideHeads(s, placeFound(s), heads, tags)
  const placeFound = (s: string): string => {
    const masked = lookup.get(s) ?? s
    // A value found with its field name can hold one this string's own scan
    // hid (a token on one line of a password). Hiding the inner one first
    // would leave the rest of the password showing, so the string is rebuilt
    // from its raw text, longest value first. Its own finds include the
    // LITERAL tags that stand for placeholder text, so that text stays escaped.
    // One this string's own scan already hid whole, with no raw copy left, needs no rebuild.
    const byName = inContext.filter(([v, tag]) => sitsIn(s, v) && (masked.includes(v) || !masked.includes(tag)))
    if (byName.length === 0) return masked
    const ownFinds = [...valuesIn(masked, { literals: true })]
    // A short value can only be put back where it is the whole string.
    if (ownFinds.some(([v]) => !sitsIn(s, v))) throw new Error('redact: a hidden value cannot be placed')
    return replaceAll(s, [...byName, ...ownFinds].sort(([a], [b]) => b.length - a.length))
  }
  const st2: WalkState = { incomplete: false }
  const result = walk(r.result, fix, st2)
  if (st2.incomplete) return { withhold: 'redact: a hidden value sits in a number in this result, which cannot hold a placeholder, so the result was withheld.' }
  const context = r.context?.map(fix)
  if (!r.isError) return { tags, result, context }
  // An errored result is sent on as a refusal: its masked text, or the result
  // itself when that is the error text.
  const error = r.text !== undefined ? fix(r.text) : typeof result === 'string' ? result : undefined
  return { tags, result, context, error }
}
