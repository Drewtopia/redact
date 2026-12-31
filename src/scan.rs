//! Finding the parts of a text to hide, and swapping them for placeholders.

use crate::label;
use crate::pack::{Loaded, Remember, entropy};
use aho_corasick::AhoCorasick;
use hmac::{Hmac, KeyInit, Mac};
use regex::Regex;
use serde::Serialize;
use sha2::Sha256;
use std::collections::{HashMap, HashSet};
use std::sync::OnceLock;

/// One part of the text to hide, as byte offsets. It never carries the value
/// itself, so `--json` output is safe to log.
#[derive(Serialize, Debug, Clone)]
pub struct Span {
    pub start: usize,
    pub end: usize,
    pub label: String,
    pub pack: String,
    pub rule: String,
    /// The label before `[labels]` changed it, for `--explain`. Cleaned as the
    /// names are, so it is VALUE when it holds something being hidden.
    #[serde(skip)]
    pub was: Option<String>,
}

/// A value found by a rule, to hide everywhere else it appears too.
struct Word {
    text: String,
    label: String,
    pack: String,
    rule: String,
}

fn distinctive(v: &str) -> bool {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"\S\s+\S|[-_.0-9]|[a-z][A-Z]").unwrap())
        .is_match(v)
}

fn chosen_name(v: &str) -> bool {
    (v.chars().any(|c| c.is_uppercase()) || v.chars().count() >= 5) && !common_word(v)
}

/// Words a project, repo or org is often called that also fill ordinary text:
/// a project named `Main` is hidden where it is found, but remembering it would
/// hide `git push origin main` and `main.go` too.
fn common_word(v: &str) -> bool {
    const COMMON: &[&str] = &[
        "main", "master", "develop", "dev", "test", "tests", "prod", "staging", "web", "app",
        "apps", "api", "data", "core", "common", "shared", "docs", "infra", "platform", "default",
        "demo", "sandbox", "tools", "scripts", "build", "release", "service", "services",
        "backend", "frontend", "mobile", "admin", "portal", "site", "website", "public", "private",
        "internal", "general",
    ];
    COMMON.contains(&v.to_ascii_lowercase().as_str())
}

/// One JSON object's own fields: the pieces of it outside any nested object, as
/// (offset, text), plus those pieces joined, for the `within` test.
struct Record<'a> {
    pieces: Vec<(usize, &'a str)>,
    joined: String,
    /// The key this object is the value of: `data` in `"data": {…}`.
    key: Option<&'a str>,
}

/// An object's own fields so far, as byte ranges, and the key it is the value of.
type Open<'a> = (Vec<(usize, usize)>, Option<&'a str>);

/// Every object in the text, each with only its own fields, so a nested object
/// (`"user": {…}`) between two fields does not split them apart and field order
/// does not matter. Braces inside JSON strings are not structure. Text outside
/// every object counts as one more record; an unclosed object runs to the end.
fn records(text: &str) -> Vec<Record<'_>> {
    let b = text.as_bytes();
    // Each open object, with where its current piece began.
    let mut stack: Vec<(Open, usize)> = vec![((Vec::new(), None), 0)];
    let mut done: Vec<Open> = Vec::new();
    let (mut in_string, mut escaped) = (false, false);
    for (i, &c) in b.iter().enumerate() {
        if in_string {
            match c {
                _ if escaped => escaped = false,
                b'\\' => escaped = true,
                b'"' => in_string = false,
                _ => {}
            }
            continue;
        }
        match c {
            b'"' => in_string = true,
            b'{' => {
                let top = stack
                    .last_mut()
                    .expect("the outermost record is never popped here");
                if i > top.1 {
                    top.0.0.push((top.1, i));
                }
                stack.push(((Vec::new(), key_before(text, i)), i + 1));
            }
            b'}' if stack.len() > 1 => {
                let ((mut pieces, key), start) = stack.pop().expect("checked above");
                if i > start {
                    pieces.push((start, i));
                }
                done.push((pieces, key));
                stack.last_mut().expect("the outermost record remains").1 = i + 1;
            }
            _ => {}
        }
    }
    while let Some(((mut pieces, key), start)) = stack.pop() {
        if b.len() > start {
            pieces.push((start, b.len()));
        }
        done.push((pieces, key));
    }
    // Braces and quotes are ASCII, so every cut is on a character boundary.
    done.into_iter()
        .filter(|(p, _)| !p.is_empty())
        .map(|(p, key)| {
            let pieces: Vec<(usize, &str)> = p.into_iter().map(|(s, e)| (s, &text[s..e])).collect();
            let joined = pieces
                .iter()
                .map(|(_, t)| *t)
                .collect::<Vec<_>>()
                .join("\n");
            Record {
                pieces,
                joined,
                key,
            }
        })
        .collect()
}

/// The JSON key before the `{` at `open`: `data` in `"data" : {`. None when
/// the object is not a key's value. A key with an escape in it (`da\u0074a`)
/// comes back as a lone `\`, which every `withinKey` accepts: unread, it
/// could be any key, so the rule runs.
fn key_before(text: &str, open: usize) -> Option<&str> {
    let before = text[..open].trim_end().strip_suffix(':')?.trim_end();
    let inner = before.strip_suffix('"')?;
    let start = inner.rfind('"')?;
    let key = &inner[start + 1..];
    if key.contains('\\') || inner[..start].ends_with('\\') {
        return Some("\\");
    }
    Some(key)
}

/// The text as a rule should also see it, with the bytes that sit before or
/// inside a value on screen left out, and where each kept piece came from.
struct View {
    text: String,
    /// (offset in `text`, offset in the original), one per kept piece.
    pieces: Vec<(usize, usize)>,
}

impl View {
    /// `text` without the byte ranges in `cut`, which are in order and apart.
    fn without(text: &str, cut: impl Iterator<Item = (usize, usize)>) -> Option<Self> {
        let mut view = View {
            text: String::with_capacity(text.len()),
            pieces: Vec::new(),
        };
        let mut from = 0;
        for (start, end) in cut.chain([(text.len(), text.len())]) {
            if start > from {
                view.pieces.push((view.text.len(), from));
                view.text.push_str(&text[from..start]);
            }
            from = end;
        }
        (view.text.len() < text.len()).then_some(view)
    }

    /// Where byte `at` of the view sits in the original.
    fn origin(&self, at: usize) -> usize {
        let i = self.pieces.partition_point(|(v, _)| *v <= at) - 1;
        let (v, o) = self.pieces[i];
        o + at - v
    }

    /// Moves spans found in the view to the original text. The end goes by the
    /// last byte hidden, so what was cut after a value stays visible.
    fn to_original(&self, spans: &mut [Span]) {
        for s in spans {
            s.start = self.origin(s.start);
            s.end = self.origin(s.end - 1) + 1;
        }
    }
}

/// Without terminal colours and links, raw or written as an escape (`\u001b[33m`).
/// The `m` that ends a colour code joins on to the value after it, so no rule
/// that needs a word edge finds a coloured token.
fn without_colours(text: &str) -> Option<View> {
    static RE: OnceLock<Regex> = OnceLock::new();
    let re = RE.get_or_init(|| {
        const ESC: &str = r"(?:\x1b|\\u001[bB]|\\x1[bB]|\\033|\\e)";
        const BELL: &str = r"(?:\x07|\\u0007|\\x07|\\007|\\a)";
        // Colours; links and titles; character sets, which `tput sgr0` resets.
        Regex::new(&format!(
            r"{ESC}(?:\[[0-?]*[ -/]*[@-~]|\][^\x07\x1b\n]*?(?:{BELL}|{ESC}\\{{1,2}})|[ -/]+[0-~])"
        ))
        .unwrap()
    });
    View::without(text, re.find_iter(text).map(|m| (m.start(), m.end())))
}

/// Without what `git diff`, `grep` and `cat -n` put before each line, so a rule
/// for the start of a line finds `+DB_PASSWORD=…` and `.env:3:DB_PASSWORD=…`.
///
/// Where a grep prefix ends is a guess: `a-1-b.yml-3-password: x-42-y` holds
/// three. So there is a view with the shortest one cut and, when that differs,
/// one cut to the first `NAME=` or `name: ` after a `:` or a line number.
fn without_line_prefixes(text: &str) -> Vec<View> {
    static RE: OnceLock<[Regex; 2]> = OnceLock::new();
    static HUNK: OnceLock<Regex> = OnceLock::new();
    let [shortest, to_name] = RE.get_or_init(|| {
        [
            concat!(
                r"(?m)^(",
                r"[ +-]?[+-]",       // git diff, and a merge's two columns
                r"|[ ]*[0-9]+[\t→]", // cat -n
                // grep -n and its context lines, with a column.
                r"|[0-9]+[:-](?:[0-9]+[:-])?",
                r"|[^\n:=]+?[:-][0-9]+[:-](?:[0-9]+[:-])?",
                r"|[^\s:=]+:[^\n:=]+?:[0-9]+:(?:[0-9]+:)?", // git grep -n, in a revision
                // grep over several files. A revision's path has no leading slash,
                // so `postgres://app:` is not one.
                r"|[^\s:=]+:(?:\.|[^\s:=/][^\s:=]*[./])[^\s:=]*:",
                r"|[^\s:=]*[./][^\s:=]*:",
                r")",
            ),
            // The name holds no `3-`: in `27-dump.env-3-KEY=` that ends a file name.
            concat!(
                r"(?m)^([^\n=]*?(?::|[0-9]-))[ \t-]*(?:export[ \t]+)?",
                r#"["']?[A-Za-z_](?:[A-Za-z_.-]|[0-9]+[A-Za-z_.])*[0-9]*["']?[ \t]*(?:=|:[ \t])"#,
            ),
        ]
        .map(|re| Regex::new(re).unwrap())
    });
    let hunk = HUNK.get_or_init(|| Regex::new(r"(?m)^@@+ ").unwrap());
    // An unchanged line in a diff starts with a space, or in a merge's diff with
    // one per parent: `@@@ ` for two. Elsewhere those spaces are the text's own.
    let mut marks: Vec<(usize, usize)> = Vec::new();
    if let Some(first) = hunk.find(text) {
        let mut columns = first.len() - 2;
        let mut start = 0;
        for line in text.split_inclusive('\n') {
            if let Some(m) = hunk.find(line) {
                columns = m.len() - 2;
            }
            let signs = line.bytes().take(columns);
            let n = signs.take_while(|b| b" +-".contains(b)).count();
            if n > 0 {
                marks.push((start, start + n));
            }
            start += line.len();
        }
    }
    let cuts = |re: &Regex| {
        let mut cut: Vec<(usize, usize)> = re
            .captures_iter(text)
            .filter_map(|c| c.get(1))
            .map(|m| (m.start(), m.end()))
            .chain(marks.iter().copied())
            .collect();
        cut.sort_unstable();
        cut.dedup_by(|b, a| {
            let same = b.0 < a.1;
            a.1 = if same { a.1.max(b.1) } else { a.1 };
            same
        });
        cut
    };
    let (short, named) = (cuts(shortest), cuts(to_name));
    let named = (named != short).then_some(named);
    [Some(short), named]
        .into_iter()
        .flatten()
        .filter_map(|cut| View::without(text, cut.into_iter()))
        .collect()
}

/// Every part of the text to hide. The rules run on the text as it is, and
/// again without its colours and its line prefixes when it has any. The passes
/// only add to each other: nothing a rule finds in the text as it is gets lost.
pub fn scan(text: &str, loaded: &Loaded) -> Result<Vec<Span>, String> {
    let mut words: Vec<Word> = Vec::new();
    let mut remembered: HashSet<String> = HashSet::new();
    let mut spans = rule_hits(text, loaded, &mut words, &mut remembered);

    let plain = without_colours(text);
    if let Some(plain) = &plain {
        let mut found = rule_hits(&plain.text, loaded, &mut words, &mut remembered);
        plain.to_original(&mut found);
        spans.extend(found);
    }
    let coloured = plain.as_ref();
    for bare in without_line_prefixes(coloured.map_or(text, |p| &p.text)) {
        let mut found = rule_hits(&bare.text, loaded, &mut words, &mut remembered);
        bare.to_original(&mut found);
        if let Some(plain) = coloured {
            plain.to_original(&mut found);
        }
        spans.extend(found);
    }

    for list in &loaded.words {
        for w in &list.words {
            words.push(Word {
                text: w.clone(),
                label: list.label.clone(),
                pack: "words".into(),
                rule: list.name.clone(),
            });
        }
    }
    spans.extend(find_words(text, &words, &loaded.allow)?);
    if let Some(plain) = &plain {
        let mut found = find_words(&plain.text, &words, &loaded.allow)?;
        plain.to_original(&mut found);
        spans.extend(found);
    }
    label::clean_names(
        &mut spans,
        text,
        words.iter().map(|w| w.text.as_str()),
        &loaded.kinds,
    );
    Ok(merge(spans))
}

/// What each pack's rules find in `text`, adding the values to hide everywhere
/// to `words`.
fn rule_hits(
    text: &str,
    loaded: &Loaded,
    words: &mut Vec<Word>,
    remembered: &mut HashSet<String>,
) -> Vec<Span> {
    // Keywords are a cheap test that a pack or rule could match at all.
    let low = text.to_lowercase();
    // Formatting around a keyword must not exclude a regex that accepts it.
    // Build the whitespace-free text only when a spaced keyword needs it.
    let compact: OnceLock<String> = OnceLock::new();
    let has = |keys: &[String]| {
        keys.is_empty()
            || keys.iter().any(|k| {
                low.contains(k.as_str())
                    || k.chars().any(|c| c.is_ascii_whitespace())
                        && compact
                            .get_or_init(|| {
                                low.chars().filter(|c| !c.is_ascii_whitespace()).collect()
                            })
                            .contains(
                                &k.chars()
                                    .filter(|c| !c.is_ascii_whitespace())
                                    .collect::<String>(),
                            )
            })
    };
    // Built on first use, and only if a `within` or `withinKey` rule runs.
    let recs: OnceLock<Vec<Record>> = OnceLock::new();

    let mut spans = Vec::new();

    for pack in &loaded.packs {
        if !has(&pack.keywords) {
            continue;
        }
        for rule in &pack.rules {
            if !has(&rule.keywords) || !has(&rule.context) {
                continue;
            }
            let segments: Vec<(usize, &str)> = if rule.within.is_none() && rule.within_key.is_none()
            {
                vec![(0, text)]
            } else {
                recs.get_or_init(|| records(text))
                    .iter()
                    // `exceptMatch` also skips a whole record: the name that decides
                    // sits in a field beside the match, not in it.
                    .filter(|r| {
                        rule.within.as_ref().is_none_or(|w| w.is_match(&r.joined))
                            && rule.within_key.as_ref().is_none_or(|k| {
                                r.key.is_some_and(|key| key == "\\" || k.is_match(key))
                            })
                            && (rule.within.is_none()
                                || !rule
                                    .except_match
                                    .as_ref()
                                    .is_some_and(|x| x.is_match(&r.joined)))
                    })
                    .flat_map(|r| r.pieces.iter().copied())
                    .collect()
            };
            for (offset, seg) in segments {
                let mut pos = 0;
                while let Some(caps) = rule.re.captures_at(seg, pos) {
                    let search_start = pos;
                    let whole = caps.get(0).unwrap();
                    let end = caps.get(rule.group).map_or(whole.end(), |m| m.end());
                    // Look again from the end of the hidden part, not of the whole
                    // match: the boundary after one value may be the one before the next.
                    pos = if end > pos {
                        end
                    } else if whole.end() > pos {
                        whole.end()
                    } else {
                        match seg[pos..].chars().next() {
                            Some(c) => pos + c.len_utf8(),
                            None => break,
                        }
                    };
                    let Some(m) = caps.get(rule.group) else {
                        continue;
                    };
                    // A name the rule must leave alone: look again inside its value,
                    // which may hold a real secret further along the line.
                    if rule
                        .except_match
                        .as_ref()
                        .is_some_and(|x| x.is_match(whole.as_str()))
                    {
                        // Group zero, or a capture at the match's start, must
                        // not send the next search back to the same position.
                        if m.start() > search_start {
                            pos = m.start();
                        }
                        continue;
                    }
                    // Trailing whitespace is not part of a value: on a CRLF line
                    // the `\r` would otherwise stick to a remembered name.
                    let value = m.as_str().trim_end();
                    if value.is_empty()
                        || pack.allow.contains(&value.to_lowercase())
                        || loaded.allow.contains(&value.to_lowercase())
                        || rule.except.as_ref().is_some_and(|x| x.is_match(value))
                        || label::is_tag(value)
                        || rule
                            .check
                            .is_some_and(|c| !c.passes(value, &seg[..m.start()]))
                        || rule.entropy.is_some_and(|min| entropy(value) <= min)
                        || !rule.context.is_empty()
                            && !clue_near(text, offset + m.start(), &rule.context)
                    {
                        continue;
                    }
                    spans.push(Span {
                        start: offset + m.start(),
                        end: offset + m.start() + value.len(),
                        label: rule.label.clone(),
                        pack: pack.id.clone(),
                        rule: rule.id.clone(),
                        was: None,
                    });
                    let keep = match rule.remember {
                        Remember::No => false,
                        Remember::Distinctive => distinctive(value),
                        Remember::Any => chosen_name(value),
                    };
                    // Stored once, not once per match: email-dense input made
                    // one copy per address.
                    if keep && remembered.insert(value.to_string()) {
                        words.push(Word {
                            text: value.to_string(),
                            label: rule.label.clone(),
                            pack: pack.id.clone(),
                            rule: rule.id.clone(),
                        });
                    }
                }
            }
        }
    }

    spans
}

/// How far, in bytes, `clue_near` looks either side of a value. Without a
/// limit, every match on one long line of JSON rescans the whole line.
const CLUE_REACH: usize = 100;

/// Whether one of `words` (lower case) is a whole word on the line holding
/// byte `at` of `text`, or on the line before, within `CLUE_REACH` bytes.
fn clue_near(text: &str, at: usize, words: &[String]) -> bool {
    let lo = text.floor_char_boundary(at.saturating_sub(CLUE_REACH));
    let hi = text.floor_char_boundary(at + CLUE_REACH);
    let line = text[lo..at].rfind('\n').map_or(lo, |i| lo + i + 1);
    let from = text[lo..line.saturating_sub(1).max(lo)]
        .rfind('\n')
        .map_or(lo, |i| lo + i + 1);
    let to = text[at..hi].find('\n').map_or(hi, |i| at + i);
    let window = &text[from..to];
    // ASCII lower case keeps every byte offset where it was in `window`.
    let low = window.to_ascii_lowercase();
    words.iter().any(|w| {
        low.match_indices(w.as_str())
            .any(|(i, _)| word_edge(window, i) && word_edge(window, i + w.len()))
    })
}

/// Byte `i` of `s` is a word edge: not between two letters or digits, unless
/// it is a camelCase hump (`home|Phone`).
fn word_edge(s: &str, i: usize) -> bool {
    match (s[..i].chars().next_back(), s[i..].chars().next()) {
        (Some(b), Some(a)) if b.is_alphanumeric() && a.is_alphanumeric() => {
            b.is_lowercase() && a.is_uppercase()
        }
        _ => true,
    }
}

/// Every remembered value and listed word, as a whole word, in any case.
///
/// One Aho-Corasick pass finds every word at once, however many there are (a
/// regex of thousands of alternatives grew past its size limit and took 25 s on
/// 1 MB). Overlapping matches are all kept; `merge` then keeps the earliest and
/// longest, so `Fabrikam Holdings` wins over `Fabrikam`. Case is ignored for
/// ASCII letters only: `ÄBC` does not match `äbc`.
fn find_words(text: &str, words: &[Word], allow: &HashSet<String>) -> Result<Vec<Span>, String> {
    if words.is_empty() {
        return Ok(Vec::new());
    }
    let mut seen = HashSet::new();
    let words: Vec<&Word> = words
        .iter()
        .filter(|w| {
            !allow.contains(&w.text.to_lowercase()) && seen.insert(w.text.to_ascii_lowercase())
        })
        .collect();
    let ac = AhoCorasick::builder()
        .ascii_case_insensitive(true)
        .build(words.iter().map(|w| &w.text))
        .map_err(|e| format!("cannot build the word matcher: {e}"))?;
    // A word edge that is a letter or digit must not touch another letter or
    // digit, so `Contoso` is not found inside `Contosoville`. Anything else is an
    // edge: punctuation of any script (`Contoso’s`, `«Contoso»`) and `_`, so a
    // name inside `rg_contoso_prod` or `CONTOSO_API_KEY` is still found. Matches
    // are whole UTF-8 sequences, so slicing at them is on character boundaries.
    let mut out = Vec::new();
    for m in ac.find_overlapping_iter(text) {
        let w = &words[m.pattern().as_usize()];
        let (start, end) = (m.start(), m.end());
        let alnum = |c: Option<char>| c.is_some_and(char::is_alphanumeric);
        let (first, last) = (w.text.chars().next(), w.text.chars().next_back());
        if (alnum(first) && alnum(text[..start].chars().next_back()))
            || (alnum(last) && alnum(text[end..].chars().next()))
        {
            continue;
        }
        out.push(Span {
            start,
            end,
            label: w.label.clone(),
            pack: w.pack.clone(),
            rule: w.rule.clone(),
            was: None,
        });
    }
    Ok(out)
}

/// Sorted, and overlapping finds joined into one span covering every byte any
/// of them found: a later find that runs past an earlier one must not leave its
/// tail showing. The earliest (then longest) find gives the joined span its label.
fn merge(mut spans: Vec<Span>) -> Vec<Span> {
    spans.sort_by(|a, b| a.start.cmp(&b.start).then(b.end.cmp(&a.end)));
    let mut out: Vec<Span> = Vec::new();
    for s in spans {
        match out.last_mut() {
            Some(l) if s.start < l.end => l.end = l.end.max(s.end),
            _ => out.push(s),
        }
    }
    out
}

/// Makes placeholder tags: `[LABEL-` + the first 8 hex characters of
/// HMAC-SHA256(key, value) + `]`.
///
/// - With `REDACT_KEY` set, the same value gets the same tag in every run that
///   uses that key, so several `redact` calls in one session agree.
/// - Without it, the key is 32 random bytes made fresh for each run.
///
/// Either way a tag cannot be worked back to its value without the key: a plain
/// `sha256("Fabrikam")` could be, by hashing guesses. Two values that would share a tag
/// are told apart: the second is re-hashed with a counter until its tag is free.
pub struct Tagger {
    key: Vec<u8>,
    by_value: HashMap<String, String>,
    used: HashSet<String>,
}

impl Tagger {
    /// The shortest `REDACT_KEY` accepted: a short key can be guessed, and with it every tag.
    pub const MIN_KEY_LEN: usize = 16;

    pub fn new(key: Option<&str>) -> Result<Self, String> {
        let key = match key.filter(|k| !k.is_empty()) {
            Some(k) if k.len() < Self::MIN_KEY_LEN => {
                return Err(format!(
                    "REDACT_KEY is {} characters; use at least {} (e.g. export REDACT_KEY=$(openssl rand -hex 32))",
                    k.len(),
                    Self::MIN_KEY_LEN
                ));
            }
            Some(k) => k.as_bytes().to_vec(),
            None => {
                let mut k = vec![0u8; 32];
                getrandom::fill(&mut k)
                    .map_err(|e| format!("no secure random source for the tag key: {e}"))?;
                k
            }
        };
        Ok(Self {
            key,
            by_value: HashMap::new(),
            used: HashSet::new(),
        })
    }

    pub fn tag(&mut self, label: &str, value: &str) -> String {
        if let Some(t) = self.by_value.get(value) {
            return t.clone();
        }
        let mut n: u32 = 0;
        let tag = loop {
            let mut mac =
                Hmac::<Sha256>::new_from_slice(&self.key).expect("HMAC takes any key length");
            mac.update(value.as_bytes());
            if n > 0 {
                mac.update(&[0]);
                mac.update(&n.to_be_bytes());
            }
            let digest = mac.finalize().into_bytes();
            let hex: String = digest[..4].iter().map(|b| format!("{b:02x}")).collect();
            if self.used.insert(hex.clone()) {
                break format!("[{label}-{hex}]");
            }
            n += 1;
        };
        self.by_value.insert(value.to_string(), tag.clone());
        tag
    }
}

/// The text with each span swapped for its tag.
pub fn mask(text: &str, spans: &[Span], tagger: &mut Tagger) -> String {
    let mut out = String::with_capacity(text.len());
    let mut last = 0;
    for s in spans {
        out.push_str(&text[last..s.start]);
        out.push_str(&tagger.tag(&s.label, &text[s.start..s.end]));
        last = s.end;
    }
    out.push_str(&text[last..]);
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pack;

    #[test]
    fn a_key_gives_the_same_tag_every_run_and_no_key_does_not_link_runs() {
        let key = Some("0123456789abcdef0123");
        assert_eq!(
            Tagger::new(key).unwrap().tag("ORG", "fabrikam"),
            Tagger::new(key).unwrap().tag("ORG", "fabrikam")
        );
        assert_ne!(
            Tagger::new(key).unwrap().tag("ORG", "fabrikam"),
            Tagger::new(Some("another-key-0123456"))
                .unwrap()
                .tag("ORG", "fabrikam")
        );
        assert_ne!(
            Tagger::new(None).unwrap().tag("ORG", "fabrikam"),
            Tagger::new(None).unwrap().tag("ORG", "fabrikam")
        );
    }

    #[test]
    fn a_short_key_is_refused() {
        assert!(
            Tagger::new(Some("short"))
                .err()
                .unwrap()
                .contains("at least 16")
        );
        assert!(
            Tagger::new(Some("")).is_ok(),
            "an empty REDACT_KEY means no key"
        );
    }

    #[test]
    fn two_values_never_share_a_tag() {
        let mut t = Tagger::new(Some("0123456789abcdef0123")).unwrap();
        let first = t.tag("ORG", "fabrikam");
        let hex = first
            .trim_start_matches("[ORG-")
            .trim_end_matches(']')
            .to_string();
        // Pretend another value already holds the tag `fabrikam` would get.
        let mut clash = Tagger::new(Some("0123456789abcdef0123")).unwrap();
        clash.used.insert(hex.clone());
        let second = clash.tag("ORG", "fabrikam");
        assert_ne!(second, first, "a taken tag was handed out again");
        assert_eq!(clash.tag("ORG", "fabrikam"), second, "same value, same tag");
    }

    fn only(files: &[std::path::PathBuf]) -> Result<pack::Loaded, String> {
        pack::load(&pack::Options {
            files: files.to_vec(),
            builtin: false,
            user: false,
            config: None,
            env_files: vec![],
            command: None,
            cwd: None,
            host: None,
        })
    }

    /// The built-in packs' output, with each tag's random hex shown as `…`: a
    /// random tag such as `[ID-a17946f0]` must not read as a leaked `7946`.
    fn azure(text: &str) -> String {
        // Loaded once: compiling every rule takes most of a test's time.
        static LOADED: OnceLock<pack::Loaded> = OnceLock::new();
        let loaded = LOADED.get_or_init(|| {
            pack::load(&pack::Options {
                files: vec![],
                builtin: true,
                user: false,
                config: None,
                env_files: vec![],
                command: None,
                cwd: None,
                host: None,
            })
            .unwrap()
        });
        let out = mask(
            text,
            &scan(text, loaded).unwrap(),
            &mut Tagger::new(None).unwrap(),
        );
        blank_tags(&out)
    }

    fn blank_tags(out: &str) -> String {
        static RE: OnceLock<Regex> = OnceLock::new();
        RE.get_or_init(|| Regex::new(r"(\[[A-Z][A-Z0-9-]*)-[0-9a-f]{8}\]").unwrap())
            .replace_all(out, "$1-…]")
            .into_owned()
    }

    /// A fresh folder for one test's files.
    fn tmp(name: &str) -> std::path::PathBuf {
        let d = std::env::temp_dir().join(format!("redact-test-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    fn hides(text: &str, value: &str, label: &str) {
        let out = azure(text);
        assert!(!out.contains(value), "still shows {value}: {out}");
        assert!(
            out.contains(&format!("[{label}-")),
            "no [{label}-…] in: {out}"
        );
    }

    fn keeps(text: &str) {
        assert_eq!(azure(text), text);
    }

    const G: &str = "00000001-7b4d-4e8a-9c21-5d6e7f8a9b0c";

    #[test]
    fn ids_beside_their_names() {
        hides(&format!(r#"{{"tenantId": "{G}"}}"#), G, "ID");
        hides(&format!("/subscriptions/{G}/resourceGroups/rg"), G, "ID");
        hides(&format!(r#"{{"id": "{G}", "isDefault": true}}"#), G, "ID");
        hides(&format!("export AZURE_CLIENT_ID={G}"), G, "ID");
    }

    /// A fake key body, built at run time so no key-shaped string sits in the repo.
    fn body(n: usize) -> String {
        let abc = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789";
        (0..n)
            .map(|i| abc.as_bytes()[(i * 7 + 3) % abc.len()] as char)
            .collect()
    }

    #[test]
    fn git_log_and_config_hide_people() {
        let log = "commit abc123\nAuthor:     Jordan Quillfeather <jq@fabrikamq.example>\nAuthorDate: Mon Nov 10 2026\nCommit:     Morwenna Tregarthen <mt@fabrikamq.example>\n\n    Fix the build\n\n    Co-authored-by: Ellery Vandermolen <ev@fabrikamq.example>\n";
        let out = azure(log);
        for gone in ["Quillfeather", "Tregarthen", "Vandermolen", "@fabrikamq"] {
            assert!(!out.contains(gone), "still shows {gone}:\n{out}");
        }
        assert!(
            out.contains("Fix the build") && out.contains("commit abc123"),
            "{out}"
        );
        let cfg = "user.name=Jordan Quillfeather\nuser.email=jq@fabrikamq.example\ncore.editor=nvim\nremote.origin.url=git@github.com:o/r.git\n";
        let out = azure(cfg);
        assert!(
            !out.contains("Quillfeather") && !out.contains("jq@"),
            "{out}"
        );
        assert!(
            out.contains("core.editor=nvim") && out.contains("git@github.com"),
            "{out}"
        );
    }

    #[test]
    fn a_secret_after_a_colour_code_or_a_line_prefix() {
        const TOKEN: &str = "ghp_FAKEfakeFAKEfake0123456789abcdefGHIJ";
        const PASS: &str = "Zq8vFakePass42";
        for text in [
            format!("\x1b[33m{TOKEN}\x1b[0m"),
            format!("\x1b[38;5;208m{TOKEN}\x1b[m tail"),
            format!(r#"{{"log":"\u001b[33m{TOKEN}\u001b[0m"}}"#),
            format!("\x1b]8;;https://x.test\x07{TOKEN}\x1b]8;;\x07"),
            format!("\x1b]8;;https://x.test\x1b\\{TOKEN}\x1b]8;;\x1b\\"),
            format!(r"\u001b]8;;https://x.test\u0007{TOKEN}\u001b]8;;\u0007"),
            // What `tput sgr0` prints.
            format!("\x1b(B\x1b[m{TOKEN}\x1b(B\x1b[m"),
            format!(r"\u001b(B{TOKEN}"),
        ] {
            hides(&text, TOKEN, "SECRET");
        }
        for line in ["DB_PASSWORD=", "SMTP_PASS=", "SIGNING_KEY=", "password: "] {
            for prefix in [
                "+",
                "-",
                "++",
                " +",
                ".env:3:",
                ".env:",
                "3:",
                ".env-3-",
                "3-",
                "     3\t",
                "3→",
                "Makefile:3:",
                "HEAD:src/.env:",
                "backup-2026-10-app.env:3:",
                "2026-12-27-dump.env:3:",
                "2026-12-27-dump.env-3-",
                "/srv/app-1-2/.env:3:1:",
                "config/app.yml-3-",
                "my app/.env:3:",
                "HEAD~1:my app/.env:3:",
                ".env:3:1:",
                "3:1:",
                "\x1b[32m+\x1b[m\x1b[32m",
                "\x1b[35m.env\x1b[m\x1b[36m:\x1b[m",
            ] {
                let out = azure(&format!("{prefix}{line}{PASS}\nafter\n"));
                assert!(!out.contains(PASS), "{prefix}{line} still shows: {out}");
                assert!(out.starts_with(&format!("{prefix}{line}[")), "{out}");
                assert!(out.ends_with("\nafter\n"), "hid a later line: {out}");
            }
            if line.ends_with('=') {
                let out = azure(&format!(
                    "Makefile:{line}{PASS}\nmy app:export {line}{PASS}\nHEAD:my app:{line}{PASS}\n/srv/my app/.env:{line}{PASS}"
                ));
                assert!(!out.contains(PASS), "{line} after a bare name: {out}");
            }
            // A value that looks like the end of a prefix is still found.
            for prefix in ["config/app.yml-3-", ".env:3:", "HEAD:my app/.env:3:"] {
                let out = azure(&format!("{prefix}{line}Zq8v-42-{PASS}\n"));
                assert!(!out.contains(PASS), "{prefix}{line} still shows: {out}");
            }
            let diff = format!("@@ -1,2 +1,2 @@\n {line}{PASS}\n+MODE=new\n");
            assert!(!azure(&diff).contains(PASS), "diff context: {diff}");
            // A merge's diff has a column per parent, and one more `@` for each.
            for (hunk, columns) in [
                ("@@@ -1 -1 +1 @@@", ["  ", "+ ", " +"]),
                ("@@@@ -1 -1 -1 +1 @@@@", ["   ", "+++", "  +"]),
            ] {
                for column in columns {
                    let out = azure(&format!("{hunk}\n{column}{line}{PASS}\n"));
                    assert!(!out.contains(PASS), "merge diff: {out}");
                }
            }
        }
        // `grep` without `-n`, in a file whose name has a space or no dot.
        for line in [
            "DB_PASSWORD=",
            "DB_PASSWORD = ",
            "db-password=",
            "db.password=",
            "db_password: ",
            "  client-secret: ",
            "- password: ",
            "\"db-password\": ",
        ] {
            for prefix in [
                "Makefile:",
                "my file.env:",
                "my file.env:3:",
                "HEAD:config.toml:",
                "origin/main:config/app.yml:",
                "2026-12-27-dump.yml:",
                "HEAD:src-.yml-3-",
                "v1.2:src/2026a-app-3-",
            ] {
                let out = azure(&format!("{prefix}{line}{PASS}\n"));
                assert!(!out.contains(PASS), "{prefix}{line} still shows: {out}");
            }
        }
        hides(
            &format!("\x1b[34mpassword\x1b[0m: \x1b[33m{PASS}\x1b[0m"),
            PASS,
            "SECRET",
        );
        // Split by a colour, as `grep --color` marks part of a value.
        let split = azure("token: Zq8v\x1b[31mFake\x1b[mPass42");
        assert!(
            !split.contains("Zq8v") && !split.contains("Pass42"),
            "{split}"
        );
    }

    #[test]
    fn colours_and_line_prefixes_alone_change_nothing() {
        keeps("\x1b[32m+let total = 3;\x1b[m\n-é🙂 old\n src/main.rs:12:fn main() {\n");
        keeps("@@ -1 +1 @@\n MODE=old\n+MODE=new\n+NEXT_PAGE_TOKEN=cursor123456\n");
        keeps("2026-12-27T10:00:00 started\n10:32:01 ready\nC:\\tools\\bin\n");
        // Offsets are the original's, after characters of more than one byte.
        assert_eq!(
            azure("é🙂\n\x1b[1mé\x1b[m\n+SMTP_PASS=Zq8vFakePass42\n"),
            "é🙂\n\x1b[1mé\x1b[m\n+SMTP_PASS=[ENV-VALUE-…]\n"
        );
    }

    #[test]
    fn code_that_names_a_secret_stays_visible() {
        for line in [
            "const password = getPassword();",
            "const token = await getToken();",
            "const token = await client.auth.getToken(user);",
            "let api_key = std::env::var(KEY)?;",
            "def login(username: str, password: str) -> Token:",
            "def login(password: str = None):",
            "interface A { password: string; }",
            "  password: string",
            "  password?: string | null;",
            "  password: String,",
            "  pub token: Option<String>,",
            "  pub token: Option<Vec<u8>>,",
            "  pub password: Secret<String>,",
            "  password: Optional[str] = None",
            "  getToken: Promise<string>;",
            "  api_key: &str,",
            "  PASSWORD: ${{ secrets.DEMO_PASSWORD }}",
            "  GITHUB_TOKEN: ${{ secrets.GITHUB_TOKEN }}",
            "export API_KEY=\"${API_KEY:?missing}\"",
            "const apiKey = process.env.API_KEY;",
            "api_key = settings.API_KEY",
            "password = os.environ[\"DB_PASSWORD\"]",
            "password = os.environ.get(\"DB_PASSWORD\")",
            "password: this.password,",
            "token = request.headers.get(name)",
            "password = var.db_password",
            "PWD=/tmp/widgetkit",
            "OLDPWD=/tmp/widgetkit-prev",
            "PWD=/tmp/widgetkit\r\nMODE=new",
            "TOKENIZER_NAME=\"acme/widget-7b\"",
            "password: '${{ secrets.DEMO_PASSWORD }}'",
            "password: \"${{ secrets.DEMO_PASSWORD }}\"",
            "docker run -e DB_PASSWORD=${{ secrets.DEMO_PASSWORD }}",
            "{\"password\": getPassword()}",
            "TOKENIZER_MODE=sentencepiece",
            "MAX_OUTPUT_TOKENS=100000",
        ] {
            keeps(line);
        }
    }

    #[test]
    fn a_secret_that_looks_a_little_like_code_is_hidden() {
        const V: &str = "Zq8vFakeSecret42";
        for line in [
            format!("password=Zq8v(Fake){V}"),
            format!("PASSWORD=${{DB_PASS:-{V}}}"),
            format!("token: getToken {V}"),
            format!("password: string {V}"),
            format!("password: string) {V}"),
            format!("api_key = getKey({V}"),
            format!("password: ${{{{ {V} }}}}"),
            format!("PASSWORD: ${{{{ '{V}' }}}}"),
            format!("PWD={V}"),
            format!("DB_PWD=/{V}"),
            format!("pwd=/{V}"),
            format!("UID=sa;PWD=/{V};"),
            format!("Server=db;PWD=/{V}"),
            format!("PWD=/{V};Encrypt=true"),
            format!("Server=db; UID=sa; PWD=/{V}"),
            format!("conn: \"Server=db; UID=sa; PWD=/{V}\""),
            format!("{{PASSWORD:?{V}}}"),
            format!("password: Secret<{V}>"),
            format!("password: Option<Vec<{V}>>"),
            format!("password: Box[{V}]"),
            format!("TOKENIZER_API_KEY={V}"),
            format!("MAX_TOKENS_SECRET={V}"),
            format!("MAX_TOKENS={V}"),
            format!("PWD=/app DB_PASS={V} node server.js"),
            format!("PWD=/app curl -u dummy:{V} https://x.test"),
            format!("export OLDPWD=/srv/app curl -u dummy:{V} https://x.test"),
            format!("PWD=/srv/app,DB_PASS={V}"),
            format!("TOKENIZER_MODE=fast PGPASS={V} run"),
            format!("TOKENIZER_MODEL=https://bob:{V}@x.test/m"),
        ] {
            let out = azure(&line);
            assert!(!out.contains(V), "still shows: {out}");
        }
        for (line, value) in [
            ("password = correct.horse.battery", "horse"),
            ("password: hunter2hunter", "hunter"),
            ("password: stringent7", "stringent"),
            ("password: letmein(1)", "letmein"),
            ("password: letmein()", "letmein"),
            ("password: opensesame(please)", "opensesame"),
            ("DB_PASSWORD=getMeIn()", "getMeIn"),
            ("DB_PASSWORD=config.sesame", "sesame"),
            ("SMTP_PASS=self.sesame", "sesame"),
            ("password: \"getMeIn()\"", "getMeIn"),
            ("\"password\": \"config.sesame\"", "sesame"),
            (
                "conn: \"Server=db;Password=getMeIn();Encrypt=true\"",
                "getMeIn",
            ),
            (
                "conn: \"Server=db; Password = getMeIn(); Encrypt=true\"",
                "getMeIn",
            ),
            ("log: 'the password: getMeIn()'", "getMeIn"),
            ("db_password=getMeIn()", "getMeIn"),
            ("docker run -e DB_PASSWORD=config.sesame", "sesame"),
        ] {
            assert!(!azure(line).contains(value), "still shows: {line}");
        }
        // Too far along a line to tell whether a quote is open.
        let far = format!("\"{}é password: getMeIn()", "x ".repeat(3000));
        assert!(!azure(&far).contains("getMeIn"));
        keeps(&format!("{}\npassword: getMeIn()", "x ".repeat(3000)));
    }

    #[test]
    fn a_github_user_record() {
        let text = r#"{"login": "quillfeatherq", "id": 1, "html_url": "https://github.com/quillfeatherq", "repos_url": "https://api.github.com/users/quillfeatherq/repos", "name": "Jordan Quillfeather", "company": "Fabrikamq", "location": "Leeds", "email": "jq@fabrikamq.example", "public_repos": 12}"#;
        let out = azure(text);
        for gone in ["quillfeatherq", "Quillfeather", "Fabrikamq", "Leeds", "jq@"] {
            assert!(!out.contains(gone), "still shows {gone}:\n{out}");
        }
        assert!(
            out.contains("\"public_repos\": 12") && out.contains("api.github.com/users/"),
            "{out}"
        );
    }

    #[test]
    fn second_audit_gaps() {
        // A GitHub user record whose URLs hold braces, so `name` sits in a later record part.
        let gh = r#"{"login":"quillfeatherq","html_url":"https://github.com/quillfeatherq","following_url":"https://api.github.com/users/quillfeatherq/following{/other_user}","type":"User","user_view_type":"public","site_admin":false,"name":"Jordan Quillfeather","company":null,"public_repos":24}"#;
        let out = azure(gh);
        assert!(
            !out.contains("Quillfeather") && !out.contains("quillfeatherq"),
            "{out}"
        );
        // A variable with no isSecret field.
        let vg = r#"{"variables": {"GoogleAnalytics": {"value": "G-ABC123XYZ9"}, "webapp_pipeline_yaml_path": {"isSecret": false, "value": "pipelines\\bluefinq\\web.yml"}}}"#;
        let out = azure(vg);
        assert!(
            !out.contains("G-ABC123XYZ9") && !out.contains("bluefinq"),
            "{out}"
        );
        // directoryAlias, and an SSH clone URL on its own.
        let out = azure(r#"{"user": {"directoryAlias": "jquillq", "principalName": "x"}}"#);
        assert!(!out.contains("jquillq"), "{out}");
        let out = azure(r#"{"sshUrl": "git@ssh.dev.azure.com:v3/fabrikamq/Bluefinq/app"}"#);
        assert!(
            !out.contains("fabrikamq")
                && !out.contains("Bluefinq")
                && out.contains("git@ssh.dev.azure.com:v3/"),
            "{out}"
        );
    }

    #[test]
    fn pipeline_variable_group_values() {
        let text = r#"[{"id": 7, "name": "app-settings", "type": "Vsts", "variables": {
  "sit-app-client-id": {"isReadOnly": false, "isSecret": false, "value": "0000000c-7b4d-4e8a-9c21-5d6e7f8a9b0c"},
  "api-host": {"isSecret": false, "value": "bluefin-api.internal.fabrikamq.example"},
  "db-password": {"isSecret": true, "value": null}
}}]"#;
        let out = azure(text);
        assert!(
            !out.contains("0000000c-7b4d") && !out.contains("bluefin-api"),
            "{out}"
        );
        assert!(
            out.contains("\"sit-app-client-id\"")
                && out.contains("\"app-settings\"")
                && out.contains("null"),
            "{out}"
        );
    }

    #[test]
    fn azure_devops_userinfo_and_mail_address() {
        let repo = r#"{"name": "app", "remoteUrl": "https://fabrikamq@dev.azure.com/fabrikamq/Bluefinq/_git/app"}"#;
        let out = azure(repo);
        assert!(
            !out.contains("fabrikamq") && !out.contains("Bluefinq"),
            "{out}"
        );
        let user = r#"{"principalName": "jq@fabrikamq.example", "mailAddress": "jordan.q@fabrikamq.example", "displayName": "Jordan Quillfeather"}"#;
        let out = azure(user);
        assert!(
            !out.contains("jordan.q@") && !out.contains("Quillfeather"),
            "{out}"
        );
    }

    #[test]
    fn credentials_by_shape() {
        let jwt = format!(
            "ey{}.ey{}.{}",
            "J".to_owned() + &body(30),
            "J".to_owned() + &body(60),
            body(40)
        );
        let gh = format!("gh{}_{}", "p", body(36));
        let ant = format!("sk-{}-{}", "ant", body(40));
        let aws = format!("AK{}{}", "IA", body(16).to_uppercase());
        let pem = format!(
            "-----BEGIN {} KEY-----\n{}\n-----END {} KEY-----",
            "PRIVATE",
            body(64),
            "PRIVATE"
        );
        for (text, value) in [
            (
                format!(r#"{{"accessToken": "{jwt}", "tokenType": "Bearer"}}"#),
                jwt.clone(),
            ),
            (format!("Authorization: Bearer {}", body(40)), body(40)),
            (
                format!("git clone https://x:{gh}@github.com/o/r"),
                gh.clone(),
            ),
            (format!("key is {ant} ok"), ant.clone()),
            (format!("aws id {aws} here"), aws.clone()),
            (pem.clone(), body(64)),
            (
                format!("DefaultEndpointsProtocol=https;AccountKey={}==;", body(86)),
                body(86),
            ),
            (
                "postgres://app:hunter2pass@db.example.com/x".into(),
                "hunter2pass".into(),
            ),
        ] {
            let out = azure(&text);
            assert!(!out.contains(&value), "still shows a secret:\n{out}");
        }
        // `Bearer` and `true` are settings, not secrets.
        let out = azure(&format!(
            r#"{{"accessToken": "{jwt}", "tokenType": "Bearer"}}"#
        ));
        assert!(out.contains("\"Bearer\""), "{out}");
    }

    #[test]
    fn vendor_keys_by_shape() {
        // Real lengths, split so no key-shaped string sits in the repo.
        for (key, label) in [
            (format!("{}_test_{}", "sk", body(24)), "SECRET"),
            (format!("{}_live_{}", "rk", body(24)), "SECRET"),
            (format!("{}_test_{}", "rk", body(24)), "SECRET"),
            (format!("wh{}_{}", "sec", body(32)), "SECRET"),
            (format!("gs{}_{}", "k", body(52)), "SECRET"),
            (format!("xa{}-{}", "i", body(80)), "SECRET"),
            (format!("gl{}-{}", "pat", body(20)), "SECRET"),
            (format!("gl{}-{}.01a2b3c4d", "pat", body(27)), "SECRET"),
            (format!("GOC{}-{}", "SPX", body(28)), "SECRET"),
            (format!("1//0{}", body(100)), "SECRET"),
        ] {
            let text = format!("here it is: {key} ok");
            hides(&text, &key[key.len() - 12..], label);
            assert!(azure(&text).ends_with(" ok"), "{}", azure(&text));
        }
        // A Stripe publishable key is public, and these only share a prefix.
        keeps(&format!("stripe.js gets {}_live_{} ok", "pk", body(24)));
        keeps(&format!("stripe.js gets {}_test_{} ok", "pk", body(24)));
        keeps("n = 1//batch_size_per_device_for_training_run");
        keeps("pip install xai-grok-sdk-python-integration-helpers");
        keeps("gsk_client_settings and glpat-docs");
    }

    #[test]
    fn entra_client_secret_has_four_characters_before_q_tilde() {
        // Three characters, a digit, `Q~`, then 31 to 34: 40 characters at most.
        let key = format!("abc8{}{}", "Q~", body(34));
        let tail = &key[key.len() - 12..];
        hides(&key, tail, "SECRET");
        let text = format!("here it is: {key} ok");
        hides(&text, tail, "SECRET");
        let out = azure(&text);
        assert!(
            out.starts_with("here it is: ") && out.ends_with(" ok"),
            "{out}"
        );
        hides(&format!("\"{key}\""), tail, "SECRET");
        // The generic assignment rule may win here; either placeholder hides it, start to end.
        let out = azure(&format!("SECRET={key}"));
        assert!(!out.contains("Q~") && !out.contains(tail), "{out}");
        let short = format!("abc8{}{}", "Q~", body(31));
        hides(&short, &short[short.len() - 12..], "SECRET");
    }

    /// What one built-in rule, `pack:rule`, hides in `text` when it runs alone.
    fn found_by(id: &str, text: &str) -> Vec<String> {
        let (pack_id, rule_id) = id.split_once(':').unwrap();
        let mut loaded = pack::load(&pack::Options {
            files: vec![],
            builtin: true,
            user: false,
            config: None,
            env_files: vec![],
            command: None,
            cwd: None,
            host: None,
        })
        .unwrap();
        // `pii` is off by default; its rules are tested here too.
        loaded.packs.append(&mut loaded.off);
        loaded.packs.retain(|p| p.id == pack_id);
        for p in &mut loaded.packs {
            p.rules.retain(|r| r.id == rule_id);
        }
        let n: usize = loaded.packs.iter().map(|p| p.rules.len()).sum();
        assert_eq!(n, 1, "no rule {id}");
        scan(text, &loaded)
            .unwrap()
            .iter()
            .map(|s| text[s.start..s.end].to_string())
            .collect()
    }

    #[test]
    fn entra_client_secret_after_a_delimiter() {
        let rest = format!("8{}{}", "Q~", body(34));
        for first in [".bc", "~bc", "-bc", "abc"] {
            let key = format!("{first}{rest}");
            for text in [
                key.clone(),
                format!("x={key}"),
                format!("\"{key}\""),
                format!("line\\n{key}"),
            ] {
                assert_eq!(
                    found_by("credentials:entra-client-secret", &text),
                    [key.as_str()],
                    "{text}"
                );
            }
        }
        // End to end: each under its own placeholder, the `\n` still shown.
        assert_eq!(azure(&format!("x=.bc{rest}")), "x=[SECRET-…]");
        assert_eq!(azure(&format!("line\\nabc{rest}")), "line\\n[SECRET-…]");
        let gh = format!("gh{}_{}", "p", body(36));
        assert_eq!(azure(&format!("log\\n{gh}")), "log\\n[SECRET-…]");
    }

    #[test]
    fn ado_url_segments_stop_at_a_json_escape() {
        // The hook also scans a result as JSON, where a URL is followed by
        // `\n` or `\"`: a segment that took the `\` could not be decoded.
        for end in ["\\n", "\\\"", "\\\\"] {
            for (id, url, value) in [
                (
                    "azure:ado-repo-url",
                    "https://dev.azure.com/fabrikamqa/Ops/_git/widget-api",
                    "widget-api",
                ),
                (
                    "azure:ado-project-url",
                    "https://dev.azure.com/fabrikamqa/Ops",
                    "Ops",
                ),
                (
                    "azure:ado-project-visualstudio",
                    "https://fabrikamqa.visualstudio.com/Ops",
                    "Ops",
                ),
                (
                    "azure:ado-org-ssh",
                    "git@ssh.dev.azure.com:v3/fabrikamqa",
                    "",
                ),
                (
                    "azure:ado-project-ssh",
                    "git@ssh.dev.azure.com:v3/fabrikamqa/Ops",
                    "",
                ),
            ] {
                // The ssh rules end at a `/`: one past the escape is not theirs.
                let text = format!("{{\"stdout\":\"{url}{end}x/y\"}}");
                let want: Vec<&str> = if value.is_empty() {
                    vec![]
                } else {
                    vec![value]
                };
                assert_eq!(found_by(id, &text), want, "{id} {text}");
            }
        }
    }

    #[test]
    fn shape_rules_start_after_an_escaped_newline_not_inside_a_word() {
        // (rule, value, the part it hides: empty for all of it). Keys are split
        // so no key-shaped string sits in the repo; the IBAN is the textbook example.
        let jwt = format!(
            "ey{}.ey{}.{}",
            "J".to_owned() + &body(12),
            "J".to_owned() + &body(12),
            body(20)
        );
        let cases: Vec<(&str, String, String)> = vec![
            ("credentials:jwt", jwt.clone(), jwt),
            (
                "credentials:github-token",
                format!("gh{}_{}", "p", body(36)),
                String::new(),
            ),
            (
                "credentials:ai-key",
                format!("sk-{}-{}", "ant", body(30)),
                String::new(),
            ),
            (
                "credentials:aws-key",
                format!("AK{}", "IA2345ABCDEFGHJKLM"),
                String::new(),
            ),
            (
                "credentials:vendor-key",
                format!("xo{}-{}", "xb", body(24)),
                String::new(),
            ),
            (
                "credentials:gitlab-token",
                format!("gl{}-{}", "pat", body(20)),
                String::new(),
            ),
            (
                "credentials:google-oauth-secret",
                format!("GOC{}-{}", "SPX", body(28)),
                String::new(),
            ),
            (
                "credentials:google-refresh-token",
                format!("1//0{}", body(40)),
                String::new(),
            ),
            (
                "credentials:entra-client-secret",
                format!("abc8{}{}", "Q~", body(34)),
                String::new(),
            ),
            (
                "credentials:url-password",
                "https://app:hunter2pass@db.example.com".into(),
                "hunter2pass".into(),
            ),
            (
                "gcp:access-token",
                format!("ya29.{}", body(30)),
                String::new(),
            ),
            (
                "gcp:project-path",
                "projects/bluefinq-prod-45/x".into(),
                "bluefinq-prod-45".into(),
            ),
            ("pii:iban", "GB82WEST12345698765432".into(), String::new()),
            ("pii:uk-nino", "AB123456C".into(), String::new()),
        ];
        for (rule, value, hidden) in cases {
            let hidden = if hidden.is_empty() {
                value.clone()
            } else {
                hidden
            };
            // `uk-nino` runs only beside a clue word.
            let clue = if rule == "pii:uk-nino" {
                "NI number "
            } else {
                ""
            };
            let text = format!("{clue}log\\n{value}");
            assert_eq!(found_by(rule, &text), [hidden.as_str()], "{text}");
            let out = text.replace(&hidden, "");
            assert!(out.starts_with(&format!("{clue}log\\n")), "{rule}: {out}");
            // A letter or `_` before it makes it part of a longer word, except
            // that `xhttps://` is a scheme too, so its password is still one.
            let befores: &[&str] = if rule == "credentials:url-password" {
                &["_"]
            } else {
                &["x", "_"]
            };
            for before in befores {
                let text = format!("{clue}{before}{value}");
                assert!(found_by(rule, &text).is_empty(), "{text}");
            }
        }
    }

    #[test]
    fn entra_client_secret_hides_a_longer_token_whole() {
        let key = format!("abc8{}{}", "Q~", body(34));
        let rule = "credentials:entra-client-secret";
        // Never `[SECRET-…]XYZW`: the token is hidden to its end.
        for tail in ["XYZW", ".XYZW", "_x", "...", "--"] {
            let text = format!("{key}{tail}");
            assert_eq!(found_by(rule, &text), [text.as_str()], "{text}");
        }
        for text in [
            format!("\"{key}\""),
            format!("{key}\\n"),
            format!("{key} ok"),
        ] {
            assert_eq!(found_by(rule, &text), [key.as_str()], "{text}");
        }
        // Hidden before this rule had delimiters, so still hidden.
        let text = format!("foo{}", &key[..]).replacen("abc", ".bc", 1);
        assert_eq!(found_by(rule, &text), [&text[3..]], "{text}");
        for before in ["x", "_"] {
            let text = format!("{before}{key}");
            assert!(found_by(rule, &text).is_empty(), "{text}");
        }
    }

    #[test]
    fn not_a_name_tells_camel_case_from_random() {
        let c = pack::Check::NotAName;
        for name in [
            "cacheCreationEphemeral5mInputTokens",
            "convertUtf8ToUtf16StringBuffer",
            "ISO8601DateTimeFormatterImpl",
            "k8sClusterAutoscalerV2Beta1",
        ] {
            assert!(!c.passes(name, ""), "{name} read as random");
        }
        for key in [
            "u8jzPde0IgxLd6GncfBAepfJBd0Kh8oO",
            "OL8dKLzdocJ2isAjIhKtJ0RlgLKOmxgJ",
            "50Nzegy93wBT823M2ggyoSLd",
        ] {
            assert!(c.passes(key, ""), "{key} read as a name");
        }
    }

    #[test]
    fn entropy_counts_bits_per_character() {
        assert_eq!(pack::entropy("aaaa"), 0.0);
        assert_eq!(pack::entropy("abcd"), 2.0);
        assert_eq!(pack::entropy("aabb"), 1.0);
    }

    /// `text` masked under a config that imports a small pack (a SECRET rule
    /// and a PERSON rule) and a `customers.txt` word list, then adds `labels`.
    fn relabelled(labels: &str, command: Option<&str>, text: &str) -> Result<String, String> {
        static N: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        let d = tmp(&format!(
            "labels-{}",
            N.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        ));
        std::fs::write(d.join("p.toml"), "schema_version = 1\nid = \"p\"\n[[rules]]\nid = \"acme-key\"\nregex = '(zqxkey[0-9]+)'\nsecretGroup = 1\nlabel = \"SECRET\"\n[[rules]]\nid = \"owner\"\nregex = 'owner=(\\w+)'\nsecretGroup = 1\nlabel = \"PERSON\"\n").unwrap();
        std::fs::write(d.join("customers.txt"), "Northwind Traders\n").unwrap();
        std::fs::write(
            d.join("config.toml"),
            format!("import = [\"p.toml\", \"customers.txt\"]\n{labels}"),
        )
        .unwrap();
        let loaded = pack::load(&pack::Options {
            files: vec![d.join("config.toml")],
            builtin: false,
            user: false,
            config: None,
            env_files: vec![],
            command: command.map(String::from),
            cwd: None,
            host: None,
        });
        std::fs::remove_dir_all(&d).unwrap();
        let loaded = loaded?;
        let out = mask(text, &scan(text, &loaded)?, &mut Tagger::new(None)?);
        Ok(blank_tags(&out))
    }

    const LABEL_TEXT: &str = "key zqxkey1 owner=quillq ship to Northwind Traders";

    #[test]
    fn labels_default_to_kinds() {
        assert_eq!(
            relabelled("", None, LABEL_TEXT).unwrap(),
            "key [SECRET-…] owner=[PERSON-…] ship to [WORDLIST-…]"
        );
    }

    #[test]
    fn labels_style_generic_hides_everything_as_hidden() {
        assert_eq!(
            relabelled("[labels]\nstyle = \"generic\"\n", None, LABEL_TEXT).unwrap(),
            "key [HIDDEN-…] owner=[HIDDEN-…] ship to [HIDDEN-…]"
        );
    }

    #[test]
    fn labels_style_rule_names_the_rule_or_list() {
        assert_eq!(
            relabelled("[labels]\nstyle = \"rule\"\n", None, LABEL_TEXT).unwrap(),
            "key [ACME-KEY-…] owner=[OWNER-…] ship to [CUSTOMERS-…]"
        );
    }

    #[test]
    fn labels_rename_a_kind_and_name_one_rule_or_list() {
        let cfg = "[labels]\nSECRET = \"credential\"\n[labels.p]\nowner = \"ACCOUNT-OWNER\"\n[labels.words]\ncustomers = \"CUSTOMER\"\n";
        assert_eq!(
            relabelled(cfg, None, LABEL_TEXT).unwrap(),
            "key [CREDENTIAL-…] owner=[ACCOUNT-OWNER-…] ship to [CUSTOMER-…]"
        );
        // A rename applies to what the style gives, so it can rename HIDDEN too.
        let cfg = "[labels]\nstyle = \"generic\"\nHIDDEN = \"REDACTED\"\np.acme-key = \"KEY\"\n";
        assert_eq!(
            relabelled(cfg, None, LABEL_TEXT).unwrap(),
            "key [KEY-…] owner=[REDACTED-…] ship to [REDACTED-…]"
        );
    }

    #[test]
    fn labels_in_an_override_apply_only_when_it_matches() {
        let cfg = "[[override]]\ncommand = \"gh *\"\n[override.labels]\nstyle = \"generic\"\n";
        assert_eq!(
            relabelled(cfg, Some("gh pr view"), LABEL_TEXT).unwrap(),
            "key [HIDDEN-…] owner=[HIDDEN-…] ship to [HIDDEN-…]"
        );
        assert_eq!(
            relabelled(cfg, Some("git log"), LABEL_TEXT).unwrap(),
            "key [SECRET-…] owner=[PERSON-…] ship to [WORDLIST-…]"
        );
    }

    #[test]
    fn explain_keeps_the_old_label_when_a_name_holds_a_hidden_value() {
        let d = tmp("explain-was");
        std::fs::write(d.join("p.toml"), "schema_version = 1\nid = \"p\"\n[[rules]]\nid = \"zuvio-key\"\nlabel = \"ID\"\nregex = '(zqxkey[0-9]+)'\nsecretGroup = 1\n[[rules]]\nid = \"tag\"\nlabel = \"ZUVIO\"\nregex = '(zqxtag[0-9]+)'\nsecretGroup = 1\n").unwrap();
        std::fs::write(d.join("names.txt"), "Zuvio\n").unwrap();
        std::fs::write(
            d.join("config.toml"),
            "import = [\"p.toml\", \"names.txt\"]\n[labels]\nstyle = \"generic\"\n",
        )
        .unwrap();
        let loaded = only(&[d.join("config.toml")]);
        std::fs::remove_dir_all(&d).unwrap();
        let loaded = loaded.unwrap();
        let spans = scan("key zqxkey1 tag zqxtag2 from Zuvio", &loaded).unwrap();
        let seen: Vec<_> = spans
            .iter()
            .map(|s| (s.rule.as_str(), s.was.as_deref()))
            .collect();
        // The rule id holds a listed word, so it reads VALUE, but its old label
        // still shows; an old label that holds the word reads VALUE too.
        assert_eq!(
            seen,
            [
                ("VALUE", Some("ID")),
                ("tag", Some("VALUE")),
                ("NAMES", Some("WORDLIST"))
            ]
        );
    }

    #[test]
    fn labels_style_rule_folds_odd_names_into_the_placeholder_shape() {
        let d = tmp("labels-fold");
        std::fs::write(d.join("p.toml"), "schema_version = 1\nid = \"p\"\n[[rules]]\nid = \"v1.2_key\"\nregex = '(zqxkey[0-9]+)'\nsecretGroup = 1\n").unwrap();
        std::fs::write(d.join("123-customers.txt"), "Northwind Traders\n").unwrap();
        std::fs::write(
            d.join("config.toml"),
            "import = [\"p.toml\", \"123-customers.txt\"]\n[labels]\nstyle = \"rule\"\n",
        )
        .unwrap();
        let loaded = only(&[d.join("config.toml")]);
        std::fs::remove_dir_all(&d).unwrap();
        let loaded = loaded.unwrap();
        let text = "key zqxkey1 ship to Northwind Traders";
        let out = mask(
            text,
            &scan(text, &loaded).unwrap(),
            &mut Tagger::new(None).unwrap(),
        );
        assert_eq!(blank_tags(&out), "key [V1-2-KEY-…] ship to [CUSTOMERS-…]");
        // --explain says what each label was before [labels] changed it.
        assert_eq!(
            loaded.kinds.get("p:v1.2_key").map(String::as_str),
            Some("SECRET")
        );
        assert_eq!(
            loaded.kinds.get("words:123-CUSTOMERS").map(String::as_str),
            Some("WORDLIST")
        );
    }

    #[test]
    fn bad_labels_settings_are_errors() {
        for (cfg, says) in [
            ("[labels]\nstyle = \"fancy\"\n", "style"),
            ("[labels]\nSECRET = \"1KEY\"\n", "1KEY"),
            ("[labels]\nSECRET = \"LITERAL\"\n", "LITERAL"),
            ("[labels]\nSECRET = \"a b\"\n", "a b"),
            ("[labels]\nSECRET = \"A__B\"\n", "A__B"),
            ("[labels]\nSECRET = \"A-_B\"\n", "A-_B"),
            ("[labels]\nSECRET = \"KEY-\"\n", "KEY-"),
            ("[labels.p]\nno-such-rule = \"X\"\n", "p.no-such-rule"),
            ("[labels]\n\"p:owner\" = \"X\"\n", "[labels.p] owner"),
            ("[labels]\nSECRETS = \"X\"\n", "SECRETS"),
        ] {
            let err = relabelled(cfg, None, LABEL_TEXT).unwrap_err();
            assert!(
                err.contains("[labels]") && err.contains(says),
                "{cfg}: {err}"
            );
        }
        // A word list or variable that is not loaded here is not an error: an
        // unset variable is not one either.
        assert!(relabelled("[labels.words]\nACME_ORG = \"ORG\"\n", None, LABEL_TEXT).is_ok());
    }

    #[test]
    fn a_pack_cannot_be_named_words() {
        let d = tmp("words-pack");
        std::fs::write(d.join("p.toml"), "schema_version = 1\nid = \"Words\"\n[[rules]]\nid = \"k\"\nregex = '(zqxkey[0-9]+)'\nsecretGroup = 1\n").unwrap();
        std::fs::write(d.join("config.toml"), "import = [\"p.toml\"]\n").unwrap();
        let err = only(&[d.join("config.toml")]).err().unwrap();
        std::fs::remove_dir_all(&d).unwrap();
        assert!(err.contains("\"words\" is taken"), "{err}");
    }

    #[test]
    fn a_pack_label_that_does_not_fit_a_placeholder_is_an_error() {
        for bad in ["my.label", "LITERAL", "1KEY"] {
            let d = tmp("bad-label");
            std::fs::write(d.join("p.toml"), format!("schema_version = 1\nid = \"p\"\n[[rules]]\nid = \"k\"\nlabel = \"{bad}\"\nregex = '(zqxkey[0-9]+)'\nsecretGroup = 1\n")).unwrap();
            std::fs::write(d.join("config.toml"), "import = [\"p.toml\"]\n").unwrap();
            let err = only(&[d.join("config.toml")]).err().unwrap();
            std::fs::remove_dir_all(&d).unwrap();
            assert!(
                err.contains("rule k label") && err.contains(bad),
                "{bad}: {err}"
            );
        }
    }

    #[test]
    fn a_rule_without_a_label_hides_as_secret_not_its_id() {
        let d = tmp("nolabel");
        let path = d.join("p.toml");
        std::fs::write(&path, "schema_version = 1\nid = \"p\"\n[[rules]]\nid = \"acme-api-key\"\nregex = '(zqxkey[0-9]+)'\nsecretGroup = 1\n").unwrap();
        let loaded = only(std::slice::from_ref(&path)).unwrap();
        let text = "key zqxkey123";
        let out = mask(
            text,
            &scan(text, &loaded).unwrap(),
            &mut Tagger::new(None).unwrap(),
        );
        std::fs::remove_dir_all(&d).unwrap();
        assert!(out.starts_with("key [SECRET-"), "{out}");
    }

    #[test]
    fn a_rule_hides_only_values_above_its_entropy() {
        let d = tmp("entropy");
        let path = d.join("e.toml");
        // aabbccdd is exactly 2 bits a character: like gitleaks, equal is not enough.
        std::fs::write(&path, "schema_version = 1\nid = \"e\"\n[[rules]]\nid = \"r\"\nregex = '\\b([a-z]{8})\\b'\nsecretGroup = 1\nentropy = 2.0\n").unwrap();
        let loaded = only(std::slice::from_ref(&path)).unwrap();
        let text = "aaaaaaaa aabbccdd abcdefgh";
        let out = mask(
            text,
            &scan(text, &loaded).unwrap(),
            &mut Tagger::new(None).unwrap(),
        );
        assert!(out.starts_with("aaaaaaaa aabbccdd ["), "{out}");
        assert!(!out.contains("abcdefgh"), "{out}");

        std::fs::write(
            &path,
            "schema_version = 1\nid = \"e\"\n[[rules]]\nid = \"r\"\nregex = 'a'\nentropy = -1.0\n",
        )
        .unwrap();
        let err = only(std::slice::from_ref(&path)).err().unwrap();
        assert!(err.contains("e.toml") && err.contains("entropy"), "{err}");
    }

    #[test]
    fn random_tokens_with_no_prefix() {
        let (a, b) = (
            "u8jzPde0IgxLd6GncfBAepfJBd0Kh8oO",
            "OL8dKLzdocJ2isAjIhKtJ0RlgLKOmxgJ",
        );
        for text in [
            format!("token {a} ok"),
            format!("{}\n", &b[..24]),
            format!(r#"{{"k":"{a}"}}"#),
        ] {
            let out = azure(&text);
            assert!(!out.contains(&a[..24]) && !out.contains(&b[..24]), "{out}");
        }
        // Two tokens one space apart are both hidden.
        let out = azure(&format!("{a} {b}"));
        assert_eq!(out.matches("[SECRET-").count(), 2, "{out}");

        let sha = "3f2a9c1e0b7d4f6a8e5c2b1d9f0a7e6c4b3d2a1f";
        let wrapped = format!(
            "-----BEGIN CERTIFICATE-----\n{}\n{}\n{}\n-----END CERTIFICATE-----",
            body(64),
            body(64),
            body(40)
        );
        for text in [
            format!("commit {sha} and {}", sha.to_uppercase()),
            format!("request {G} done"),
            "fn playerEventBatchV1Schema() and handleUser2FactorAuthentication".into(),
            // Claude Code usage fields, in every transcript.
            r#"{"cacheCreationEphemeral5mInputTokens":0,"cacheCreationEphemeral1hInputTokens":9}"#
                .into(),
            "convertUtf8ToUtf16StringBuffer(getHTTPServer2ConfigForTests)".into(),
            "Aa1Aa1Aa1Aa1Aa1Aa1Aa1Aa1 repeats".into(),
            format!("path /srv/{}/x and a_{}_b", body(30), body(30)),
            format!(
                "img data:image/png;base64,{}+{}/{}==",
                body(30),
                body(30),
                body(30)
            ),
            // A JSON `\n` escape is never taken into a token; nor is a cert in JSON or YAML.
            format!(r#"{{"c":"line\n{a}"}}"#),
            format!(r#"{{"pem":"{}"}}"#, wrapped.replace('\n', r"\n")),
            format!("ca.crt: |\n    {}", wrapped.replace('\n', "\n    ")),
            wrapped,
        ] {
            keeps(&text);
        }
    }

    // Regressions from the independent review of 2026-11-14.

    #[test]
    fn overlapping_finds_hide_every_byte_either_found() {
        // named-secret stops at the comma; url-password covers the whole password.
        let text = r#"{"connection_string": "postgres://app:alpha1,bravo2zz@db-host:5432/x"}"#;
        let out = azure(text);
        assert!(
            !out.contains("alpha1") && !out.contains("bravo2zz"),
            "{out}"
        );
    }

    #[test]
    fn a_multiword_quoted_secret_is_hidden_whole() {
        for text in [
            r#"{"password": "correct horse battery staple"}"#,
            "password: 'correct horse battery staple'",
            "db:\n  password: correct horse battery staple\n  host: db-host\n",
            "PASSWORD=correct horse battery staple",
        ] {
            let out = azure(text);
            for w in ["correct", "horse", "battery", "staple"] {
                assert!(!out.contains(w), "still shows {w}: {out}");
            }
        }
        // The line after keeps its own content.
        let out = azure("password: correct horse battery\nhost: db-host\n");
        assert!(out.contains("host: db-host"), "{out}");
    }

    #[test]
    fn quoted_secret_flags_hide_the_whole_argument() {
        for flag in ["--password", "--token", "--secret-key"] {
            for value in [
                r#""firstword secondword""#,
                "'firstword secondword'",
                r#""a secondword""#,
            ] {
                for separator in [" ", "="] {
                    let out = azure(&format!(
                        "tool {flag}{separator}{value} --host example.test"
                    ));
                    assert!(
                        !out.contains("firstword") && !out.contains("secondword"),
                        "{out}"
                    );
                    assert!(out.contains("--host example.test"), "{out}");
                }
            }
        }
    }

    #[test]
    fn kubernetes_secrets_allow_json_whitespace_and_quoted_yaml_kind() {
        for text in [
            r#"{"kind" : "Secret", "data":{"key":"c2VjcmV0"}}"#,
            "{\"kind\"\n:\t\"Secret\", \"data\":{\"key\":\"c2VjcmV0\"}}",
            "kind: \"Secret\"\ndata:\n  key: c2VjcmV0\n",
            "kind: 'Secret'\ndata:\n  key: c2VjcmV0\n",
        ] {
            let out = azure(text);
            assert!(!out.contains("c2VjcmV0"), "{out}");
        }
        let ordinary =
            "kind: ConfigMap\nmetadata:\n  name: secret-settings\ndata:\n  setting: value123\n";
        assert_eq!(azure(ordinary), ordinary);
    }

    #[test]
    fn a_json_secret_hides_its_data_and_leaves_metadata_visible() {
        let compact = azure(
            r#"{"kind":"Secret","data":{"key":"c2VjcmV0","other":"b3RoZXJ2YWx1ZQ=="},"metadata":{"name":"sample12","labels":{"app":"frontend"}}}"#,
        );
        assert!(
            !compact.contains("c2VjcmV0") && !compact.contains("b3RoZXJ2YWx1ZQ=="),
            "{compact}"
        );
        assert!(
            compact.contains("sample12") && compact.contains("frontend"),
            "{compact}"
        );

        let pretty = azure(
            "{\n  \"kind\": \"Secret\",\n  \"metadata\": {\"name\": \"sample12\"},\n  \"data\" : {\n    \"key\": \"c2VjcmV0\"\n  }\n}",
        );
        assert!(
            !pretty.contains("c2VjcmV0") && pretty.contains("sample12"),
            "{pretty}"
        );

        // A key spelled with an escape could be `data`, so its values are hidden.
        let escaped = azure(r#"{"kind":"Secret","da\u0074a":{"key":"c2VjcmV0"}}"#);
        assert!(!escaped.contains("c2VjcmV0"), "{escaped}");
    }

    #[test]
    fn a_records_fields_count_whatever_their_order() {
        let sub = "0000000d-7b4d-4e8a-9c21-5d6e7f8a9b0c";
        for text in [
            // isDefault, then a nested user, then id and name.
            format!(
                r#"{{"isDefault": true, "user": {{"name": "x", "type": "user"}}, "id": "{sub}", "name": "Fabrikamq Prod"}}"#
            ),
            // id before the nested user, isDefault after it.
            format!(
                r#"{{"id": "{sub}", "name": "Fabrikamq Prod", "user": {{"name": "x", "type": "user"}}, "isDefault": true}}"#
            ),
            // a brace inside a string does not split the record.
            format!(
                r#"{{"id": "{sub}", "note": "a {{ brace", "isDefault": true, "name": "Fabrikamq Prod"}}"#
            ),
        ] {
            let out = azure(&text);
            assert!(!out.contains(sub) && !out.contains("Fabrikamq"), "{out}");
        }
    }

    #[test]
    fn credentials_by_name() {
        let secret = body(24);
        for text in [
            format!("export AZURE_DEVOPS_EXT_PAT={secret}"),
            format!(r#"{{"client_secret": "{secret}"}}"#),
            format!("password: {secret}"),
            format!("API_KEY=\"{secret}\""),
        ] {
            let out = azure(&text);
            assert!(!out.contains(&secret), "still shows a secret: {out}");
        }
        for kept in [
            r#""isSecret": false"#,
            "TOKEN=$AZURE_TOKEN",
            "token: <placeholder>",
        ] {
            assert_eq!(azure(kept), kept, "a non-secret was hidden");
        }
    }

    #[test]
    fn env_lines_hide_only_values_whose_name_says_secret() {
        // Built at run time, so no secret-shaped literal sits in the source.
        let fake = |tag: &str| format!("Zq8vFake{tag}42");
        let pw = ["PASS", "WORD"].concat();
        let kept = [
            "TMPDIR=/var/folders/ab/T/".to_string(),
            "export CONF_FILE=\"/etc/app/app.conf\"".to_string(),
            "LOG_FILE=/var/log/app/app.log".to_string(),
            "REPO_URL=https://example.test/app.git".to_string(),
            "NODE_ENV=development".to_string(),
            "export PROJECT_NAME='Bluefinq Portal'".to_string(),
            "KEY_FILE=/etc/app/tls/server.pem".to_string(),
            "SESSION_DIR=/var/lib/app/sessions".to_string(),
            "GITHUB_TOKEN_FILE=/run/secrets/gh".to_string(),
            "SSH_AUTH_SOCK=/private/tmp/agent.sock".to_string(),
            "AWS_ACCESS_KEY_ID_FILE=/run/aws/id".to_string(),
            "NEXT_PAGE_TOKEN=cursor-0002".to_string(),
        ];
        let hidden = [
            ("GITHUB_TOKEN", fake("Token")),
            (&*format!("DB_{pw}"), fake("Pass")),
            ("export STRIPE_API_KEY", fake("ApiKey")),
            ("SIGNING_KEY", fake("Signing")),
            ("GOOGLE_CREDENTIALS", fake("Creds")),
            ("NPM_AUTH", fake("Auth")),
            ("SESSION_COOKIE", fake("Cookie")),
            ("FLASK_SESSION", fake("Session")),
            ("SENTRY_DSN", fake("Dsn")),
            ("GITHUB_TOKEN_2", fake("Token2")),
            ("GOOGLE_CREDENTIALS_JSON", fake("CredsJson")),
            // A comma or semicolon in the value is hidden with the rest.
            (
                &*format!("SMTP_{pw}"),
                format!("{},{};x", fake("A"), fake("B")),
            ),
        ];
        for line in &kept {
            let text = format!("{line}\n");
            assert_eq!(azure(&text), text, "an ordinary setting was hidden");
        }
        for (name, value) in &hidden {
            let out = azure(&format!("{name}={value}\n"));
            assert!(
                !out.contains(value.as_str()),
                "{name} was not hidden: {out}"
            );
            assert!(out.contains(&format!("{name}=")), "{out}");
        }
        // A known token shape is still hidden under an ordinary name.
        let pat = format!("ghp_{}", "FAKEfake".repeat(4) + "0123");
        let out = azure(&format!("DEPLOY_HOOK={pat}\n"));
        assert!(!out.contains(&pat), "{out}");
    }

    #[test]
    fn az_ad_signed_in_user_leaves_nothing_identifying() {
        // The shape Microsoft Graph documents for /me, with fake values.
        let text = format!(
            r#"{{
  "@odata.context": "https://graph.microsoft.com/v1.0/$metadata#users/$entity",
  "businessPhones": ["+44 20 7946 0123"],
  "companyName": "Fabrikamq Holdings",
  "displayName": "Jordan Quillfeather",
  "givenName": "Jordan",
  "id": "{G}",
  "jobTitle": "Senior Test Analyst",
  "mail": "jordan.q@fabrikamq.example",
  "mobilePhone": "07700 900123",
  "officeLocation": "Leeds Wellington Place",
  "preferredLanguage": "en-GB",
  "surname": "Quillfeather",
  "userPrincipalName": "jordan.q@fabrikamq.example"
}}"#
        );
        let out = azure(&text);
        for gone in [
            G,
            "Fabrikamq",
            "Quillfeather",
            "Jordan",
            "Senior Test",
            "jordan.q@",
            "7946",
            "900123",
            "Wellington",
        ] {
            assert!(!out.contains(gone), "still shows {gone}:\n{out}");
        }
        for kept in ["graph.microsoft.com", "en-GB", "\"jobTitle\""] {
            assert!(out.contains(kept), "lost {kept}:\n{out}");
        }
    }

    #[test]
    fn az_account_show_leaves_nothing_identifying() {
        let text = format!(
            r#"{{
  "environmentName": "AzureCloud",
  "homeTenantId": "{G}",
  "id": "{G}",
  "isDefault": true,
  "managedByTenants": [],
  "name": "Fabrikamq Production",
  "state": "Enabled",
  "tenantDefaultDomain": "fabrikamq.onmicrosoft.com",
  "tenantDisplayName": "Fabrikamq Holdings",
  "tenantId": "{G}",
  "user": {{
    "name": "jordan@fabrikamq.example",
    "type": "user"
  }}
}}"#
        );
        let out = azure(&text);
        for gone in [G, "Fabrikamq", "fabrikamq", "jordan@"] {
            assert!(!out.contains(gone), "still shows {gone}:\n{out}");
        }
        for kept in ["AzureCloud", "\"Enabled\"", "\"type\": \"user\""] {
            assert!(out.contains(kept), "lost {kept}:\n{out}");
        }
    }

    #[test]
    fn bare_and_public_ids_stay() {
        keeps(&format!("request {G} failed"));
        keeps(r#"{"appId": "04b07795-8ddb-461a-bbee-02f9e1bf7b46"}"#);
    }

    #[test]
    fn a_persons_ids_are_hidden_everywhere() {
        let person = "00000009-7b4d-4e8a-9c21-5d6e7f8a9b0c";
        let tenant = "0000000a-7b4d-4e8a-9c21-5d6e7f8a9b0c";
        let member = "0000000b-7b4d-4e8a-9c21-5d6e7f8a9b0c";
        // A work item's AssignedTo, then `az devops user list`, where the member's
        // outer `id` sits outside the record that names the user.
        let text = format!(
            r#"{{"System.AssignedTo": {{"_links": {{"avatar": {{"href": "https://x/a"}}}}, "descriptor": "aad.x", "displayName": "Jordan Quillfeather", "id": "{person}", "uniqueName": "jq@example.com"}}}}
{{"members": [{{"id": "{person}", "user": {{"originId": "{person}", "domain": "{tenant}", "principalName": "jq@example.com"}}}}]}}
{{"members": [{{"accessLevel": {{"licenseDisplayName": "Basic"}}, "id": "{member}", "lastAccessedDate": "2026-11-01T00:00:00Z"}}]}}"#
        );
        let out = azure(&text);
        assert!(
            !out.contains(person) && !out.contains(tenant) && !out.contains(member),
            "{out}"
        );
        assert_eq!(out.matches("[ID-").count(), 5, "{out}");
        assert!(out.contains("\"Basic\""), "{out}");
    }

    #[test]
    fn people_then_everywhere() {
        let text = r#"{"displayName": "Jordan Quillfeather", "uniqueName": "jq@example.com"} later: @Jordan Quillfeather"#;
        let out = azure(text);
        assert!(!out.contains("Quillfeather"), "{out}");
        assert_eq!(out.matches("[PERSON-").count(), 2, "{out}");
    }

    #[test]
    fn devops_found_by_place() {
        let out = azure(
            "git clone https://dev.azure.com/fabrikamq/ZQX/_git/OrderPortal; cd C:\\zqx\\automation",
        );
        assert!(
            !out.contains("fabrikamq")
                && !out.contains("ZQX")
                && !out.contains("zqx")
                && !out.contains("OrderPortal"),
            "{out}"
        );
        // a stray lower-case `org` is not remembered as a name
        let out = azure("https://dev.azure.com/org/proj/_git/r see example.org");
        assert!(out.ends_with("see example.org"), "{out}");
    }

    #[test]
    fn own_hosts_not_public_ones() {
        hides(
            "https://bluefin-uat.crm11.dynamics.com/api",
            "bluefin-uat",
            "RESOURCE",
        );
        hides(
            "https://kv-bluefin.vault.azure.net/secrets/x",
            "kv-bluefin",
            "RESOURCE",
        );
        keeps("see https://portal.azure.com and https://make.powerapps.com");
    }

    #[test]
    fn a_word_list_file() {
        let path =
            std::env::temp_dir().join(format!("redact-test-{}-customers.txt", std::process::id()));
        std::fs::write(&path, "# a note\nNorthwind Traders\nContoso Pharma\n").unwrap();
        let loaded = only(std::slice::from_ref(&path)).unwrap();
        let text = "Northwind traders and CONTOSO PHARMA, not Contosoville";
        let out = mask(
            text,
            &scan(text, &loaded).unwrap(),
            &mut Tagger::new(None).unwrap(),
        );
        std::fs::remove_file(&path).unwrap();
        assert!(
            !out.to_lowercase().contains("northwind") && !out.to_lowercase().contains("pharma"),
            "{out}"
        );
        assert!(out.contains("Contosoville"), "{out}");
    }

    #[test]
    fn a_bad_pack_is_an_error_naming_it() {
        let path =
            std::env::temp_dir().join(format!("redact-test-{}-bad.toml", std::process::id()));
        std::fs::write(&path, "schema_version = 1\nid = \"x\"\n[[rules]]\nid = \"r\"\nregex = \"a(b)\"\nsecretGroup = 2\n").unwrap();
        let err = only(std::slice::from_ref(&path)).err().unwrap();
        std::fs::remove_file(&path).unwrap();
        assert!(err.contains("bad.toml") && err.contains("group 2"), "{err}");
    }

    #[test]
    fn imports_resolve_beside_the_file_and_nest() {
        let d = tmp("imports");
        std::fs::create_dir_all(d.join("work/lists")).unwrap();
        std::fs::write(d.join("config.toml"), "import = [\"work/more.toml\"]\n").unwrap();
        std::fs::write(d.join("work/more.toml"), "import = [\"lists\"]\n").unwrap();
        std::fs::write(d.join("work/lists/customers.txt"), "Northwind Traders\n").unwrap();
        let loaded = only(&[d.join("config.toml")]).unwrap();
        let text = "ship to Northwind Traders";
        let out = mask(
            text,
            &scan(text, &loaded).unwrap(),
            &mut Tagger::new(None).unwrap(),
        );
        let kinds: Vec<&str> = loaded.sources.iter().map(|s| s.kind).collect();
        std::fs::remove_dir_all(&d).unwrap();
        // The file name stays out of the placeholder: it can name what is hidden.
        assert!(out.contains("[WORDLIST-"), "{out}");
        assert!(!out.contains("CUSTOMERS"), "{out}");
        assert_eq!(kinds, ["config", "config", "folder", "words"]);
        assert!(loaded.sources[3].via.as_deref().unwrap().ends_with("lists"));
    }

    #[test]
    fn an_import_loop_is_an_error() {
        let d = tmp("loop");
        std::fs::write(d.join("a.toml"), "import = [\"b.toml\"]\n").unwrap();
        std::fs::write(d.join("b.toml"), "import = [\"a.toml\"]\n").unwrap();
        let err = only(&[d.join("a.toml")]).err().unwrap();
        std::fs::remove_dir_all(&d).unwrap();
        assert!(
            err.contains("import loop") && err.contains("a.toml -> ") && err.contains("b.toml"),
            "{err}"
        );
    }

    #[test]
    fn a_missing_import_names_who_asked() {
        let d = tmp("missing");
        std::fs::write(d.join("config.toml"), "import = [\"gone.txt\"]\n").unwrap();
        let err = only(&[d.join("config.toml")]).err().unwrap();
        std::fs::remove_dir_all(&d).unwrap();
        assert!(
            err.contains("gone.txt") && err.contains("imported by"),
            "{err}"
        );
    }

    #[test]
    fn a_config_typo_is_an_error() {
        let d = tmp("typo");
        std::fs::write(d.join("config.toml"), "imports = [\"x.txt\"]\n").unwrap();
        let err = only(&[d.join("config.toml")]).err().unwrap();
        std::fs::remove_dir_all(&d).unwrap();
        assert!(err.contains("imports"), "{err}");
    }

    // Regressions from the second independent review (batch 1: the engine).

    /// Masks `text` with the files in a fresh folder, tags blanked.
    fn with_files(name: &str, files: &[(&str, &[u8])], text: &str) -> String {
        let d = tmp(name);
        for (path, body) in files {
            let p = d.join(path);
            std::fs::create_dir_all(p.parent().unwrap()).unwrap();
            std::fs::write(p, body).unwrap();
        }
        let loaded = only(std::slice::from_ref(&d)).unwrap();
        let out = mask(
            text,
            &scan(text, &loaded).unwrap(),
            &mut Tagger::new(None).unwrap(),
        );
        std::fs::remove_dir_all(&d).unwrap();
        blank_tags(&out)
    }

    #[test]
    fn a_word_beside_unicode_punctuation_or_underscores() {
        let list: &[(&str, &[u8])] = &[("customers.txt", b"Contoso\n")];
        for text in [
            "Contoso\u{2019}s deal",
            "Contoso\u{2014}Fabrikam",
            "\u{ab}Contoso\u{bb}",
            "rg_contoso_prod",
            "CONTOSO_API_KEY",
        ] {
            let out = with_files("edges", list, text);
            assert!(
                !out.to_lowercase().contains("contoso"),
                "still shows: {out}"
            );
        }
        assert!(with_files("edges2", list, "Contosoville").contains("Contosoville"));
    }

    #[test]
    fn a_word_list_with_a_bom_and_notes() {
        let list: &[(&str, &[u8])] = &[(
            "customers.txt",
            b"\xef\xbb\xbfContoso # main customer\nFabrikam\n",
        )];
        let out = with_files("bom", list, "Contoso and Fabrikam");
        assert!(
            !out.contains("Contoso") && !out.contains("Fabrikam"),
            "{out}"
        );
    }

    #[test]
    fn crlf_does_not_stick_to_remembered_values() {
        let out = azure("user.name=Jordan Quillfeather\r\nlater Jordan Quillfeather here\r\n");
        assert!(!out.contains("Quillfeather"), "{out}");
        assert!(out.contains("\r\nlater"), "line endings changed: {out:?}");
    }

    #[test]
    fn a_label_never_shows_a_listed_word() {
        let files: &[(&str, &[u8])] = &[("customers.txt", b"Contoso\n")];
        let d = tmp("labels");
        for (p, b) in files {
            std::fs::write(d.join(p), b).unwrap();
        }
        std::fs::write(d.join("x.env"), "CONTOSO_TOKEN=zq-secret-value-123\n").unwrap();
        let loaded = pack::load(&pack::Options {
            files: vec![d.join("customers.txt")],
            builtin: false,
            user: false,
            config: None,
            env_files: vec![d.join("x.env")],
            command: None,
            cwd: None,
            host: None,
        })
        .unwrap();
        let text = "the token is zq-secret-value-123";
        let out = mask(
            text,
            &scan(text, &loaded).unwrap(),
            &mut Tagger::new(None).unwrap(),
        );
        std::fs::remove_dir_all(&d).unwrap();
        assert!(
            !out.to_lowercase().contains("contoso") && !out.contains("zq-secret"),
            "{out}"
        );
    }

    #[test]
    fn a_packs_folder_loads_subfolders_and_any_case() {
        let files: &[(&str, &[u8])] = &[
            ("clients/Clients.TXT", b"Northwindq\n"),
            ("notes.list", b"x\n"),
        ];
        let out = with_files("folders", files, "ship to Northwindq");
        assert!(!out.contains("Northwindq"), "{out}");
        let d = tmp("folders2");
        std::fs::write(d.join("notes.list"), "x\n").unwrap();
        let loaded = only(std::slice::from_ref(&d)).unwrap();
        std::fs::remove_dir_all(&d).unwrap();
        assert!(
            loaded.sources[0].detail.contains("skipped"),
            "{}",
            loaded.sources[0].detail
        );
    }

    // Second review, batch 2: rule coverage.

    fn hides_all(name: &str, text: &str, gone: &[&str]) {
        let out = azure(text);
        for g in gone {
            assert!(!out.contains(g), "{name}: still shows {g}:\n{out}");
        }
    }

    #[test]
    fn json_escapes_and_pascal_case_keys() {
        hides_all(
            "escaped name",
            r#"{"displayName": "Renée Dubois", "uniqueName": "rd@fabrikamq.example"}"#,
            &["Dubois"],
        );
        hides_all(
            "apostrophe",
            r#"{"displayName": "Jordan O'Quill", "uniqueName": "jq@fabrikamq.example"}"#,
            &["Quill"],
        );
        hides_all(
            "domain user",
            r#"{"displayName": "Jordan Quillfeather", "uniqueName": "FABRIKAMQ\\jquill"}"#,
            &["jquill", "Quillfeather"],
        );
        hides_all(
            "tenant name escaped",
            r#"{"tenantDisplayName": "Fabrikamq \"Holdings\""}"#,
            &["Fabrikamq", "Holdings"],
        );
        hides_all(
            "PascalCase",
            r#"{"DisplayName": "Jordan Quillfeather", "UserPrincipalName": "jq@fabrikamq.example"}"#,
            &["Quillfeather"],
        );
        hides_all(
            "PascalCase account",
            r#"{"Name": "Fabrikamq Prod", "IsDefault": true, "TenantDisplayName": "Fabrikamq Holdings"}"#,
            &["Fabrikamq"],
        );
    }

    #[test]
    fn az_secret_outputs() {
        let key = body(44);
        hides_all(
            "keyvault secret",
            &format!(
                r#"{{"attributes": {{"enabled": true}}, "id": "https://kv-x.vault.azure.net/secrets/db-pass/abc", "name": "db-pass", "tags": {{}}, "value": "{key}"}}"#
            ),
            &[&key],
        );
        hides_all(
            "storage keys",
            &format!(
                r#"[{{"creationTime": "2026-01-01", "keyName": "key1", "permissions": "FULL", "value": "{key}=="}}]"#
            ),
            &[&key],
        );
        hides_all(
            "cosmos keys",
            &format!(r#"{{"primaryMasterKey": "{key}==", "primaryReadonlyMasterKey": "{key}xx"}}"#),
            &[&key],
        );
        hides_all(
            "acr",
            &format!(
                r#"{{"passwords": [{{"name": "password", "value": "{key}"}}, {{"name": "password2", "value": "{key}y"}}], "username": "regq"}}"#
            ),
            &[&key],
        );
        hides_all(
            "k8s env",
            &format!(r#"{{"env": [{{"name": "DB_PASSWORD", "value": "{key}"}}]}}"#),
            &[&key],
        );
    }

    #[test]
    fn password_shapes() {
        hides_all(
            "dollar start",
            "password: $ecretPa55word\n",
            &["ecretPa55word"],
        );
        hides_all(
            "dollar quoted",
            r#"{"password": "$ecretPa55word"}"#,
            &["ecretPa55word"],
        );
        hides_all(
            "yaml comma",
            "  password: ab,cdefgh1234\n",
            &["cdefgh1234", "ab,"],
        );
        hides_all(
            "yaml block",
            "db:\n  password: |\n    s3cr3t-line-one\n    s3cr3t-line-two\n  host: db-host\n",
            &["s3cr3t-line"],
        );
        hides_all(
            "pgp",
            "-----BEGIN PGP PRIVATE KEY BLOCK-----\n\nlQOYBGabcdefgh1234567890\n-----END PGP PRIVATE KEY BLOCK-----\n",
            &["lQOYBGabcdefgh"],
        );
        hides_all(
            "truncated pem",
            "-----BEGIN RSA PRIVATE KEY-----\nMIIEpAIBAAKCAQEAabcdef1234\nMIIEpAIBAAKCAQEAghijkl5678\n",
            &["MIIEpAIBAAKCAQEA"],
        );
        // References are not secrets.
        for kept in [
            "TOKEN=$AZURE_TOKEN",
            "password: ${DB_PASSWORD}",
            "token: <placeholder>",
        ] {
            assert_eq!(azure(kept), kept, "a reference was hidden");
        }
    }

    #[test]
    fn github_author_and_more_azure_shapes() {
        hides_all(
            "gh author",
            r#"{"author": {"id": "MDQ6VXNlcjE=", "is_bot": false, "login": "quillfeatherq", "name": "Jordan Quillfeather"}}"#,
            &["quillfeatherq", "Quillfeather"],
        );
        let t = "0000000e-7b4d-4e8a-9c21-5d6e7f8a9b0c";
        hides_all(
            "login url",
            &format!("AADSTS700016: see https://login.microsoftonline.com/{t}/oauth2/token"),
            &[t],
        );
        hides_all(
            "sts iss",
            &format!(r#"{{"iss": "https://sts.windows.net/{t}/"}}"#),
            &[t],
        );
        hides_all("ApplicationId", &format!("ApplicationId : {t}"), &[t]);
        hides_all(
            "visualstudio",
            "https://fabrikamq.visualstudio.com/Bluefinq/_git/app",
            &["fabrikamq"],
        );
        hides_all(
            "vs-ssh",
            "fabrikamq@vs-ssh.visualstudio.com:v3/fabrikamq/Bluefinq/app",
            &["fabrikamq", "Bluefinq"],
        );
    }

    // Third review: P1 leaks and over-hiding.

    #[test]
    fn a_shell_default_is_not_a_reference() {
        for text in [
            r#"{"password": "${DB_PASS:-Zq8vFabrikamPw42}"}"#,
            "DB_PASSWORD=${X:-Zq8vFabrikamPw42}",
            "password: \"${X:-Zq8vFabrikamPw42}\"",
        ] {
            hides_all("shell default", text, &["Zq8vFabrikamPw42"]);
        }
        for kept in ["password: ${DB_PASSWORD}", "token: $(cat /run/secret)"] {
            assert_eq!(azure(kept), kept, "a reference was hidden");
        }
    }

    #[test]
    fn json_output_never_names_a_hidden_word() {
        let d = tmp("rulefield");
        std::fs::write(d.join("fabrikamq.txt"), "Fabrikamq\n").unwrap();
        let loaded = only(&[d.join("fabrikamq.txt")]).unwrap();
        let spans = scan("Fabrikamq ships", &loaded).unwrap();
        std::fs::remove_dir_all(&d).unwrap();
        let json = serde_json::to_string(&spans).unwrap().to_lowercase();
        assert!(!json.contains("fabrikamq"), "{json}");
    }

    #[test]
    fn a_label_never_shows_a_value_a_rule_hid() {
        let d = tmp("labelvalue");
        std::fs::write(d.join("x.env"), "CONTOSOQ_API_KEY=Zq8vToken42abc\n").unwrap();
        let loaded = pack::load(&pack::Options {
            files: vec![],
            builtin: true,
            user: false,
            config: None,
            env_files: vec![d.join("x.env")],
            command: None,
            cwd: None,
            host: None,
        })
        .unwrap();
        let text = r#"{"name": "Contosoq", "isDefault": true} and Zq8vToken42abc"#;
        let out = blank_tags(&mask(
            text,
            &scan(text, &loaded).unwrap(),
            &mut Tagger::new(None).unwrap(),
        ));
        std::fs::remove_dir_all(&d).unwrap();
        assert!(!out.to_lowercase().contains("contosoq"), "{out}");
    }

    #[test]
    fn third_review_shapes() {
        hides_all(
            "vs project",
            "https://fabrikamq.visualstudio.com/Bluefinq/_git/web",
            &["Bluefinq"],
        );
        hides_all(
            "vs workitems",
            "https://fabrikamq.visualstudio.com/Bluefinq/_workitems/edit/3",
            &["Bluefinq"],
        );
        hides_all(
            "k8s yaml env",
            "env:\n- name: DB_PASSWORD\n  value: Zq8vYamlPw42\n- name: PORT\n  value: \"8080\"\n",
            &["Zq8vYamlPw42"],
        );
        hides_all(
            "az login flag",
            "az login --service-principal -u app --password Zq8vFlagPw42 --tenant t",
            &["Zq8vFlagPw42"],
        );
        hides_all(
            "flag equals",
            "tool --client-secret=Zq8vFlagPw43",
            &["Zq8vFlagPw43"],
        );
        hides_all(
            "docker login",
            "docker login reg.example.com -u bot -p Zq8vDockerPw42",
            &["Zq8vDockerPw42"],
        );
        hides_all(
            "mysql",
            "mysql -u root -pZq8vMysqlPw42 db",
            &["Zq8vMysqlPw42"],
        );
        hides_all(
            "escape first",
            r#"{"password": "\\Zq8vBackslashPw42"}"#,
            &["Zq8vBackslashPw42"],
        );
        // A flag that is not a secret keeps its value.
        assert_eq!(azure("az group list -p 8080"), "az group list -p 8080");
    }

    #[test]
    fn common_words_are_not_remembered_and_settings_not_hidden() {
        // A project called Main must not hide every "main".
        let out = azure("https://dev.azure.com/fabrikamq/Main/_git/app\ngit push origin main\n");
        assert!(out.contains("origin main"), "{out}");
    }

    // New packs: kubernetes, docker, npm, http, gcp.

    #[test]
    fn kubernetes_secrets_and_kubeconfig() {
        let b64 = format!("cG9zdGdyZXM6Ly9{}", body(30));
        hides_all(
            "secret yaml",
            &format!(
                "apiVersion: v1\ndata:\n  DATABASE_URL: {b64}\n  tls.key: LS0tLS1CRUdJTi{}\nkind: Secret\nmetadata:\n  name: app-secrets\ntype: Opaque\n",
                body(20)
            ),
            &[&b64, "LS0tLS1CRUdJTi"],
        );
        hides_all(
            "secret json",
            &format!(
                r#"{{"apiVersion": "v1", "data": {{"DATABASE_URL": "{b64}", ".dockerconfigjson": "eyJhdXRocyI6{}"}}, "kind": "Secret"}}"#,
                body(20)
            ),
            &[&b64, "eyJhdXRocyI6"],
        );
        hides_all(
            "kubeconfig",
            &format!(
                "users:\n- name: admin\n  user:\n    client-certificate-data: LS0tLS1DRVJU{}\n    client-key-data: LS0tLS1CRUdJTiBSU0Eg{}\n",
                body(20),
                body(30)
            ),
            &["LS0tLS1CRUdJTiBSU0Eg"],
        );
        // The Secret's name and type stay readable.
        let out = azure(&format!(
            "data:\n  DB: {b64}\nkind: Secret\nmetadata:\n  name: app-secrets\n"
        ));
        assert!(
            out.contains("name: app-secrets") && out.contains("kind: Secret"),
            "{out}"
        );
    }

    #[test]
    fn docker_auth_and_inspect_env() {
        hides_all(
            "config.json",
            r#"{"auths": {"reg.example.com": {"auth": "Ym90OlpxOHZEb2NrZXJQdzQy"}}}"#,
            &["Ym90OlpxOHZEb2NrZXJQdzQy"],
        );
        hides_all(
            "identity token",
            r#"{"auths": {"x": {"identitytoken": "Zq8vIdentityTok42"}}}"#,
            &["Zq8vIdentityTok42"],
        );
        hides_all(
            "inspect env",
            r#"{"Config": {"Env": ["DB_PASS=Zq8vEnvPass42", "PATH=/usr/local/bin", "API_KEY=Zq8vEnvKey42"]}}"#,
            &["Zq8vEnvPass42", "Zq8vEnvKey42"],
        );
        assert!(azure(r#"["PATH=/usr/local/bin"]"#).contains("/usr/local/bin"));
    }

    #[test]
    fn npmrc_tokens() {
        hides_all(
            "npmrc",
            "//registry.npmjs.org/:_authToken=Zq8vNpmTok42abc\n//pkgs.dev.azure.com/fabrikamq/_packaging/feed/npm/registry/:_password=WnE4dlBhc3M0Mg==\n_auth=Ym90OlpxOHY=\n",
            &[
                "Zq8vNpmTok42abc",
                "WnE4dlBhc3M0Mg",
                "Ym90OlpxOHY",
                "fabrikamq",
            ],
        );
    }

    #[test]
    fn http_headers() {
        hides_all(
            "curl -v",
            "> GET /api HTTP/1.1\n> Cookie: session=Zq8vSess42; theme=dark\n> Ocp-Apim-Subscription-Key: Zq8vApimKey42abc\n< Set-Cookie: auth=Zq8vSetCookie42; Path=/; HttpOnly\n< HTTP/1.1 200 OK\n",
            &["Zq8vSess42", "Zq8vApimKey42abc", "Zq8vSetCookie42"],
        );
        hides_all(
            "x-functions-key",
            "x-functions-key: Zq8vFuncKey42abc",
            &["Zq8vFuncKey42abc"],
        );
        assert!(azure("< HTTP/1.1 200 OK").contains("200 OK"));
    }

    #[test]
    fn gcp_tokens_and_projects() {
        let tok = format!("ya29.{}", body(60));
        hides_all(
            "access token",
            &format!("Authorization header: {tok} end"),
            &[&tok[..20]],
        );
        hides_all(
            "key file",
            r#"{"type": "service_account", "project_id": "bluefinq-prod-42", "private_key_id": "0123456789abcdef0123456789abcdef01234567", "client_email": "ci@bluefinq-prod-42.iam.gserviceaccount.com"}"#,
            &["bluefinq-prod-42", "0123456789abcdef"],
        );
        hides_all(
            "resource path",
            "projects/bluefinq-prod-43/locations/eu/keyRings/r",
            &["bluefinq-prod-43"],
        );
        hides_all(
            "flag",
            "gcloud run deploy --project=bluefinq-prod-44 --region eu",
            &["bluefinq-prod-44"],
        );
    }

    // Config: allow, and turning packs on and off.

    /// Masks `text` with the built-in packs plus a config file holding `config`.
    fn with_config(name: &str, config: &str, text: &str) -> Result<String, String> {
        with_context(name, config, text, None, None, None)
    }

    /// As `with_config`, with the machine name, folder and `--command` given.
    fn with_context(
        name: &str,
        config: &str,
        text: &str,
        host: Option<&str>,
        cwd: Option<&str>,
        command: Option<&str>,
    ) -> Result<String, String> {
        let d = tmp(name);
        std::fs::write(d.join("config.toml"), config).unwrap();
        let loaded = pack::load(&pack::Options {
            files: vec![],
            builtin: true,
            user: true,
            config: Some(d.join("config.toml")),
            env_files: vec![],
            command: command.map(String::from),
            cwd: cwd.map(std::path::PathBuf::from),
            host: Some(host.unwrap_or("test-host").to_string()),
        });
        std::fs::remove_dir_all(&d).unwrap();
        let loaded = loaded?;
        let out = mask(
            text,
            &scan(text, &loaded).unwrap(),
            &mut Tagger::new(None).unwrap(),
        );
        Ok(blank_tags(&out))
    }

    #[test]
    fn allowed_values_stay_visible_in_any_case() {
        let url = "https://dev.azure.com/fabrikamq/Bluefinq/_git/app and C:\\BLUEFINQ\\x";
        let out = with_config("allow", "allow = [\"fabrikamq\", \"bluefinq\"]\n", url).unwrap();
        assert!(
            out.contains("dev.azure.com/fabrikamq/Bluefinq/_git/")
                && out.contains("C:\\BLUEFINQ\\"),
            "{out}"
        );
        // Not allowed: still hidden.
        let out = with_config("allow2", "allow = [\"fabrikamq\"]\n", url).unwrap();
        assert!(!out.contains("Bluefinq"), "{out}");
    }

    #[test]
    fn packs_can_be_turned_on_and_off() {
        let text = "projects/bluefinq-prod-45/locations/eu";
        assert!(
            !with_config("on", "", text)
                .unwrap()
                .contains("bluefinq-prod-45")
        );
        let off = with_config("off", "[packs]\ndisable = [\"gcp\"]\n", text).unwrap();
        assert!(off.contains("bluefinq-prod-45"), "{off}");
        let err = with_config("typo", "[packs]\ndisable = [\"gpc\"]\n", text)
            .err()
            .unwrap();
        assert!(err.contains("gpc"), "{err}");
    }

    #[test]
    fn disable_takes_one_rule_as_pack_colon_rule() {
        let text = "host 203.0.113.9 card 4111 1111 1111 1111";
        let on = with_config("rule-on", "[packs]\nenable = [\"pii\"]\n", text).unwrap();
        assert!(
            !on.contains("203.0.113.9") && !on.contains("4111 1111"),
            "{on}"
        );
        let cfg = "[packs]\nenable = [\"pii\"]\ndisable = [\"pii:ipv4\"]\n";
        let off = with_config("rule-off", cfg, text).unwrap();
        assert!(
            off.contains("203.0.113.9") && !off.contains("4111 1111"),
            "{off}"
        );
        let cfg = "[packs]\nenable = [\"pii\"]\ndisable = [\"pii:ipv5\"]\n";
        let err = with_config("rule-typo", cfg, text).err().unwrap();
        assert!(err.contains("pii:ipv5"), "{err}");
    }

    #[test]
    fn a_dotted_pack_id_takes_pack_colon_rule() {
        let d = tmp("dotted");
        std::fs::write(
            d.join("mine.toml"),
            "schema_version = 1\nid = \"drew.customers\"\n\n[[rules]]\nid = \"account-id\"\nregex = 'ACCT-[0-9]+'\nlabel = \"ID\"\n\n[[rules]]\nid = \"order-id\"\nregex = 'ORD-[0-9]+'\nlabel = \"ID\"\n",
        )
        .unwrap();
        let load = |config: &str| {
            std::fs::write(d.join("config.toml"), config).unwrap();
            pack::load(&pack::Options {
                files: vec![],
                builtin: true,
                user: true,
                config: Some(d.join("config.toml")),
                env_files: vec![],
                command: None,
                cwd: None,
                host: Some("test-host".into()),
            })
        };
        let text = "ACCT-1234 ORD-5678";
        let on = load("import = [\"mine.toml\"]\n");
        let off =
            load("import = [\"mine.toml\"]\n[packs]\ndisable = [\"drew.customers:account-id\"]\n");
        std::fs::remove_dir_all(&d).unwrap();
        let rules = |l: &pack::Loaded| -> Vec<String> {
            scan(text, l)
                .unwrap()
                .iter()
                .map(|s| format!("{}:{}", s.pack, s.rule))
                .collect()
        };
        assert_eq!(
            rules(&on.unwrap()),
            ["drew.customers:account-id", "drew.customers:order-id"]
        );
        assert_eq!(rules(&off.unwrap()), ["drew.customers:order-id"]);
    }

    #[test]
    fn dir_overrides_match_windows_paths() {
        let url = "https://dev.azure.com/fabrikamq/Bluefinq/_git/app";
        let cfg = "[[override]]\ndir = \"C:/Users/x/dev\"\nallow = [\"bluefinq\"]\n";
        let cwd = Some("C:\\Users\\x\\dev\\proj");
        let out = with_context("ovwin", cfg, url, None, cwd, None).unwrap();
        assert!(out.contains("/Bluefinq/"), "{out}");
    }

    #[test]
    fn overrides_by_machine_folder_and_command() {
        let url = "https://dev.azure.com/fabrikamq/Bluefinq/_git/app";
        let cfg = "[[override]]\nhost = \"work-*\"\nallow = [\"fabrikamq\"]\n\n[[override]]\ndir = \"/srv/bluefinq\"\nallow = [\"bluefinq\"]\n\n[[override]]\ncommand = \"az repos pr *\"\n[override.packs]\ndisable = [\"identity\"]\n";
        // host matches: the org shows; folder does not: the project stays hidden.
        let out = with_context("ov1", cfg, url, Some("WORK-LAPTOP"), Some("/tmp"), None).unwrap();
        assert!(
            out.contains("/fabrikamq/") && !out.contains("Bluefinq"),
            "{out}"
        );
        // A folder below the one named matches too.
        let out = with_context(
            "ov2",
            cfg,
            url,
            Some("home-mac"),
            Some("/srv/bluefinq/api"),
            None,
        )
        .unwrap();
        assert!(
            !out.contains("fabrikamq") && out.contains("/Bluefinq/"),
            "{out}"
        );
        // command: identity is off, so an email shows; another command keeps it hidden.
        let mail = "by jq@fabrikamq.example";
        let on = with_context(
            "ov3",
            cfg,
            mail,
            None,
            Some("/tmp"),
            Some("az repos pr show --id 7"),
        )
        .unwrap();
        assert!(on.contains("jq@fabrikamq.example"), "{on}");
        let off = with_context(
            "ov4",
            cfg,
            mail,
            None,
            Some("/tmp"),
            Some("az boards query"),
        )
        .unwrap();
        assert!(!off.contains("jq@"), "{off}");
    }

    #[test]
    fn allow_reads_dollar_names_from_the_environment() {
        // SAFETY: a variable only this test reads.
        unsafe { std::env::set_var("REDACT_TEST_ALLOW_ORG_Q", "fabrikamq") };
        let out = with_config(
            "dollar",
            "allow = [\"$REDACT_TEST_ALLOW_ORG_Q\", \"$REDACT_TEST_UNSET_Q\"]\n",
            "https://dev.azure.com/fabrikamq/x",
        )
        .unwrap();
        assert!(out.contains("/fabrikamq/"), "{out}");
    }

    #[test]
    fn a_pack_can_start_switched_off() {
        let d = tmp("offpack");
        std::fs::write(d.join("p.toml"), "schema_version = 1\nid = \"quiet\"\ndefault = false\n[[rules]]\nid = \"r\"\nregex = \"(zqxsecret[0-9]+)\"\nsecretGroup = 1\n").unwrap();
        std::fs::write(d.join("config.toml"), "import = [\"p.toml\"]\n").unwrap();
        std::fs::write(
            d.join("on.toml"),
            "import = [\"p.toml\"]\n[packs]\nenable = [\"quiet\"]\n",
        )
        .unwrap();
        let load = |c: &str| {
            pack::load(&pack::Options {
                files: vec![],
                builtin: false,
                user: true,
                config: Some(d.join(c)),
                env_files: vec![],
                command: None,
                cwd: None,
                host: Some("h".into()),
            })
            .unwrap()
        };
        let (off, on) = (load("config.toml"), load("on.toml"));
        std::fs::remove_dir_all(&d).unwrap();
        assert!(scan("zqxsecret42", &off).unwrap().is_empty());
        assert_eq!(scan("zqxsecret42", &on).unwrap().len(), 1);
    }

    #[test]
    fn a_url_password_is_a_password_not_an_email() {
        let text = "postgres://billing:Tr0ub4dor-horse@db.example.com/prod";
        let out = azure(text);
        assert!(out.contains("billing:[SECRET-…]@db.example.com"), "{out}");
        for (text, gone) in [
            ("email:ada@fabrikamq.example", "ada@"),
            ("<a href=\"mailto:ada@fabrikamq.example\">", "ada@"),
            ("ada@fabrikamq.example,bob@fabrikamq.example", "bob@"),
            ("git clone ada@fabrikamq.example:repo", "ada@"),
        ] {
            let out = azure(text);
            assert!(!out.contains(gone), "{text:?} -> {out}");
        }
    }

    #[test]
    fn values_already_hidden_or_too_short_stay() {
        for kept in [
            "password: ********",
            "token=[REDACTED:secret.assignment]",
            "if (token == null) return;\n",
            "Authorization: token abc",
            "pwd: 0\n",
            "password: Ab3$x\n",
            "write to someone@example.com\n",
            "mail ops@docs.example.org or a@b.example.net",
        ] {
            assert_eq!(azure(kept), kept, "a non-secret was hidden");
        }
        for (text, gone) in [
            (
                "Authorization: token 0123456789abcdef0123",
                "0123456789abcdef",
            ),
            ("pwd: hunter22\n", "hunter22"),
            ("token=REDACTEDbutReal99", "REDACTEDbutReal99"),
            ("write to ada@notexample.com", "ada@"),
            ("write to ada@example.com.evil.io", "ada@"),
        ] {
            let out = azure(text);
            assert!(!out.contains(gone), "{text:?} -> {out}");
        }
    }

    #[test]
    fn paging_cursors_stay_but_tokens_beside_them_do_not() {
        for kept in [
            "continuationToken: abc123def456\n",
            "next_token: abc123def456\n",
            r#"{"nextPageToken": "abc123def456"}"#,
            "{'pageToken': 'abc123def456'}",
            "NextToken=abc123def456",
            "page-token: abc123def456\n",
            "x-ms-continuationtoken: abc123def456\n",
            "- name: nextPageToken\n  value: abc123def456\n",
            "nextLink: https://api.example.com/items?continuationToken=abc123def456\n",
            r#"{"name": "continuationToken", "value": "abc123def456"}"#,
            r#"{"Name": "NextPageToken", "Value": "abc123def456"}"#,
            "{\n  \"name\": \"next_token\",\n  \"value\": \"abc123def456\"\n}\n",
        ] {
            assert_eq!(azure(kept), kept, "a paging cursor was hidden");
        }
        for (text, gone) in [
            ("accessToken: Zq8vR2mK9pL4xW\n", "Zq8vR2mK9pL4xW"),
            ("refresh_token=Zq8vR2mK9pL4xW", "Zq8vR2mK9pL4xW"),
            ("x-api-token: Zq8vR2mK9pL4xW\n", "Zq8vR2mK9pL4xW"),
            ("apiToken: nextToken=Zq8vR2mK9pL4xW", "Zq8vR2mK9pL4xW"),
            (
                "nextPageToken: x accessToken: Zq8vR2mK9pL4xW",
                "Zq8vR2mK9pL4xW",
            ),
            (
                r#"{"nextPageToken": "abc123def456", "accessToken": "Zq8vR2mK9pL4xW"}"#,
                "Zq8vR2mK9pL4xW",
            ),
            (
                r#"{"name": "accessToken", "value": "Zq8vR2mK9pL4xW"}"#,
                "Zq8vR2mK9pL4xW",
            ),
            (
                r#"{"name": "client_secret", "value": "Zq8vR2mK9pL4xW"}"#,
                "Zq8vR2mK9pL4xW",
            ),
            (
                r#"[{"name": "nextPageToken", "value": "abc123def456"}, {"name": "accessToken", "value": "Zq8vR2mK9pL4xW"}]"#,
                "Zq8vR2mK9pL4xW",
            ),
        ] {
            let out = azure(text);
            assert!(!out.contains(gone), "{text:?} -> {out}");
        }
    }

    #[test]
    fn a_tag_is_never_hidden_again() {
        let loaded = pack::load(&pack::Options {
            files: vec![],
            builtin: true,
            user: false,
            config: None,
            env_files: vec![],
            command: None,
            cwd: None,
            host: None,
        })
        .unwrap();
        for text in [
            r#"[{"name": "DB_PASSWORD", "value": "[SECRET-0a1b2c3d]"}]"#,
            "- name: api-token\n  value: [SECRET-0a1b2c3d]\n",
            "password: [SECRET-0a1b2c3d]\n",
        ] {
            assert!(scan(text, &loaded).unwrap().is_empty(), "{text:?}");
        }
    }

    /// The built-in packs with `pii` switched on, loaded once.
    fn pii(text: &str) -> String {
        static LOADED: OnceLock<pack::Loaded> = OnceLock::new();
        let loaded = LOADED.get_or_init(|| {
            let d = tmp("pii");
            std::fs::write(d.join("config.toml"), "[packs]\nenable = [\"pii\"]\n").unwrap();
            let l = pack::load(&pack::Options {
                files: vec![],
                builtin: true,
                user: true,
                config: Some(d.join("config.toml")),
                env_files: vec![],
                command: None,
                cwd: None,
                host: Some("test-host".into()),
            });
            std::fs::remove_dir_all(&d).unwrap();
            l.unwrap()
        });
        mask(
            text,
            &scan(text, loaded).unwrap(),
            &mut Tagger::new(None).unwrap(),
        )
    }

    /// `card` with its last digit replaced so it passes the Luhn check:
    /// fake gives real issuer prefixes and lengths but random check digits.
    fn luhn_digit(card: String) -> String {
        let body = &card[..card.len() - 1];
        let sum: u32 = body
            .chars()
            .rev()
            .map(|c| c.to_digit(10).unwrap())
            .enumerate()
            .map(|(i, d)| {
                if i % 2 == 0 {
                    2 * d - if d > 4 { 9 } else { 0 }
                } else {
                    d
                }
            })
            .sum();
        format!("{body}{}", (10 - sum % 10) % 10)
    }

    /// A random IBAN with correct check digits, in groups of four when `spaced`.
    fn iban(rng: &mut fake::rand::rngs::StdRng, spaced: bool) -> String {
        use fake::RngExt;
        let abc = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
        let country = ["GB", "DE", "FR", "NL", "ES"][rng.random_range(0..5)];
        let bban: String = (0..18)
            .map(|_| abc[rng.random_range(0..abc.len())] as char)
            .collect();
        let rem = format!("{bban}{country}00").chars().fold(0u32, |r, c| {
            let n = c.to_digit(36).unwrap();
            if n < 10 {
                (r * 10 + n) % 97
            } else {
                (r * 100 + n) % 97
            }
        });
        let plain = format!("{country}{:02}{bban}", 98 - rem);
        if !spaced {
            return plain;
        }
        let chars: Vec<char> = plain.chars().collect();
        chars
            .chunks(4)
            .map(|c| c.iter().collect::<String>())
            .collect::<Vec<_>>()
            .join(" ")
    }

    #[test]
    fn pii_is_off_until_enabled() {
        let text = "Call +44 20 7946 0958 or pay with 4111 1111 1111 1111 from 192.0.2.10";
        assert_eq!(azure(text), text);
        let out = pii(text);
        assert!(
            !out.contains("7946") && !out.contains("4111") && !out.contains("192.0.2.10"),
            "{out}"
        );
    }

    /// A random US Social Security number: no 000, 666 or 9xx area, no 00 group, no 0000 serial.
    fn ssn(rng: &mut fake::rand::rngs::StdRng) -> String {
        use fake::RngExt;
        let area = loop {
            let a = rng.random_range(1..900);
            if a != 666 {
                break a;
            }
        };
        format!(
            "{area:03}-{:02}-{:04}",
            rng.random_range(1..100),
            rng.random_range(1..10000)
        )
    }

    /// A random UK National Insurance number, `QQ 12 34 56 C` when `spaced`.
    fn nino(rng: &mut fake::rand::rngs::StdRng, spaced: bool) -> String {
        use fake::RngExt;
        let first = b"ABCEGHJKLMNOPRSTWXYZ";
        let second = b"ABCEGHJKLMNPRSTWXYZ";
        let pick = |rng: &mut fake::rand::rngs::StdRng, set: &[u8]| {
            set[rng.random_range(0..set.len())] as char
        };
        let (a, b) = (pick(rng, first), pick(rng, second));
        let d: Vec<u32> = (0..3).map(|_| rng.random_range(0..100)).collect();
        let end = pick(rng, b"ABCD");
        let sep = if spaced { " " } else { "" };
        format!(
            "{a}{b}{sep}{:02}{sep}{:02}{sep}{:02}{sep}{end}",
            d[0], d[1], d[2]
        )
    }

    #[test]
    fn pii_hides_generated_values() {
        use fake::Fake;
        use fake::faker::creditcard::en::CreditCardNumber;
        use fake::faker::internet::en::{IPv4, IPv6, MACAddress};
        use fake::faker::phone_number::{cy_gb, en, fr_fr, it_it, nl_nl};
        use fake::rand::SeedableRng;
        let mut rng = fake::rand::rngs::StdRng::seed_from_u64(7);
        // Each way a clue word sits on the value's line or the line before.
        let phone_clues = [
            "Phone: {}",
            "{\"homePhone\": \"{}\"}",
            "{} (mobile)",
            "phone:\n  - {}",
            "Call me on\n{}",
            "tel_no={}",
        ];
        let ssn_clues = ["SSN: {}", "{\"ssn\": \"{}\"}", "Social Security\n{}"];
        let nino_clues = [
            "NI number: {}",
            "{\"nino\": \"{}\"}",
            "National Insurance\n{}",
        ];
        for _ in 0..200 {
            // Ambiguous shapes: hidden beside a clue word, shown without one.
            let clued: Vec<(&str, String, &[&str], &str)> = vec![
                (
                    "en phone",
                    en::PhoneNumber().fake_with_rng(&mut rng),
                    &phone_clues,
                    "[PHONE-",
                ),
                (
                    "en cell",
                    en::CellNumber().fake_with_rng(&mut rng),
                    &phone_clues,
                    "[PHONE-",
                ),
                (
                    "fr phone",
                    fr_fr::PhoneNumber().fake_with_rng(&mut rng),
                    &phone_clues,
                    "[PHONE-",
                ),
                (
                    "fr cell",
                    fr_fr::CellNumber().fake_with_rng(&mut rng),
                    &phone_clues,
                    "[PHONE-",
                ),
                (
                    "uk phone",
                    cy_gb::PhoneNumber().fake_with_rng(&mut rng),
                    &phone_clues,
                    "[PHONE-",
                ),
                (
                    "it phone",
                    it_it::PhoneNumber().fake_with_rng(&mut rng),
                    &phone_clues,
                    "[PHONE-",
                ),
                (
                    "nl cell",
                    nl_nl::CellNumber().fake_with_rng(&mut rng),
                    &phone_clues,
                    "[PHONE-",
                ),
                ("ssn", ssn(&mut rng), &ssn_clues, "[NATIONAL-ID-"),
                ("nino", nino(&mut rng, false), &nino_clues, "[NATIONAL-ID-"),
                (
                    "spaced nino",
                    nino(&mut rng, true),
                    &nino_clues,
                    "[NATIONAL-ID-",
                ),
            ];
            for (kind, v, clues, tag) in clued {
                // An extension after the number ("x123") is not part of it.
                let v = v.split(" x").next().unwrap();
                // fake's Cardiff format `029 #### ######` has two digits too many.
                if v.starts_with("029 ") {
                    continue;
                }
                for clue in clues {
                    let out = pii(&clue.replace("{}", v));
                    assert!(
                        !out.contains(v),
                        "{kind} {v:?} in {clue:?} still shows: {out}"
                    );
                }
                // A card or IBAN rule may still take the digits; the shape rule may not.
                for text in [format!("Use {v} today."), format!("Phone list\n\n{v}")] {
                    let out = pii(&text);
                    assert!(
                        !out.contains(tag),
                        "{kind} {v:?} hidden with no clue: {out}"
                    );
                }
            }
            // Unambiguous shapes: hidden with no clue word at all.
            let bare: Vec<(&str, String)> = vec![
                (
                    "card",
                    luhn_digit(CreditCardNumber().fake_with_rng(&mut rng)),
                ),
                ("ipv4", IPv4().fake_with_rng(&mut rng)),
                ("ipv6", IPv6().fake_with_rng(&mut rng)),
                ("mac", MACAddress().fake_with_rng(&mut rng)),
                ("iban", iban(&mut rng, false)),
                ("spaced iban", iban(&mut rng, true)),
            ];
            for (kind, v) in bare {
                let out = pii(&format!("Use {v} today."));
                assert!(!out.contains(&v), "{kind} {v:?} still shows: {out}");
            }
        }
    }

    #[test]
    fn pii_leaves_lookalikes_alone() {
        use fake::Fake;
        use fake::faker::filesystem::en::Semver;
        use fake::rand::SeedableRng;
        for text in [
            "started at 12:30:45 on 2026-11-14",
            "card 4111 1111 1111 1112 fails the Luhn check",
            "GB00WEST12345698765432 fails the mod-97 check",
            "order 1234567890123 and build 20261114",
            "telemetry: 2026-11-14 10:30, cells: 1234567, mobileAppVersion: 1.2.3.4567",
            // Each of these was hidden before phone, SSN and NINO rules needed a clue word.
            "+2026 11 14\n+100 200 300 400\n+12025550143",
            "order 123-456-7890, Order #555 010 0199",
            "build 0123 456 789, ref 07700 900123",
            "hexdump: 01 23 45 67 89 ab",
            "part 123-45-6789 in bin AB 12 34 56 C",
            "phone firmware 2.10.3, build 20261114",
        ] {
            assert_eq!(pii(text), text);
        }
        // A clue word reaches one line down, not three.
        let out = pii("phone: 555-010-0199\n\n\norder: 555-010-0200");
        assert!(
            !out.contains("0199") && out.contains("order: 555-010-0200"),
            "{out}"
        );
        let mut rng = fake::rand::rngs::StdRng::seed_from_u64(7);
        for _ in 0..200 {
            let v: String = Semver().fake_with_rng(&mut rng);
            let text = format!("Phone app {v} released");
            assert_eq!(pii(&text), text);
        }
        // Epoch milliseconds pass the Luhn check one time in ten.
        for ms in (1_731_542_400_000u64..).step_by(86_400_123).take(50) {
            let text = format!("\"createdAt\": {ms}");
            assert_eq!(pii(&text), text);
        }
    }

    #[test]
    fn pii_hides_values_side_by_side() {
        for (text, gone) in [
            ("10.0.0.1 10.0.0.2", "10.0.0.2"),
            ("10.0.0.1\n10.0.0.2", "10.0.0.2"),
            ("Phone: +44 20 7946 0958\n+44 20 7946 0959", "0959"),
            ("tel 555-010-0199 555-010-0198", "0198"),
            ("SSNs 123-45-6789 123-45-6788", "6788"),
        ] {
            let out = pii(text);
            assert!(!out.contains(gone), "{text:?} -> {out}");
        }
        let out = pii("\"phoneNumber\": \"+1 555 010 0199\", \"fax_no\": \"0207 946 0958\"");
        assert!(!out.contains("0199") && !out.contains("0958"), "{out}");
    }

    #[test]
    fn a_context_rule_hides_only_beside_its_clue_words() {
        let d = tmp("context");
        let path = d.join("c.toml");
        std::fs::write(&path, "schema_version = 1\nid = \"c\"\n[[rules]]\nid = \"r\"\nregex = '\\b([0-9]{6})\\b'\nsecretGroup = 1\ncontext = [\"Badge\", \"pass no\"]\n").unwrap();
        let loaded = only(std::slice::from_ref(&path)).unwrap();
        let run = |t: &str| {
            mask(
                t,
                &scan(t, &loaded).unwrap(),
                &mut Tagger::new(None).unwrap(),
            )
        };
        for t in [
            "badge 123456",
            "BADGE:\n123456",
            "staffBadge=123456",
            "pass no. 123456",
        ] {
            assert!(!run(t).contains("123456"), "{t:?}");
        }
        // Not whole words, or too far away.
        let far = format!("badge {}123456", "word ".repeat(25));
        for t in [
            "badges 123456",
            "rebadge 123456",
            "badge\n\n123456",
            "123456",
            &far,
        ] {
            assert_eq!(run(t), t);
        }
        std::fs::write(&path, "schema_version = 1\nid = \"c\"\n[[rules]]\nid = \"r\"\nregex = 'a'\ncontext = [\" \"]\n").unwrap();
        let err = only(std::slice::from_ref(&path)).err().unwrap();
        std::fs::remove_dir_all(&d).unwrap();
        assert!(err.contains("c.toml") && err.contains("context"), "{err}");
    }
}
