# Writing a pack

Save a pack as a `.toml` file in `~/.config/redact/packs/`, or `import` it from your config. This example hides customer IDs and account owners in a billing API's JSON:

```toml
# ~/.config/redact/packs/acme.toml
schema_version = 1
id = "acme.billing"
description = "Customer IDs and account owners in the Acme billing API"
keywords = ["customerid", "accountid"]   # the pack only runs when one of these appears

[[rules]]
id = "customer-id"
description = "A customer ID: C- and six digits"
regex = '''"customerId"\s*:\s*"(C-[0-9]{6})"'''
secretGroup = 1
label = "ID"

[[rules]]
id = "account-owner"
description = "The owner of an account record"
regex = '''"owner"\s*:\s*"([^"]+)"'''
secretGroup = 1
label = "PERSON"
within = '''"accountId"\s*:'''
remember = "distinctive"
```

## Pick a pack id

Give your pack a dotted id, `<you>.<topic>`: `acme.billing`, `drew.customers`. Built-in pack ids never hold a dot, so a later built-in pack can't take your pack's name.

Two packs can't share an id. `[packs] enable`, `disable` and `pack:rule` name a pack by its id alone, so redact stops with an error naming both files:

```text
redact: pack id "identity" is used by built-in identity and ~/.config/redact/packs/identity.toml: give yours another id, such as "<you>.identity"
```

To replace a built-in pack, `disable` it and give yours another id. A pack file named twice, say in the packs folder and again in `import`, is an error too: name it in one place.

A dotted id works anywhere a pack is named. `disable = ["acme.billing:customer-id"]` switches off one rule, and `--explain` prints `acme.billing:customer-id`. In a `[labels]` table, quote it: `[labels."acme.billing"]`, since a bare dot makes a nested TOML table.

## Fields

### Pack

| Field | What it does |
| :- | :- |
| `schema_version` | Always `1` |
| `id` | The pack's name, shown by `redact packs` and `--explain`. Use a dotted `<you>.<topic>` name, such as `acme.billing`. See [Pick a pack id](#pick-a-pack-id) |
| `description` | One line on what the pack hides |
| `keywords` | The pack runs only when one of these appears, in any case. ASCII whitespace in a keyword is ignored when comparing, so formatting cannot skip a matching regex. A cheap test before any regex runs |
| `allow` | Values never to hide, such as public IDs |
| `default` | `false` makes the pack start switched off, for a user to turn on with `[packs] enable`. Defaults to `true` |

### Rule

| Field | What it does |
| :- | :- |
| `id` | The rule's name, shown by `--explain` |
| `description` | One line on what it finds |
| `regex` | Where to look, in Rust [`regex`](https://docs.rs/regex) syntax |
| `secretGroup` | The capture group to hide. `0`, the default, is the whole match |
| `label` | What the placeholder says. Defaults to `SECRET`. Pick a kind from [Labels](./#labels), not a name: a label shows in every placeholder. Letters and digits, starting with a letter, words joined by one `-` or `_`, and not `LITERAL`; anything else stops the pack loading |
| `within` | Run only inside a JSON object whose own fields match this regex, whatever their order and wherever nested objects sit |
| `withinKey` | Run only inside a JSON object that is the value of a key matching this regex, such as `'''^data$'''` for `"data": {…}`. With `within` too, the object must pass both |
| `except` | Leave a found value alone when the value matches this regex. See [Exceptions](#exceptions) |
| `exceptMatch` | Leave a find alone when the whole match matches this regex. See [Exceptions](#exceptions) |
| `remember` | Also hide the value everywhere else in the text: `"distinctive"` or `"any"`. See [Remember](#remember) |
| `keywords` | The rule runs only when one of these appears, with the same case and whitespace handling as pack keywords |
| `context` | Clue words. Hide a found value only when one of these is near it. See [Clue words](#clue-words) |
| `check` | Hide a found value only when it passes a check: `"luhn"` for card numbers, `"iban"` for the IBAN mod-97 check, `"not-a-name"` for a token that is not a camelCase name (words of 3+ letters cover under 70% of it), or `"not-code"` for a value that is not source code: a call (`getPassword()`), a type (`string`), a lookup (`process.env.API_KEY`) or a reference (<code v-pre>${{ secrets.NAME }}</code>). In quotes, or after `=` with no spaces around it, only a reference counts as code. Long runs of digits that are not cards stay visible |
| `entropy` | Hide a found value only when its Shannon entropy is above this many bits per character, as in gitleaks: `entropy = 3.5`. Equal is not enough. Random keys score near 4 or more, and words and repeated text score lower |
| `tests` | Sample inputs and what the rule hides in each. See [Rule tests](#rule-tests) |
| `matrix` | `false` for a rule that finds values only beside a name, so none of its tests is the bare value. Defaults to `true`. See [Rule tests](#rule-tests) |

### Exceptions

`except` tests the value. Use it for a reference such as `$TOKEN` or `<placeholder>`, which is not a secret. Rust's `regex` has no lookahead, so `except` is how a rule says "but not these".

`exceptMatch` tests the whole match, not just the value. Use it when the name decides. For example, the paging cursor in `nextPageToken: …` is not a secret, though `token` is in its name. Anchor the regex with `^`, so the value cannot trigger it.

With `within`, redact also tests `exceptMatch` against each JSON object's own fields, and skips an object it matches whole, such as `{"name": "nextPageToken", "value": …}`.

### Remember

- `"distinctive"` hides the value everywhere else when it reads as a name: it holds a space, `-`, `_`, `.`, a digit, or an inner capital.
- `"any"` hides any value that has a capital letter or 5 or more characters.

### Clue words

`context` lists clue words, as in Microsoft Presidio. redact hides a found value only when one of these words is on its line or the line before. Use it for shapes that mean nothing alone, such as `123-45-6789`: `context = ["ssn", "social security"]`.

Matching ignores case and takes whole words. `_`, `-`, and a camelCase hump count as word edges, so `phone` is found in `mobile_phone` and `homePhone`, but not in `phones`.

redact looks up to 100 bytes either side of where the value starts. That covers the shapes personal data comes in: `Phone: …`, `"homePhone": "…"`, `… (mobile)`, a YAML list under `phone:`, and a label on the line above. It misses a value further below its label, such as the rows under a table or CSV header. It can also hide too much: in `phone: …` followed by `order: 555-010-0200`, the order number reads as a phone number.

## Rule tests

Each `[[rules.tests]]` entry gives an `input` and `expect`, the list of values the rule hides in it. `expect = []` says the rule hides nothing there:

```toml
[[rules.tests]]
input = '{"customerId": "C-123456"}'
expect = ["C-123456"]

[[rules.tests]]
input = '{"customerId": "C-12"}'
expect = []
```

A test whose input is just its one value is also tried in each place a value turns up: on a line of its own, after a literal `\n`, in double and single quotes, after `=` and `: `, and as a JSON and a YAML value. The rule must hide it in all of them. With a letter straight before the value, the rule must not hide part of the longer word.

A rule that finds values only beside a name, such as `password: …`, has no bare value to try, so it sets `matrix = false`.

With every built-in pack on, each value a test expects must be hidden by that test's own rule, so a broader rule cannot hide a miss.

redact's own test suite runs the built-in packs' tests. It fails if a built-in rule has no test that hides a value, or has neither a bare-value test nor `matrix = false`. In a pack you write, redact checks the tests' fields when the pack loads, but does not run them.

## Regex syntax

redact uses Rust's `regex` crate, which runs in linear time, so no pattern can make a scan hang. The crate has no lookahead or lookbehind. Instead, capture the part to hide, and match what sits around it outside the group:

```toml
# not: (?<=tenantId": ")[0-9a-f-]{36}
regex = '''"tenantId"\s*:\s*"([0-9a-f-]{36})"'''
secretGroup = 1
```

Use `'''…'''` literal strings, so backslashes need no escaping.

## Check it

If a pack has bad TOML, a bad regex, a `secretGroup` the regex lacks, or an unknown field, redact stops with an error that names the file. Once the pack loads, list it and try a sample:

```sh
redact packs
printf '{"customerId": "C-123456"}' | redact scan --explain
```

## Test with fake values

Build test values that look real but are not. `Fabrikam`, `Contoso`, and `Northwind` are Microsoft's own made-up company names, and `example.com` is reserved for examples.

In this repo, a new secret-shaped value also carries a marker: `EXAMPLE`, `FAKE`, `Fabrikam`, `Contoso` or `Northwind`, anywhere in the value. The commit hooks scan added lines and pass a value with a marker; an unmarked one stops the commit as a possible real secret.

GitHub's own push protection still blocks a fake value in a format it scans for, such as a GitLab token (`glpat-`) or a GitHub token (`ghp_`), marker or not. The rejected push prints a link: open it, allow the value as used in tests, and push again.
