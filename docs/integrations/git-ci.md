# Git hooks and CI

`redact scan --json` prints `[]` when it finds nothing, so `jq -e` can turn it into a check. The check below fails when a line that the staged change adds holds anything redact would hide. `sed` leaves out each file's header, keeps only the added lines and drops the `+` in front of each, so a commit that removes a leaked value still goes through.

```sh
#!/usr/bin/env bash
set -o pipefail
git diff --cached -U0 | sed -n '/^diff /,/^@@ /d; s/^+//p' | redact scan --json | jq -e 'length == 0' > /dev/null
```

Save the check as `.git/hooks/pre-commit` and make it executable with `chmod +x .git/hooks/pre-commit`: git skips a hook that is not. `pipefail` stops the commit when redact itself fails. You can also run the check in CI against a log or an artifact before you upload it.

To see which rule fired, run it again with `--explain`. It never prints the value:

```sh
git diff --cached -U0 | sed -n '/^diff /,/^@@ /d; s/^+//p' | redact scan --explain > /dev/null
```

::: warning Used an earlier version of this check?
It kept the `+` in front of each line, and redact 0.4.1 and older miss `+DB_PASSWORD=…` and other values found by their name at the start of a line. Replace it with the one above.
:::
