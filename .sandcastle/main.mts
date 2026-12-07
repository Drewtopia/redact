// Sequential Reviewer — implement-then-review loop
//
// This template drives a two-phase workflow per issue:
//   Phase 1 (Implement): An agent picks an open issue, works on it
//                        on a dedicated branch, commits the changes, and signals
//                        completion.
//   Phase 2 (Review):    A second agent reviews the branch diff and either
//                        approves it or makes corrections directly on the branch.
//
// Both phases share a single sandbox created via createSandbox(), so the
// implementer and reviewer work on the same explicit branch.
//
// The outer loop repeats up to MAX_ITERATIONS times, processing one issue per
// iteration and stopping early once the backlog is exhausted (an implement
// phase that produces no commits).
//
// Usage, from the repo root:
//   npm --prefix .sandcastle run build-image   (once, and after rust-toolchain.toml changes)
//   npm --prefix .sandcastle run sandcastle
// The agent needs CLAUDE_CODE_OAUTH_TOKEN and GH_TOKEN in the environment, set any way you like.
// With fnox and the maintainer's 1Password items, fnox.toml sets both:
//   fnox exec -- npm --prefix .sandcastle run sandcastle
// Sandcastle's Node deps live in .sandcastle/package.json so the Rust project stays Node-free.
// The agent runs in the Docker image .sandcastle/Dockerfile builds, so nothing depends on the host's tools.

import * as sandcastle from "@ai-hero/sandcastle";
import { docker } from "@ai-hero/sandcastle/sandboxes/docker";
import { execFileSync } from "node:child_process";

// ---------------------------------------------------------------------------
// Configuration
// ---------------------------------------------------------------------------

// Maximum number of implement→review cycles to run before stopping.
// Each cycle works on one issue. Raise this to process more issues per run.
const MAX_ITERATIONS = 10;

// Named here, not derived from the folder name, so every worktree of the repo uses one image.
const IMAGE_NAME = "sandcastle:redact";

// Sandcastle passes on only the variables .sandcastle/.env names, so hand the tokens
// straight to the sandbox. Stop before any agent starts if one is missing.
const TOKENS = Object.fromEntries(
  ["CLAUDE_CODE_OAUTH_TOKEN", "GH_TOKEN"].map((name) => {
    const value = process.env[name];
    if (!value) {
      throw new Error(`${name} is not set. Set it in the environment, or run under fnox exec (see fnox.toml).`);
    }
    return [name, value];
  }),
);

// Agents never close an issue, so an issue stays open while its branch waits for
// review. Read the "Closes #N" lines on the agent branches, local or pushed, not yet
// merged here, so the issue list leaves those issues out, in this run and in later ones.
const claimedIssues = () => {
  const log = execFileSync(
    "git",
    [
      "log",
      "--branches=agent/sandcastle-*",
      "--remotes=origin/agent/sandcastle-*",
      "--not",
      "HEAD",
      "--format=%B",
    ],
    { encoding: "utf8" },
  );
  const numbers = [...log.matchAll(/^(?:closes|fixes|resolves) #(\d+)/gim)].map((m) =>
    Number(m[1]),
  );
  return [...new Set(numbers)].sort((a, b) => a - b);
};

// ---------------------------------------------------------------------------
// Main loop
// ---------------------------------------------------------------------------

for (let iteration = 1; iteration <= MAX_ITERATIONS; iteration++) {
  console.log(`\n=== Iteration ${iteration}/${MAX_ITERATIONS} ===\n`);

  // Generate a unique branch name for this iteration.
  const branch = `agent/sandcastle-${Date.now()}`;

  // Create a single sandbox that both the implementer and reviewer share.
  // This gives both agents a real, named branch that persists across phases.
  const sandbox = await sandcastle.createSandbox({
    branch,
    sandbox: docker({ imageName: IMAGE_NAME, env: TOKENS }),
  });

  try {
    // -----------------------------------------------------------------------
    // Phase 1: Implement
    //
    // An agent picks the next open issue, writes the
    // implementation (using RGR: Red → Green → Repeat → Refactor), and
    // commits the result.
    //
    // The agent signals completion via <promise>COMPLETE</promise> when done.
    // -----------------------------------------------------------------------
    // One iteration so each outer pass implements a single issue on its own
    // branch, then hands it to the reviewer. A higher value lets the agent
    // drain the whole backlog onto this one branch in a single pass, which
    // defeats the per-issue review.
    const implement = await sandbox.run({
      name: "implementer",
      maxIterations: 1,
      agent: sandcastle.claudeCode("claude-opus-5-5"),
      promptFile: "./.sandcastle/implement-prompt.md",
      promptArgs: {
        CLAIMED_ISSUES: claimedIssues().join(","),
      },
    });

    if (!implement.commits.length) {
      // No commits means the backlog is empty or every remaining issue is
      // blocked — there is nothing left to implement or review, so stop.
      console.log("Implementation agent made no commits. Stopping.");
      break;
    }

    console.log(`\nImplementation complete on branch: ${branch}`);
    console.log(`Commits: ${implement.commits.length}`);

    // -----------------------------------------------------------------------
    // Phase 2: Review
    //
    // A second agent reviews the diff of the branch produced by
    // Phase 1. It uses the {{BRANCH}} prompt argument to inspect the right
    // branch, and either approves or makes corrections directly on the branch.
    // -----------------------------------------------------------------------
    await sandbox.run({
      name: "reviewer",
      maxIterations: 1,
      agent: sandcastle.claudeCode("claude-opus-5-5"),
      promptFile: "./.sandcastle/review-prompt.md",
      promptArgs: {
        BRANCH: branch,
      },
    });

    console.log("\nReview complete.");
  } finally {
    await sandbox.close();
  }
}

console.log("\nAll done.");
