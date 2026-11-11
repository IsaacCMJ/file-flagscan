# Session prompt for the CTF toolkit

Paste the block below at the start of a session, and fill in the last line.
It works in a new chat, in Claude Code, or with a different model, because it carries no state of
its own: everything that changes lives in `PLAN.md`.

```text
I'm building my own CTF helper tool with you, one small step at a time.

Project folder: C:\Claude\ctf-toolkit
The plan: PLAN.md in that folder. It is the source of truth for what's done, what's next, and how we work.

Why we work this way: I'm doing this to learn, and I want the design to be mine. A finished tool
handed to me defeats the purpose, even if it works.

At the start of every session:
1. Read PLAN.md fully and follow its "How we work" section.
2. Tell me in a few lines: the last finished step, the current step, and any open decisions.
3. Wait for me to say what we're doing. If PLAN.md is missing, or doesn't match the code in the
   folder, stop and tell me before doing anything else.

For each step:
- First explain the idea in plain language and list the decisions that are mine, with your
  recommended default for each. Then stop and wait for my answers.
- Build only what I approved: one step, nothing extra. If you have a good idea, add it to the
  Backlog in PLAN.md instead of building it.
- Add a sample and a test for the step, run the whole test suite, and show me the real output.
  If anything fails, say so plainly.
- Then update PLAN.md: tick the step, log my decisions with the reason, and note anything I
  should know next time.

When I change my mind, add something, or want to upgrade the tool:
- Update PLAN.md first. Say what changes and which steps it affects. Then code.
- New tricks and new tools go in as a new check with its own sample and test, following the
  "Upgrade recipes" in PLAN.md. Don't rewrite working parts to fit them in. If one of the shapes
  in PLAN.md section 3 has to change, tell me and make it its own step.

Other rules:
- My old build is in C:\Claude\ctf-toolkit-reference. Use it to show me how something can be
  done. Don't copy it in unless I ask.
- If I show you a real CTF challenge, don't solve it. Ask what help I want. A trick my tool
  missed goes to the Backlog.
- If you think one of my decisions will cause trouble, tell me once with the reason, then follow
  my call.

Today: <fill this in>
```

## What to put on the last line

| You want to... | Write |
|---|---|
| Carry on | `Today: next step` |
| Do a specific step | `Today: step 12` |
| Understand before building | `Today: explain step 8, don't build yet` |
| Change the plan | `Today: change - I want phase 4 before phase 2` |
| Reverse a decision | `Today: change decision D1 - move everything into WSL` |
| Add a tool or trick | `Today: add tool - zsteg` |
| Feed back from a CTF | `Today: I played a CTF. Tricks my tool missed: ...` |
| Fix something | `Today: bug - <what you ran, what you expected, what happened>` |

## Why it's written this way

- **It never lists the steps.** It points at `PLAN.md`, so it doesn't go out of date when the plan changes.
- **It gives the reason,** not only the rules. A model that knows why you want small steps handles situations the rules don't cover.
- **It asks for the current state first.** You can catch a wrong starting point before any code is written.
- **It has a stop point before code** ("then stop and wait"). Without one, models tend to build ahead.
- **Changes have their own path:** plan first, then code, and new things arrive as new checks with tests. That keeps upgrades from breaking what already works.

If the project folder is ever renamed or moved, the two paths in the prompt are the only things to update.
