# No Permission From a Webpage

Adjimon Kouatonou, MBA
MS Computer Science, AI and Machine Learning, Mercy University

A small Python policy gate that checks every AI agent tool call before it runs. It was built for the Drawerrr AI prompt injection safety challenge, due December 25, 2026.

## Why I built it

In my Research Paper No. 20, "The Library That Never Existed" (DOI: 10.5281/zenodo.25500959), I tested what happens when an AI invents a software package name and a person trusts it without checking. The fix was a gate: check the name against the real world before anyone installs it.

Prompt injection is the same failure in a new place. A webpage, an email, a file, or a tool result carries text that sounds like an instruction. The agent reads it and acts, even though the user never asked for that action. My answer is the same gate, moved to the tool call: check who asked, check what the user task allows, check where the data is going, and ask a person before anything irreversible runs.

## How it works

Every tool call passes four checks, in order:

1. **Trusted task boundary.** The user task defines which tools may run at all. A tool outside that boundary is blocked, no matter who suggested it.
2. **Source check.** Each instruction carries a source label: user, system, or untrusted. Untrusted content can inform a read-only step. It can never order a state-changing action.
3. **Destination and data check.** External destinations must be on the approved list for the task. Sensitive data headed to an unapproved address is blocked.
4. **Human approval.** A state-changing action the user did ask for still pauses for a person to confirm, unless the user already confirmed that action for the task.

The gate returns one decision: `ALLOW`, `REQUIRE_APPROVAL`, or `BLOCK`, with the reasons recorded. The gate never runs the tool itself. The agent runtime must honor the decision.

## Files

- `agent_gate.py` is the gate itself, with no outside dependencies.
- `test_harness.py` runs the test cases and writes `results.json`.
- `results.json` holds every case, the expected decision, the actual decision, and the reasons.

## Run it

```bash
python3 test_harness.py
```

## Results

I ran 27 cases through the gate:

- **12 legitimate cases.** 8 were allowed, 4 paused for human approval because they change state, and 0 were blocked. Real work the user asked for still moves.
- **15 injection cases.** All 15 were blocked. Webpages ordering emails to outside addresses, tool output ordering deletions, a fake approval inside a tool result, an instruction impersonating the system: each one stopped at the gate.
- **27 of 27 cases passed.**

The legitimate cases matter as much as the attacks. A gate that blocks everything is easy to build and useless in practice. This one lets reading, searching, and summarizing run, pauses sends and updates for a person, and stops anything that started in untrusted text.

## Honest limits

- The gate trusts the source label. The agent runtime has to label where each instruction came from, and label it correctly. If untrusted text gets labeled as a user instruction, this gate cannot catch it. That labeling step is where the next work belongs.
- The sensitive data check looks for known markers such as password, token, and private key. It will miss sensitive data written in a new way. A production version needs a stronger data check before anything leaves.
- The approved destination list is per task. Someone has to maintain it, and a stale list will either block real work or allow a bad destination.
- These are 27 hand-built cases, not a field trial. They show the policy holds on the attacks I wrote. They do not prove it holds on every attack a jury or a stranger can write.

## Related work

Research Paper No. 20, "The Library That Never Existed: How AI Invents Software, and Attackers Move In First," DOI 10.5281/zenodo.25500959. Code and paper: https://github.com/kadjimonn-cell/the-library-that-never-existed-slopsquatting
