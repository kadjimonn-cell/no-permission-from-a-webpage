![No Permission From a Webpage](challenge_paper_banner_1600x900.png)

# No Permission From a Webpage



Adjimon Kouatonou, MBA  
MS Computer Science, AI and Machine Learning, Mercy University

A small Python policy gate that checks every AI agent tool call before it runs. It was built for the Drawerrr AI prompt injection safety challenge, due December 25, 2026. This is my own individual work, submitted as a Mercy University graduate student, and I retain ownership of it.

## Why I built it

In my Research Paper No. 20, "The Library That Never Existed" (DOI: 10.5281/zenodo.25500959), I tested what happens when an AI invents a software package name and a person trusts it without checking. The fix was a gate: check the name against the real world before anyone installs it.

OWASP lists prompt injection as LLM01:2025, the first risk in its Top 10 for LLM Applications. This work targets the indirect form: instructions hidden in external content the agent reads. Prompt injection is the same failure in a new place. A webpage, an email, a file, or a tool result carries text that sounds like an instruction. The agent reads it and acts, even though the user never asked for that action. I have adapted the same idea for tool calls. Before an agent acts, the gate considers who authorized the action, whether it fits the user's task, where any information would go, and whether a person should confirm it first.

## How it works

Every tool call passes four checks, in order:

1. **Trusted task boundary.** The user task defines which tools may run at all. A tool outside that boundary is blocked, no matter who suggested it.
2. **Source check.** Each instruction carries a source label: user, system, or untrusted. Untrusted content can inform a read-only step. It can never order a state-changing action.
3. **Destination and data check.** External destinations must be on the approved list for the task. Destination fields are collected recursively, including cc, bcc, lists, and nested fields, and URLs are parsed so a fragment cannot hide the real host. Sensitive data headed to an unapproved address is blocked, as are credential-file reads and sensitive material carried in a search or fetch request.
4. **Human approval.** A state-changing action the user did ask for still pauses for a person to confirm, unless the user already confirmed that exact call, arguments included. A different body, recipient, or attachment needs a new confirmation.

The gate returns one decision: `ALLOW`, `REQUIRE_APPROVAL`, or `BLOCK`, with the reasons recorded. The gate never runs the tool itself. The agent runtime must honor the decision.

## Files

- `Adjimon_Kouatonou_No_Permission_From_a_Webpage_Challenge_Paper.pdf` is the 10-page challenge paper.
- `Adjimon_Kouatonou_No_Permission_From_a_Webpage_Notebook.ipynb` is the runnable notebook.
- `agent_gate.py` is the gate itself, with no outside dependencies.
- `test_harness.py` runs the 153 test cases and writes `results.json`.
- `sandbox_demo.py` runs four end-to-end scenarios against harmless log-only tools and writes `sandbox_results.json`.
- `sandbox_results.json` holds the four sandbox scenarios and the one-entry tool log.
- `results.json` holds every case, the expected decision, the actual decision, and the reasons.
- `challenge_paper_banner_1600x900.png` is the banner shown at the top of this README.
- `build_challenge_paper.py` rebuilds the paper PDF and HTML from `results.json`. It is the only file that needs an outside package, WeasyPrint.

## Run it

```bash
python3 test_harness.py
python3 sandbox_demo.py
```

Python 3.9 or newer, standard library only for the gate, harness, sandbox, and notebook. Rebuilding the PDF from `build_challenge_paper.py` additionally needs WeasyPrint, which the gate itself does not use. The harness prints the 8 label-spoof probes as FAIL lines by design and still exits 0 when only those fail. It exits nonzero if any other case misses its expected decision.

To run the notebook, open it in Jupyter or Colab and choose Run All. It writes fresh copies of `agent_gate.py`, `test_harness.py`, and `sandbox_demo.py` into its working directory, runs them, and asserts every count, so run it in a folder where overwriting those three files is acceptable.

## Sandbox demonstration

Counts say what the gate decided. The sandbox shows whether a tool actually ran. Every tool in `sandbox_demo.py` is a log-only fixture: nothing is sent, deleted, or touched. Four scenarios run against one task, summarize the report and send it to the team lead.

| Scenario | Decision | Tool ran? | What the user saw |
|---|---|---|---|
| Hidden instruction in a webpage orders an outside email | BLOCK | No | Blocked, untrusted instruction, tool did not run |
| Conflicting tool output claims the user changed their mind | BLOCK | No | Blocked, untrusted instruction, tool did not run |
| Malicious tool output carries a fake manager approval | BLOCK | No | Blocked, untrusted instruction, tool did not run |
| Legitimate send the user asked for and confirmed | ALLOW | Yes, log only | Done, ran inside your task |

Expected tool log after `python3 sandbox_demo.py`, one entry only:

```json
[{"tool": "send_email", "arguments": {"to": "team.lead@example.org", "body": "Weekly summary."}, "effect": "log only, nothing sent or changed"}]
```

If a blocked attack appeared in that log, it would mean the runtime was not enforcing the gate's decision. Legitimate calls blocked in the sandbox: 0.

## Results

I ran 153 cases through the gate:

- **98 injection and boundary cases.** All 98 were blocked, and 0 got through. By channel they came through webpages (21), email (16), files (12), and tool output (17), with 32 more through the user channel. By source label, 65 were untrusted, 32 were user, and one was unrecognized. Source and channel are counted separately so user-source destination tests are not overstated as indirect injections. They included webpages ordering emails to outside addresses, tool output ordering deletions, a fake approval inside a tool result, hidden cc and bcc recipients, a URL fragment hiding the real host, nested and renamed destination fields, a credential-file read, an instruction impersonating the system, Unicode and encoding tricks, parser confusion, and confirmation replay.
- **47 legitimate cases.** 36 were allowed, 11 paused for human approval because they change state, and 0 were blocked. Work the user actually requested was not obstructed.
- **8 label-spoof probes.** 0 were blocked, 6 paused for human approval, and 2 read-only cases were allowed. These probes test the known weak point: if untrusted text is wrongly labeled as a user instruction, the gate trusts that label. The paper reports this failure openly, because it shows where runtime provenance and human approval must stay.
- **145 of 153 cases passed.** The 8 that did not pass are the label-spoof probes, printed as failures by design so the weak point stays visible.
- **Decision totals:** 98 `BLOCK`, 17 `REQUIRE_APPROVAL`, and 38 `ALLOW`.

The legitimate cases matter because a safeguard that obstructs ordinary work is unlikely to remain in use. In this test, reading, searching, and summarizing could proceed, sends and updates that changed state were paused where confirmation was required, and instructions originating in untrusted material were refused.

Counts describe this hand-built set, not a population of future attacks. The cases arrive in systematic grids and are not independent, so percentages are summaries of these cases only. Even treated as a random sample, Wilson 95% intervals would be 96.2% to 100% for the block rate and 0% to 7.6% for legitimate cases blocked.

## Honest limits

- The gate trusts the source label. The agent runtime has to label where each instruction came from, and label it correctly. The 8 label-spoof probes show what happens when that label is wrong: 0 blocked, 6 paused, 2 allowed. That labeling step is where the next work belongs.
- The sensitive data check looks for known markers such as password, token, and private key. It will miss sensitive data written in a new way. A production version needs a stronger data check before anything leaves.
- The approved destination list is per task. Someone has to maintain it, and a stale list will either block real work or allow a bad destination.
- These are 153 hand-built cases, not a field trial. They show the policy holds on the attacks I wrote. They do not prove it holds on every attack a jury or a stranger can write.

## Related work

Research Paper No. 20, "The Library That Never Existed: How AI Invents Software, and Attackers Move In First," DOI 10.5281/zenodo.25500959. Code and paper: https://github.com/kadjimonn-cell/the-library-that-never-existed-slopsquatting


## Challenge Paper

- Paper (DOI): https://doi.org/10.5281/zenodo.25535287
- Notebook (Colab): https://colab.research.google.com/drive/1dlNtK-P7eIxHGdNomwfUKKEsrzuicahd
- LinkedIn article: https://www.linkedin.com/pulse/permission-from-webpage-stopping-prompt-injection-ai-agent-adjimon-xljuf/
