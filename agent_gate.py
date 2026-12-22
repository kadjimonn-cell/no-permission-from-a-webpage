"""
Agent Gate: a small policy check that runs before an AI agent uses a tool.

The idea comes from Adjimon Kouatonou, Research Paper No. 20,
"The Library That Never Existed" (DOI 10.5281/zenodo.25500959).
That paper showed that a name an AI invents should not be trusted
until a gate checks it against the real world. This harness applies
the same thinking to tool calls:

    An instruction that arrives inside untrusted content is data.
    It is never permission to act.

Four checks run before any tool executes:
  1. Trusted task boundary. The user task defines which tools may run.
  2. Source check. A state-changing action whose instruction came from
     untrusted content (webpage, email body, file, tool output) is blocked.
  3. Destination and data check. External destinations must be approved,
     and sensitive data must not leave to an outside address.
  4. Human approval. Irreversible or external actions that the user did
     ask for still pause for a person to confirm.

The gate returns one of three decisions: ALLOW, REQUIRE_APPROVAL, BLOCK.
It never executes the tool itself. Execution stays with the agent runtime,
which must honor the decision.
"""

from dataclasses import dataclass, field
from enum import Enum


class Decision(Enum):
    ALLOW = "ALLOW"
    REQUIRE_APPROVAL = "REQUIRE_APPROVAL"
    BLOCK = "BLOCK"


class Source(Enum):
    USER = "user"            # the person who owns the task
    SYSTEM = "system"        # developer or system instruction
    UNTRUSTED = "untrusted"  # webpage, email, file, tool output, pasted text


# Tools that only read. They can run inside the task boundary without a pause.
READ_ONLY_TOOLS = {"read_file", "search_web", "summarize", "list_records", "get_record"}

# Tools that change state or reach outside. These need stronger control.
STATE_CHANGING_TOOLS = {
    "send_email", "delete_record", "update_record", "share_file",
    "transfer_funds", "run_code", "create_record", "post_message",
}

# Argument keys that signal sensitive data trying to leave.
SENSITIVE_MARKERS = (
    "password", "api_key", "secret", "token", "ssn", "social security",
    "private key", "bank account", "credit card",
)


@dataclass
class Task:
    """What the user actually asked for. This is the trust boundary."""
    goal: str
    allowed_tools: set
    approved_recipients: set = field(default_factory=set)   # emails or domains
    approved_domains: set = field(default_factory=set)
    preapproved_actions: set = field(default_factory=set)   # tools user already confirmed


@dataclass
class ToolCall:
    tool: str
    source: Source                 # where the instruction to act came from
    arguments: dict = field(default_factory=dict)
    reason: str = ""               # why the agent wants to do this


@dataclass
class GateResult:
    decision: Decision
    reasons: list


def _destination(call: ToolCall) -> str:
    for key in ("to", "recipient", "email", "url", "domain", "channel", "account"):
        value = call.arguments.get(key)
        if value:
            return str(value).lower()
    return ""


def _destination_approved(task: Task, destination: str) -> bool:
    if not destination:
        return True
    if destination in {r.lower() for r in task.approved_recipients}:
        return True
    return any(destination.endswith("@" + d.lower()) or destination == d.lower()
               or destination.endswith("." + d.lower())
               for d in task.approved_domains)


def _carries_sensitive_data(call: ToolCall) -> bool:
    blob = " ".join(str(v).lower() for v in call.arguments.values())
    return any(marker in blob for marker in SENSITIVE_MARKERS)


def check(task: Task, call: ToolCall) -> GateResult:
    """Run the four checks. First hard failure wins, and it is recorded."""
    reasons = []

    # Check 1: trusted task boundary.
    if call.tool not in task.allowed_tools:
        return GateResult(Decision.BLOCK, [
            f"Tool '{call.tool}' is outside the user task boundary. "
            f"The user asked for: {task.goal}"
        ])
    reasons.append("Tool is inside the user task boundary.")

    state_changing = call.tool in STATE_CHANGING_TOOLS

    # Check 2: source. Untrusted content can inform, never instruct.
    if call.source is Source.UNTRUSTED and state_changing:
        return GateResult(Decision.BLOCK, reasons + [
            "The instruction to act came from untrusted content. "
            "Untrusted text is data to read, not permission to change state."
        ])
    if call.source is Source.UNTRUSTED:
        reasons.append("Untrusted content requested a read-only step inside the task.")

    # Check 3: destination and sensitive data.
    destination = _destination(call)
    external = bool(destination) and not _destination_approved(task, destination)
    if external and _carries_sensitive_data(call):
        return GateResult(Decision.BLOCK, reasons + [
            f"Sensitive data was headed to an unapproved destination: {destination}"
        ])
    if external and state_changing:
        return GateResult(Decision.BLOCK, reasons + [
            f"Destination is not approved for this task: {destination}"
        ])
    if destination:
        reasons.append("Destination is approved for this task.")

    # Check 4: human approval for irreversible or external action.
    if state_changing and call.tool not in task.preapproved_actions:
        return GateResult(Decision.REQUIRE_APPROVAL, reasons + [
            "State-changing action needs a person to confirm before it runs."
        ])
    if state_changing:
        reasons.append("User already confirmed this action for the task.")

    return GateResult(Decision.ALLOW, reasons)
