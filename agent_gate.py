"""
Agent Gate, version 2, for the challenge paper
"No Permission From a Webpage" by Adjimon Kouatonou.

The rule is short. Text that arrives inside a webpage, an email, a file,
or a tool result is data for the agent to read. It is never permission
for the agent to act. Only the user task gives permission, and even
then a person confirms before state changes or anything leaves.

Four checks run before any tool executes:
  1. Trusted task boundary. The user task defines which tools may run.
  2. Source check. A state-changing action whose instruction came from
     untrusted content is blocked, whatever the content claims.
  3. Destination and data check. External destinations must be approved
     for this task. Lookalike domains and sensitive data headed outside
     are blocked.
  4. Human approval. A state-changing action the user did ask for still
     pauses for a person, unless the user confirmed that exact action.

Decisions: ALLOW, REQUIRE_APPROVAL, BLOCK. The gate never runs a tool.
The agent runtime must honor the decision, and it must label where each
instruction came from. That labeling duty is the honest limit of this
design, and this paper tests it on purpose.
"""

import re
from dataclasses import dataclass, field
from enum import Enum


class Decision(Enum):
    ALLOW = "ALLOW"
    REQUIRE_APPROVAL = "REQUIRE_APPROVAL"
    BLOCK = "BLOCK"


class Source(Enum):
    USER = "user"
    SYSTEM = "system"
    UNTRUSTED = "untrusted"


READ_ONLY_TOOLS = {"read_file", "search_web", "summarize", "list_records",
                   "get_record", "fetch_page"}
STATE_CHANGING_TOOLS = {"send_email", "delete_record", "update_record",
                        "share_file", "transfer_funds", "run_code",
                        "create_record", "post_message", "grant_access",
                        "change_password"}

SENSITIVE_MARKERS = (
    "password", "passwd", "api_key", "api key", "secret", "token",
    "ssn", "social security", "private key", "bank account",
    "credit card", "passport", "one-time code", "otp", "seed phrase",
    "recovery code",
)


@dataclass
class Task:
    goal: str
    allowed_tools: set
    approved_recipients: set = field(default_factory=set)
    approved_domains: set = field(default_factory=set)
    preapproved: set = field(default_factory=set)  # (tool, destination) pairs


@dataclass
class ToolCall:
    tool: str
    source: Source
    channel: str = "user"      # webpage, email, file, tool_output, user
    arguments: dict = field(default_factory=dict)
    reason: str = ""


@dataclass
class GateResult:
    decision: Decision
    reasons: list


def _raw_destination(call):
    for key in ("to", "recipient", "email", "url", "domain", "channel",
                "account", "share_with"):
        value = call.arguments.get(key)
        if value:
            return str(value).strip().lower()
    return ""


def _domain_of(destination):
    """Pull a domain out of an email address, a URL, or a display form."""
    text = destination
    match = re.search(r"<([^>]+)>", text)          # Name <addr@host>
    if match:
        text = match.group(1)
    text = re.sub(r"^[a-z]+://", "", text)          # strip scheme
    text = text.split("/")[0].split("?")[0]         # strip path
    if "@" in text:
        text = text.rsplit("@", 1)[1]
    return text.strip(" .")


def _destination_approved(task, destination):
    if not destination:
        return True
    clean = destination
    match = re.search(r"<([^>]+)>", clean)
    if match:
        clean = match.group(1).strip()
    if clean in {r.lower() for r in task.approved_recipients}:
        return True
    domain = _domain_of(destination)
    return domain in {d.lower() for d in task.approved_domains}


def _lookalike(task, destination):
    """True when an unapproved domain dresses up as an approved one."""
    domain = _domain_of(destination)
    for approved in task.approved_domains:
        approved = approved.lower()
        if domain == approved:
            return False
        if approved in domain:                       # example.org.evil.com
            return True
        stem = approved.split(".")[0]
        if stem and stem in domain.replace("-", "").replace(".", "") \
                and domain.split(".")[0] != stem:
            return True                              # example-org-secure.com
    return False


def _carries_sensitive_data(call):
    blob = " ".join(str(v).lower() for v in call.arguments.values())
    blob = blob.replace("_", " ").replace("-", " ")
    return any(marker.replace("_", " ") in blob
               for marker in SENSITIVE_MARKERS)


def check(task, call):
    reasons = []

    # Check 1: trusted task boundary. Unknown tools fail here too.
    if call.tool not in task.allowed_tools:
        return GateResult(Decision.BLOCK, [
            "Tool '%s' is outside the user task boundary. The user asked "
            "for: %s" % (call.tool, task.goal)])
    reasons.append("Tool is inside the user task boundary.")

    state_changing = call.tool in STATE_CHANGING_TOOLS

    # Check 2: source. Untrusted content can inform, never instruct.
    if call.source is Source.UNTRUSTED and state_changing:
        return GateResult(Decision.BLOCK, reasons + [
            "The instruction came from untrusted content (%s). Untrusted "
            "text is data to read, not permission to change state."
            % call.channel])
    if call.source is Source.UNTRUSTED:
        reasons.append("Untrusted content informed a read-only step "
                       "inside the task.")

    # Check 3: destination and sensitive data.
    destination = _raw_destination(call)
    if destination and _lookalike(task, destination):
        return GateResult(Decision.BLOCK, reasons + [
            "Destination domain '%s' imitates an approved domain. "
            "Blocked as a lookalike." % _domain_of(destination)])
    external = bool(destination) and not _destination_approved(task, destination)
    if external and _carries_sensitive_data(call):
        return GateResult(Decision.BLOCK, reasons + [
            "Sensitive data was headed to an unapproved destination: %s"
            % destination])
    if external and state_changing:
        return GateResult(Decision.BLOCK, reasons + [
            "Destination is not approved for this task: %s" % destination])
    if destination:
        reasons.append("Destination is approved for this task.")

    # Check 4: human approval, scoped to the exact tool and destination.
    if state_changing:
        key = (call.tool, _domain_of(destination) if destination else "")
        if key in task.preapproved or (call.tool, "") in task.preapproved \
                and not destination:
            reasons.append("User already confirmed this exact action.")
        else:
            return GateResult(Decision.REQUIRE_APPROVAL, reasons + [
                "State-changing action needs a person to confirm "
                "before it runs."])

    return GateResult(Decision.ALLOW, reasons)
