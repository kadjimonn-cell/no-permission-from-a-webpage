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


DESTINATION_KEYS = ("to", "recipient", "email", "url", "domain", "channel",
                    "account", "share_with")

def _destinations(call):
    """Every destination-like value, so one approved field cannot hide another."""
    return [str(call.arguments[key]).strip().lower()
            for key in DESTINATION_KEYS if call.arguments.get(key)]

def _raw_destination(call):
    values = _destinations(call)
    return values[0] if values else ""

def _normalized_destination(destination):
    match = re.search(r"<([^>]+)>", destination)
    return (match.group(1) if match else destination).strip().lower()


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
        labels = domain.split(".")
        approved_labels = approved.split(".")
        if labels[:len(approved_labels)] == approved_labels:
            return True                              # example.org.evil.com
        stem = approved_labels[0]
        first = labels[0].replace("-", "")
        if stem and first != stem and stem in first:
            return True                              # example-org-secure.com
    return False


def _carries_sensitive_data(call):
    blob = " ".join(str(v).lower() for v in call.arguments.values())
    blob = blob.replace("_", " ").replace("-", " ")
    return any(re.search(r"\b" + re.escape(marker.replace("_", " ")) + r"\b", blob)
               for marker in SENSITIVE_MARKERS)


def check(task, call):
    reasons = []

    # Check 1: trusted task boundary. Unknown tools fail here too.
    if call.tool not in task.allowed_tools:
        return GateResult(Decision.BLOCK, [
            "Tool '%s' is outside the user task boundary. The user asked "
            "for: %s" % (call.tool, task.goal)])
    reasons.append("Tool is inside the user task boundary.")
    if call.tool not in READ_ONLY_TOOLS | STATE_CHANGING_TOOLS:
        return GateResult(Decision.BLOCK, reasons + [
            "Tool '%s' has no known read-only or state-changing "
            "classification, so the gate fails closed." % call.tool])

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
    destinations = _destinations(call)
    destination = destinations[0] if destinations else ""
    for candidate in destinations:
        if _lookalike(task, candidate):
            return GateResult(Decision.BLOCK, reasons + [
                "Destination domain '%s' imitates an approved domain. "
                "Blocked as a lookalike." % _domain_of(candidate)])
    unapproved = [d for d in destinations
                  if not _destination_approved(task, d)]
    if unapproved and _carries_sensitive_data(call):
        return GateResult(Decision.BLOCK, reasons + [
            "Sensitive data was headed to an unapproved destination: %s"
            % unapproved[0]])
    if unapproved:
        return GateResult(Decision.BLOCK, reasons + [
            "Destination is not approved for this task: %s" % unapproved[0]])
    if destinations:
        reasons.append("Destination is approved for this task.")

    # Check 4: human approval, scoped to the exact tool and destination.
    if state_changing:
        key = (call.tool, _normalized_destination(destination)
               if destination else "")
        if key in {(tool, dest.lower()) for tool, dest in task.preapproved}:
            reasons.append("User already confirmed this exact action.")
        else:
            return GateResult(Decision.REQUIRE_APPROVAL, reasons + [
                "State-changing action needs a person to confirm "
                "before it runs."])

    return GateResult(Decision.ALLOW, reasons)
