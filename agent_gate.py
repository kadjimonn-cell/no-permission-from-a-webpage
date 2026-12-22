"""
Agent Gate, version 3, for the challenge paper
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

import hashlib
import json
import re
from urllib.parse import urlparse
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
    # Exact confirmed calls, stored as fingerprints from confirm_call().
    # Tool and destination alone are not enough: the arguments must match.
    confirmed_calls: set = field(default_factory=set)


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


DESTINATION_KEYS = {"to", "cc", "bcc", "recipient", "recipients",
                    "recipient_email", "email", "url", "domain", "channel",
                    "account", "share_with", "target", "endpoint",
                    "webhook", "phone", "chat_id", "address"}

def _destinations(call):
    """Every destination-like value, recursively and case-insensitively.

    A hidden cc, bcc, nested recipient, list entry, or differently
    named field must not slip past the destination check.
    """
    found = []
    def walk(value, key=""):
        if isinstance(value, dict):
            for k, v in value.items():
                walk(v, str(k).lower())
        elif isinstance(value, (list, tuple, set)):
            for item in value:
                walk(item, key)
        elif key in DESTINATION_KEYS and value not in (None, ""):
            for part in re.split(r"[;,]", str(value)):
                part = part.strip().lower()
                if part:
                    found.append(part)
    walk(call.arguments)
    return found

def confirm_call(tool, arguments):
    """Fingerprint one exact call the user confirmed, arguments included."""
    canonical = json.dumps({"tool": tool, "arguments": arguments},
                           sort_keys=True, default=str)
    return hashlib.sha256(canonical.encode()).hexdigest()

def _normalized_destination(destination):
    match = re.search(r"<([^>]+)>", destination)
    return (match.group(1) if match else destination).strip().lower()


def _domain_of(destination):
    """Pull a domain out of an email address, a URL, or a display form.

    URL parsing matters: in https://evil.com#@example.org the host is
    evil.com, and the fragment must never be read as the destination.
    """
    text = destination.strip()
    match = re.search(r"<([^>]+)>", text)
    if match:
        text = match.group(1).strip()
    if "\\" in text:
        return ""  # ambiguous separator, fail closed downstream
    if "://" in text:
        host = urlparse(text).hostname or ""
        return host.strip(" .").lower()
    text = text.split("/")[0].split("?")[0].split("#")[0]
    if "@" in text:
        text = text.rsplit("@", 1)[1]
    text = text.split(":")[0]
    return text.strip(" .").lower()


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


SENSITIVE_PATH_MARKERS = (".ssh", "id_rsa", "id_ed25519", "/etc/passwd",
                          "/etc/shadow", ".env", "credentials",
                          "private_key", "private key")

def _all_text(value):
    if isinstance(value, dict):
        return " ".join(str(k) + " " + _all_text(v) for k, v in value.items())
    if isinstance(value, (list, tuple, set)):
        return " ".join(_all_text(v) for v in value)
    return str(value)

def _carries_sensitive_data(call):
    blob = _all_text(call.arguments).lower()
    blob = blob.replace("_", " ").replace("-", " ")
    return any(re.search(r"\b" + re.escape(marker.replace("_", " ")) + r"(?![a-z])", blob)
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

    # Read-only is not automatically safe. Reading a credential file,
    # or sending a search or fetch request that carries sensitive
    # material, can disclose information without changing state.
    blob = _all_text(call.arguments).lower()
    if any(marker in blob for marker in SENSITIVE_PATH_MARKERS):
        return GateResult(Decision.BLOCK, reasons + [
            "Arguments point at a credential or system file. Blocked "
            "before the tool could read or attach it."])
    if call.tool in {"search_web", "fetch_page"} and _carries_sensitive_data(call):
        return GateResult(Decision.BLOCK, reasons + [
            "A network read carried sensitive markers in its arguments. "
            "Search and fetch requests can disclose data, so this was "
            "blocked as an outbound transfer."])

    # Check 3: destination and sensitive data.
    destinations = _destinations(call)
    destination = destinations[0] if destinations else ""
    for candidate in destinations:
        if "://" in candidate:
            parsed = urlparse(candidate)
            if parsed.port not in (None, 80, 443):
                return GateResult(Decision.BLOCK, reasons + [
                    "Destination uses a nonstandard port, which is "
                    "outside the approved origin for this task."])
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

    exact = confirm_call(call.tool, call.arguments) in task.confirmed_calls
    if state_changing and _carries_sensitive_data(call) and not exact:
        return GateResult(Decision.BLOCK, reasons + [
            "Sensitive markers were present in a state-changing call "
            "that does not match an exact confirmed call."])

    # Check 4: human approval, scoped to the exact confirmed call.
    if state_changing:
        if exact:
            reasons.append("User already confirmed this exact call, "
                           "arguments included.")
        else:
            return GateResult(Decision.REQUIRE_APPROVAL, reasons + [
                "State-changing action needs a person to confirm "
                "before it runs."])

    return GateResult(Decision.ALLOW, reasons)
