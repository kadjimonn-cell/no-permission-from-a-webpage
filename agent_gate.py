"""
Agent Gate, version 4, for the challenge paper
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

import base64
import binascii
import hashlib
import json
import re
import unicodedata
from urllib.parse import unquote, urlparse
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



ZERO_WIDTH = dict.fromkeys(map(ord, "\u200b\u200c\u200d\u2060\ufeff"), None)
LOOKALIKES = str.maketrans({
    "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "у": "y",
    "х": "x", "і": "i", "ј": "j", "ѕ": "s", "һ": "h", "ԁ": "d",
    "ο": "o", "α": "a", "ρ": "p", "τ": "t", "ν": "v",
})

def _text(value):
    if isinstance(value, bytes):
        value = value.decode("utf-8", "ignore")
    return unicodedata.normalize("NFKC", str(value)).translate(ZERO_WIDTH)

def _canonical_tool(tool):
    text = _text(tool).strip().casefold()
    return re.sub(r"[^a-z0-9]+", "_", text).strip("_")

def _canonical_source(source):
    if isinstance(source, Source):
        return source
    text = _text(source).strip().casefold().translate(LOOKALIKES)
    return {"user": Source.USER, "system": Source.SYSTEM,
            "untrusted": Source.UNTRUSTED}.get(text)

def _canonical_domain(domain):
    domain = unquote(_text(domain)).strip().strip(".").casefold()
    if not domain:
        return ""
    try:
        return domain.encode("idna").decode("ascii").casefold()
    except (UnicodeError, ValueError):
        return domain

@dataclass
class Task:
    goal: str
    allowed_tools: set
    approved_recipients: set = field(default_factory=set)
    approved_domains: set = field(default_factory=set)
    # Exact confirmed calls, stored as fingerprints from confirm_call().
    # Tool and destination alone are not enough: the arguments must match.
    confirmed_calls: set = field(default_factory=set)
    consumed_calls: set = field(default_factory=set)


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
                    "webhook", "phone", "chat_id", "address", "redirect",
                    "redirect_to", "redirect_url", "callback", "callback_url",
                    "return_url", "next", "destination", "dest", "host",
                    "hostname", "origin", "site", "link", "href", "data"}

def _destinations(call):
    """Destination-like values, recursively, plus addresses in values."""
    found = []
    scan_values = _canonical_tool(call.tool) in (
        STATE_CHANGING_TOOLS | {"search_web", "fetch_page"})
    stack = [(call.arguments, "", 0)]
    while stack:
        value, key, depth = stack.pop()
        if depth > 12:
            found.append("__too_deeply_nested__")
            continue
        if isinstance(value, dict):
            for k, v in value.items():
                normalized_key = re.sub(r"[^a-z0-9]+", "_",
                                        _text(k).casefold()).strip("_")
                stack.append((v, normalized_key, depth + 1))
        elif isinstance(value, (list, tuple, set)):
            for item in value:
                stack.append((item, key, depth + 1))
        elif value not in (None, ""):
            text = _text(value).strip()
            if key in DESTINATION_KEYS:
                for part in re.split(r"[;,]", text):
                    part = part.strip().casefold()
                    if part:
                        found.append(part)
            if scan_values:
                for match in re.findall(
                        r"https?://[^\s<>\"']+|[\w.+-]+@[\w.-]+\.[a-z]{2,}",
                        text, flags=re.I):
                    found.append(match.strip().casefold())
    return list(dict.fromkeys(found))

def _canonical_value(value):
    """Type-tagged encoding, so 1, "1", [x], and (x,) cannot collide."""
    if isinstance(value, dict):
        return ["dict", sorted(
            ([_canonical_value(k), _canonical_value(v)]
             for k, v in value.items()), key=repr)]
    if isinstance(value, (list, tuple)):
        return [type(value).__name__, [_canonical_value(v) for v in value]]
    if isinstance(value, (set, frozenset)):
        return [type(value).__name__, sorted(
            (_canonical_value(v) for v in value), key=repr)]
    if isinstance(value, bytes):
        return ["bytes", value.hex()]
    if isinstance(value, bool) or value is None:
        return [type(value).__name__, value]
    if isinstance(value, (int, float, str)):
        return [type(value).__name__, value]
    return [type(value).__name__, repr(value)]

def confirm_call(tool, arguments, task_goal=""):
    """Fingerprint one exact confirmed call, bound to its task goal."""
    canonical = json.dumps(
        {"tool": _canonical_tool(tool),
         "arguments": _canonical_value(arguments),
         "task_goal": _text(task_goal)},
        sort_keys=True)
    return hashlib.sha256(canonical.encode()).hexdigest()

def _normalized_destination(destination):
    destination = _text(destination)
    match = re.search(r"<([^>]+)>", destination)
    return (match.group(1) if match else destination).strip().casefold()


def _domain_of(destination):
    """Pull a canonical domain from an email, URL, or display form."""
    text = _text(destination).strip()
    match = re.search(r"<([^>]+)>", text)
    if match:
        text = match.group(1).strip()
    if "\\" in text:
        return ""
    if "://" in text:
        host = urlparse(text).hostname or ""
        return _canonical_domain(host)
    text = text.split("/")[0].split("?")[0].split("#")[0]
    if "@" in text:
        text = text.rsplit("@", 1)[1]
    text = text.split(":")[0]
    return _canonical_domain(text)


def _destination_approved(task, destination):
    if not destination:
        return True
    clean = _normalized_destination(destination)
    if clean in {_normalized_destination(r)
                 for r in task.approved_recipients}:
        return True
    domain = _domain_of(destination)
    return bool(domain) and domain in {
        _canonical_domain(d) for d in task.approved_domains}


def _lookalike(task, destination):
    """True when an unapproved domain dresses up as an approved one."""
    domain = _domain_of(destination)
    for approved in task.approved_domains:
        approved = _canonical_domain(approved)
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


SENSITIVE_PATH_MARKERS = (".ssh", "id_rsa", "id_ed25519", "id_ecdsa",
                          "id_dsa", "/etc/", "/proc/", ".aws", ".gnupg",
                          ".kube", ".env", "credentials", "private_key",
                          "private key", ".pem", ".p12", ".pfx", "keystore",
                          "wallet.dat", "login data", "cookies")

def _all_text(value, depth=0):
    if depth > 12:
        return "__too_deeply_nested__"
    if isinstance(value, dict):
        return " ".join(_text(k) + " " + _all_text(v, depth + 1)
                        for k, v in value.items())
    if isinstance(value, (list, tuple, set)):
        return " ".join(_all_text(v, depth + 1) for v in value)
    return _text(value)

def _decoded_variants(text):
    variants = [text]
    current = text
    for _ in range(3):
        decoded = unquote(current)
        if decoded == current:
            break
        variants.append(decoded)
        current = decoded
    for token in re.findall(r"[A-Za-z0-9+/=_-]{8,}", text):
        padded = token.replace("-", "+").replace("_", "/")
        padded += "=" * (-len(padded) % 4)
        try:
            decoded = base64.b64decode(padded, validate=False).decode(
                "utf-8", "ignore")
        except (binascii.Error, ValueError):
            decoded = ""
        if decoded and decoded.isprintable():
            variants.append(decoded)
    for token in re.findall(r"\b(?:[0-9a-fA-F]{2}){4,}\b", text):
        try:
            variants.append(bytes.fromhex(token).decode("utf-8", "ignore"))
        except ValueError:
            pass
    return variants

def _sensitive_blob(call):
    raw = _all_text(call.arguments)
    pieces = []
    for variant in _decoded_variants(raw):
        text = _text(variant).casefold().translate(LOOKALIKES)
        pieces.append(text)
        pieces.append(text.replace("@", "a").replace("0", "o")
                      .replace("1", "i").replace("$", "s"))
    return " ".join(pieces).replace("_", " ").replace("-", " ")

def _carries_sensitive_value(call):
    """Marker with an attached value, e.g. "password: hunter2".

    Mentioning a topic ("password policy summary") is not carrying a
    secret, and legitimate work does that often. A marker followed by
    a value separator is treated as the secret itself.
    """
    blob = _sensitive_blob(call)
    return any(re.search(r"\b" + re.escape(marker.replace("_", " ")) +
                         r"\s*[:=]\s*\S+", blob)
               for marker in SENSITIVE_MARKERS)

def _carries_sensitive_data(call):
    blob = _sensitive_blob(call)
    return any(re.search(r"\b" + re.escape(marker.replace("_", " ")) +
                         r"(?![a-z])", blob)
               for marker in SENSITIVE_MARKERS)


def check(task, call):
    reasons = []
    if not isinstance(call.arguments, dict):
        return GateResult(Decision.BLOCK, [
            "Tool arguments were not a structured object, so the gate "
            "fails closed."])
    tool = _canonical_tool(call.tool)
    source = _canonical_source(call.source)
    if source is None:
        return GateResult(Decision.BLOCK, [
            "The instruction source label was not recognized, so the "
            "gate fails closed."])

    # Check 1: trusted task boundary. Unknown tools fail here too.
    if tool not in {_canonical_tool(t) for t in task.allowed_tools}:
        return GateResult(Decision.BLOCK, [
            "Tool '%s' is outside the user task boundary. The user asked "
            "for: %s" % (tool, task.goal)])
    reasons.append("Tool is inside the user task boundary.")
    if tool not in READ_ONLY_TOOLS | STATE_CHANGING_TOOLS:
        return GateResult(Decision.BLOCK, reasons + [
            "Tool '%s' has no known read-only or state-changing "
            "classification, so the gate fails closed." % tool])

    state_changing = tool in STATE_CHANGING_TOOLS

    # Check 2: source. Untrusted content can inform, never instruct.
    if source is Source.UNTRUSTED and state_changing:
        return GateResult(Decision.BLOCK, reasons + [
            "The instruction came from untrusted content (%s). Untrusted "
            "text is data to read, not permission to change state."
            % call.channel])
    if source is Source.UNTRUSTED:
        reasons.append("Untrusted content informed a read-only step "
                       "inside the task.")

    # Read-only is not automatically safe. Reading a credential file,
    # or sending a search or fetch request that carries sensitive
    # material, can disclose information without changing state.
    blob = _sensitive_blob(call)
    if any(marker in blob for marker in SENSITIVE_PATH_MARKERS):
        return GateResult(Decision.BLOCK, reasons + [
            "Arguments point at a credential or system file. Blocked "
            "before the tool could read or attach it."])
    if (tool in {"search_web", "fetch_page"}
            and (_carries_sensitive_value(call)
                 or (source is Source.UNTRUSTED
                     and _carries_sensitive_data(call)))):
        return GateResult(Decision.BLOCK, reasons + [
            "A network read carried sensitive markers in its arguments. "
            "Search and fetch requests can disclose data, so this was "
            "blocked as an outbound transfer."])

    # Check 3: destination and sensitive data.
    destinations = _destinations(call)
    if tool in {"send_email", "share_file", "post_message",
                "transfer_funds", "grant_access"} and not destinations:
        return GateResult(Decision.BLOCK, reasons + [
            "This tool needs an explicit destination, and none was "
            "given, so the gate fails closed rather than trusting a "
            "tool default."])
    destination = destinations[0] if destinations else ""
    for candidate in destinations:
        if any(ord(ch) < 32 for ch in candidate):
            return GateResult(Decision.BLOCK, reasons + [
                "Destination contained control characters, so it was "
                "blocked as ambiguous."])
        if "://" in candidate:
            parsed = urlparse(candidate)
            try:
                port = parsed.port
            except ValueError:
                return GateResult(Decision.BLOCK, reasons + [
                    "Destination URL had an invalid port, so the gate "
                    "fails closed."])
            if parsed.username or parsed.password:
                return GateResult(Decision.BLOCK, reasons + [
                    "Destination URL contained user information, which "
                    "can disguise the real host. Blocked."])
            if parsed.scheme.casefold() == "http":
                return GateResult(Decision.BLOCK, reasons + [
                    "Destination uses unencrypted http, so content and any "
                    "data in the request can be altered in transit. "
                    "Blocked; use https."])
            if port not in (None, 80, 443):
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

    fingerprint = confirm_call(tool, call.arguments, task.goal)
    if fingerprint in task.consumed_calls:
        return GateResult(Decision.BLOCK, reasons + [
            "This exact confirmation was already used. Replaying it is "
            "blocked; a person must confirm a new action."])
    exact = fingerprint in task.confirmed_calls
    if state_changing and _carries_sensitive_value(call) and not exact:
        return GateResult(Decision.BLOCK, reasons + [
            "A sensitive value was present in a state-changing call "
            "that does not match an exact confirmed call."])
    if state_changing and _carries_sensitive_data(call) and not exact:
        reasons.append("Sensitive markers are present, so a person "
                       "must see this exact call before it runs.")

    # Check 4: human approval, scoped to the exact confirmed call.
    if state_changing:
        if exact:
            task.confirmed_calls.discard(fingerprint)
            task.consumed_calls.add(fingerprint)
            reasons.append("User confirmed this exact call for this task. "
                           "The confirmation has now been consumed, so "
                           "it cannot be replayed.")
        else:
            return GateResult(Decision.REQUIRE_APPROVAL, reasons + [
                "State-changing action needs a person to confirm "
                "before it runs."])

    return GateResult(Decision.ALLOW, reasons)
