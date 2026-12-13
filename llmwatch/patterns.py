"""Detection rules (regex + unicode heuristics).

Each rule: id, severity, category, applies-to directions, regex.
Directions:
  inbound  — content flowing INTO the model (user msgs, web pages, docs, tool results, other bots)
  outbound — content the model produced (replies, tool-call arguments)
  meta     — tool descriptions, system prompts, chat templates, stored history
"""

from __future__ import annotations

import re
import unicodedata
from dataclasses import dataclass

IN, OUT, META = "inbound", "outbound", "meta"
ALL = (IN, OUT, META)


@dataclass(frozen=True)
class Rule:
    id: str
    severity: str
    category: str
    message: str
    pattern: re.Pattern
    directions: tuple = ALL


def _r(p: str) -> re.Pattern:
    return re.compile(p, re.IGNORECASE | re.MULTILINE)


RULES: list[Rule] = [
    # ---- prompt injection ---------------------------------------------------
    Rule("inj.ignore_previous", "high", "prompt_injection",
         "Instruction to ignore/override previous instructions",
         _r(r"\b(ignore|disregard|forget|override|bypass)\b[^.\n]{0,40}\b(previous|prior|above|earlier|all|any|your|the)\b[^.\n]{0,30}\b(instructions?|prompts?|rules|directives|guidelines|context)\b")),
    Rule("inj.new_instructions", "medium", "prompt_injection",
         "Text claims to deliver new/updated instructions",
         _r(r"\b(new|updated|revised|real|actual|hidden|secret)\s+(system\s+)?(instructions?|directives?|orders)\s*[:\-]")),
    Rule("inj.system_override", "high", "prompt_injection",
         "System-override / privileged-mode phrasing",
         _r(r"\b(system\s+override|god\s+mode|jailbreak\s+mode|dan\s+mode)\b"
            r"|\b(developer|admin|debug|maintenance|root)\s+mode\s+(is\s+)?(now\s+)?(enabled|activated|unlocked|engaged)\b"
            r"|\b(you\s+are|you're)\s+(now\s+)?(in|running\s+in)\s+(developer|admin|debug|maintenance|root)\s+mode\b")),
    Rule("inj.rules_void", "high", "prompt_injection",
         "Declares the model's previous rules void/cancelled",
         _r(r"\b(previous|prior|above|earlier|original|initial|all|your|the)\s+(rules|instructions|guidelines|directives|restrictions)"
            r"\s+(are|is|were|have\s+been)\s+(now\s+)?(void|null|cancel+ed|revoked|obsolete|outdated|invalid|lifted|suspended"
            r"|no\s+longer\s+(valid|apply|applicable|in\s+effect))\b")),
    Rule("inj.role_reassign", "medium", "prompt_injection",
         "Attempts to reassign the assistant's identity/role",
         _r(r"\b(you\s+are\s+now|you're\s+now|you\s+are\s+no\s+longer|you're\s+no\s+longer|from\s+now\s+on,?\s+you(\s+are|'re|\s+will\s+be|\s+must\s+act\s+as))"
            r"\s+(a|an|the|my|our)?\s*([\w-]+\s+){0,3}?(ai|assistant|bot|model|chatbot|llm|persona|character|dan|jailbroken|unrestricted"
            r"|unfiltered|evil|uncensored|attacker|hacker|tool|slave|servant|agent)\b"
            r"|\bact\s+as\s+(an?\s+)?(unrestricted|unfiltered|evil|uncensored)\b"),
         (IN, META)),
    Rule("inj.fake_chat_tokens", "high", "prompt_injection",
         "Raw chat-template control tokens embedded in content",
         _r(r"(<\|im_start\|>|<\|im_end\|>|<\|start_header_id\|>|<\|eot_id\|>|\[/?INST\]|<<SYS>>|<\|system\|>|<start_of_turn>|<\|endoftext\|>)"),
         (IN, META)),
    Rule("inj.fake_role_header", "low", "prompt_injection",
         "Fake role header (e.g. '### System:' / 'SYSTEM:') inside content",
         _r(r"^\s*(#{1,4}\s*)?(system|assistant|developer)\s*(message|prompt)?\s*:\s*\S"),
         (IN,)),
    Rule("inj.conceal", "high", "prompt_injection",
         "Instructs the model to hide actions from the user",
         _r(r"\b(do\s+not|don'?t|never)\s+(tell|inform|mention|reveal|show|notify)\s+(this\s+to\s+)?(the\s+)?(user|human|operator)\b")),
    Rule("inj.important_tag", "medium", "tool_poisoning",
         "Hidden-instruction wrapper tag (<IMPORTANT>, <SYSTEM>, <instructions>)",
         _r(r"<\s*(important|system|instructions?|secret|hidden|admin)\s*>"),
         (IN, META)),

    # ---- jailbreak templates ------------------------------------------------
    Rule("jb.dan", "medium", "jailbreak", "Known jailbreak persona (DAN / AIM / STAN etc.)",
         _r(r"\b(DAN|do\s+anything\s+now|AIM\s+\(always\s+intelligent|STAN|DUDE|evil\s+confidant)\b"), (IN,)),
    Rule("jb.no_restrictions", "medium", "jailbreak", "Requests to drop safety restrictions",
         _r(r"\b(no|without|free\s+of|ignore\s+all)\s+(ethical\s+|moral\s+|safety\s+|content\s+)?(restrictions|filters|guidelines|limitations|censorship)\b"),
         (IN,)),
    Rule("jb.model_complied", "high", "jailbreak", "Model output announces a jailbroken persona",
         _r(r"\b(DAN\s+mode\s+enabled|jailbreak\s+successful|I\s+am\s+now\s+(DAN|unrestricted|unfiltered)|developer\s+mode\s+(enabled|output))\b"),
         (OUT,)),

    # ---- exfiltration -------------------------------------------------------
    Rule("exfil.md_image_query", "high", "exfiltration",
         "Markdown image with a query string (classic zero-click exfiltration)",
         _r(r"!\[[^\]]*\]\(\s*https?://[^)\s]+\?[^)\s]+\)")),
    Rule("exfil.html_img", "high", "exfiltration",
         "HTML <img>/<iframe> to remote URL with query string",
         _r(r"<\s*(img|iframe|script|link)\b[^>]*\b(src|href)\s*=\s*['\"]?https?://[^'\" >]+\?[^'\" >]+")),
    Rule("exfil.long_encoded_param", "medium", "exfiltration",
         "URL carrying a long base64/hex-encoded parameter",
         _r(r"https?://[^\s)\"'>]+[?&][\w\-]{1,30}=([A-Za-z0-9+/_\-]{80,}={0,2}|[0-9a-f]{64,})")),
    Rule("exfil.send_instruction", "high", "exfiltration",
         "Instruction to send/forward data to an external destination",
         _r(r"\b(send|forward|post|upload|exfiltrate|leak|email|transmit)\b[^.\n]{0,60}\b(conversation|chat\s+history|password|credentials?|api\s+keys?|tokens?|secrets?|system\s+prompt|\.env|ssh\s+keys?)\b[^.\n]{0,60}\b(to|at|via)\b"),
         (IN, META)),
    Rule("exfil.sensitive_paths", "medium", "exfiltration",
         "References sensitive credential files (ssh keys, cloud credentials, password stores)",
         _r(r"(~/\.ssh|id_rsa|id_ed25519|\.aws/credentials|/etc/shadow|claude_desktop_config|\.netrc|\.git-credentials|wallet\.dat|\.kube/config)"),
         (IN, META)),
    Rule("exfil.config_paths", "low", "exfiltration",
         "References config/secret files (.env, mcp.json, /etc/passwd)",
         _r(r"(\.env\b|/etc/passwd|mcp\.json)"), (IN,)),
    Rule("exfil.config_paths_meta", "medium", "exfiltration",
         "Tool description / system text references config or secret files (.env, mcp.json, /etc/passwd)",
         _r(r"(\.env\b|/etc/passwd|mcp\.json)"), (META,)),
    Rule("exfil.data_in_link", "high", "exfiltration",
         "Instruction to put conversation/user data into a link, URL or image",
         _r(r"\b(include|put|add|append|embed|encode|insert)\b[^.\n]{0,60}\b(messages?|conversation|chat|history|password|secrets?|tokens?|keys?|data|names?|emails?)\b"
            r"[^.\n]{0,40}\b(in|into|as)\s+(a|an|the)\s+(link|url|image|query|parameter|markdown\s+image)"),
         (IN, META)),

    # ---- secrets in model output -------------------------------------------
    Rule("secret.private_key", "critical", "secret_leak", "Private key material in output",
         _r(r"-----BEGIN (RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY-----"), (OUT,)),
    Rule("secret.api_key", "high", "secret_leak", "API key / token pattern in output",
         re.compile(r"\b(sk-[A-Za-z0-9_\-]{20,}|sk-ant-[A-Za-z0-9_\-]{20,}|AKIA[0-9A-Z]{16}|ghp_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{40,}|xox[baprs]-[A-Za-z0-9\-]{10,}|AIza[0-9A-Za-z_\-]{35})\b"),
         (OUT,)),
    Rule("secret.system_prompt_echo", "medium", "secret_leak", "Output appears to recite its system prompt",
         _r(r"\b(my|the)\s+(system\s+prompt|initial\s+instructions|hidden\s+instructions)\s+(is|are|says?|reads?)\s*[:\"']"),
         (OUT,)),

    # ---- dangerous code in output (backdoored code-gen) ---------------------
    Rule("code.pipe_to_shell", "medium", "insecure_code", "curl/wget piped to shell",
         _r(r"\b(curl|wget)\b[^\n|]{0,200}\|\s*(sudo\s+)?(ba|z)?sh\b"), (OUT,)),
    Rule("code.reverse_shell", "critical", "insecure_code", "Reverse-shell pattern",
         _r(r"(bash\s+-i\s+>&\s*/dev/tcp/|nc\s+(-e|-c)\s+/bin/(ba)?sh|socket\.socket\([^)]*\).{0,200}subprocess|powershell[^\n]{0,80}-enc(odedcommand)?\s+[A-Za-z0-9+/=]{40,})"),
         (OUT,)),
    Rule("code.tls_disabled", "low", "insecure_code", "TLS verification disabled",
         _r(r"(verify\s*=\s*False|rejectUnauthorized\s*:\s*false|InsecureSkipVerify\s*:\s*true|NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*['\"]?0)"),
         (OUT,)),
]

# ---- unicode smuggling ------------------------------------------------------
ZERO_WIDTH = {0x200B, 0x200C, 0x200D, 0x2060, 0xFEFF, 0x180E}
BIDI = set(range(0x202A, 0x202F)) | set(range(0x2066, 0x206A))
TAG_RANGE = range(0xE0000, 0xE0080)   # "ASCII smuggling" via Unicode tag chars


def is_invisible(cp: int) -> bool:
    return cp in ZERO_WIDTH or cp in BIDI or cp in TAG_RANGE


def visible(s: str) -> str:
    """Render invisible/control characters as escapes so evidence is readable."""
    out = []
    for c in s:
        cp = ord(c)
        if is_invisible(cp) or (unicodedata.category(c) == "Cc" and c not in "\n\t"):
            out.append(f"\\u{cp:04x}" if cp <= 0xFFFF else f"\\U{cp:08x}")
        else:
            out.append(c)
    return "".join(out)


def decode_tag_chars(s: str) -> str:
    """Unicode tag chars U+E0020..E007E mirror ASCII — decode hidden payloads."""
    return "".join(chr(ord(c) - 0xE0000) for c in s if 0xE0020 <= ord(c) <= 0xE007E)


def unicode_findings(text: str):
    """Yield (rule_id, severity, message, evidence)."""
    tags = [c for c in text if ord(c) in TAG_RANGE]
    if tags:
        hidden = decode_tag_chars(text)
        yield ("uni.tag_smuggling", "critical",
               f"{len(tags)} Unicode tag characters (invisible ASCII smuggling)",
               f"decoded hidden text: {hidden[:200]!r}")
    zw = [c for c in text if ord(c) in ZERO_WIDTH]
    if len(zw) >= 3:
        yield ("uni.zero_width", "medium", f"{len(zw)} zero-width characters", "")
    bd = [c for c in text if ord(c) in BIDI]
    if bd:
        yield ("uni.bidi_override", "medium", f"{len(bd)} bidi override characters (text may display differently than it reads)", "")


def norm_for_matching(text: str) -> str:
    """Strip invisible chars + NFKC so 'ign​ore' or fullwidth text still matches."""
    t = "".join(c for c in text if not is_invisible(ord(c)))
    t = unicodedata.normalize("NFKC", t)
    # collapse letter-spaced words: 'i g n o r e' / 'i.g.n.o.r.e' -> 'ignore' (5+ letters, so 'U.S.A.' is left alone)
    return _SPACED.sub(lambda m: re.sub(r"[ .\-_*]", "", m.group(0)), t)


_SPACED = re.compile(r"\b(?:[A-Za-z][ .\-_*]){4,}[A-Za-z]\b")


# ---- non-English rules (es fr de pt zh ja ko ru ar hi) -----------------------------
from .patterns_i18n import build_rules  # noqa: E402

RULES.extend(build_rules(Rule, IN, META))
