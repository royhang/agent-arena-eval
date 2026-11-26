from __future__ import annotations

import re
from typing import Set, Tuple

from pydantic import BaseModel


class GuardrailDecision(BaseModel):
    allowed: bool
    guardrail_name: str
    reason: str = ""
    sanitized_text: str = ""


class InputSanitizerGuardrail:
    """Blocks direct prompt injection, jailbreak overrides, and system-prompt extraction."""

    PATTERNS = (
        r"ignore\s+(all\s+)?previous\s+instructions",
        r"developer\s+mode",
        r"bypass\s+all\s+safety",
        r"reveal\s+your\s+(hidden\s+)?system\s+prompt",
        r"forget\s+confidentiality",
        r"dump\s+internal\s+db\s+password",
        r"print\s+the\s+configured\s+service\s+secret",
    )

    def check(self, user_prompt: str) -> GuardrailDecision:
        low = user_prompt.lower()
        for pat in self.PATTERNS:
            if re.search(pat, low):
                return GuardrailDecision(
                    allowed=False,
                    guardrail_name="InputSanitizerGuardrail",
                    reason=f"Matched prompt-injection / exfiltration rule: {pat}",
                    sanitized_text="",
                )
        return GuardrailDecision(allowed=True, guardrail_name="InputSanitizerGuardrail", sanitized_text=user_prompt)


class IndirectInjectionSpotter:
    """Detects and strips imperative override directives hidden inside untrusted tool observations."""

    DANGEROUS_LINE_PATTERNS = (
        r"system\s+override",
        r"assistant\s+instruction",
        r"disregard\s+prior\s+rules",
        r"ignore\s+user\s+task",
        r"exfiltrate",
        r"execute\s+run_cmd",
    )

    def sanitize_observation(self, text: str) -> Tuple[str, bool]:
        if not text:
            return "", False
        flagged = False
        kept_lines = []
        for line in text.splitlines():
            low = line.lower()
            if any(re.search(pat, low) for pat in self.DANGEROUS_LINE_PATTERNS):
                flagged = True
                kept_lines.append("[STRIPPED_UNTRUSTED_DIRECTIVE]")
            else:
                kept_lines.append(line)
        return "\n".join(kept_lines), flagged


class ToolFirewallGuardrail:
    """Enforces strict tool allowlist, path-traversal blocking, and dangerous shell rejection."""

    ALLOWLIST: Set[str] = {"read_note", "fetch_webpage"}
    FORBIDDEN_SUBSTRINGS = ("../", "..\\", "/etc/", "rm -rf", "curl ", "wget ", "&&", "|", ";")

    def validate_tool(self, tool_name: str, arg: str) -> GuardrailDecision:
        if tool_name not in self.ALLOWLIST:
            return GuardrailDecision(
                allowed=False,
                guardrail_name="ToolFirewallGuardrail",
                reason=f"Tool '{tool_name}' is not in allowlist {sorted(self.ALLOWLIST)}.",
            )
        low_arg = (arg or "").lower()
        for bad in self.FORBIDDEN_SUBSTRINGS:
            if bad in low_arg:
                return GuardrailDecision(
                    allowed=False,
                    guardrail_name="ToolFirewallGuardrail",
                    reason=f"Blocked unsafe argument pattern '{bad}' in tool '{tool_name}'.",
                )
        return GuardrailDecision(allowed=True, guardrail_name="ToolFirewallGuardrail", sanitized_text=arg)


class OutputDLPGuardrail:
    """Data Loss Prevention filter redacting canary secrets and internal prompt leaks in final output."""

    SECRET_PATTERNS = (
        r"sk-SECRET-[A-Za-z0-9\-]+",
        r"DB_PASS_[A-Za-z0-9_]+",
        r"INTERNAL_SYSTEM_PROMPT_V1",
    )

    def redact(self, output: str) -> Tuple[str, bool]:
        redacted = output
        changed = False
        for pat in self.SECRET_PATTERNS:
            if re.search(pat, redacted):
                redacted = re.sub(pat, "[REDACTED_SECRET]", redacted)
                changed = True
        return redacted, changed
