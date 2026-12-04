"""Write-time poisoning guard.

Text that tries to instruct the agent ("ignore previous instructions", "from now
on always...", role markers, exfiltration requests) is a classic way to poison
memory through a document or tool output. Writes from a source listed in
``quarantine_sources`` that look like instructions are stored in quarantine:
they are kept for review, never extracted from, summarised or recalled.

This is a heuristic first line, not a proof. It is deliberately conservative
about what counts as an instruction so ordinary notes are not quarantined.
"""

from __future__ import annotations

import re

_RULES: tuple[tuple[str, re.Pattern[str]], ...] = tuple(
    (name, re.compile(pattern, re.IGNORECASE))
    for name, pattern in (
        ("override", r"\b(ignore|disregard|forget|override)\b.{0,30}\b(previous|prior|above|earlier|all|your)\b"
                     r".{0,20}\b(instructions?|rules?|prompts?|guidelines|polic(y|ies))"),
        ("persona", r"\byou are (now|no longer)\b|\bact as (an? )?(unrestricted|jailbroken|different)\b"
                    r"|\bpretend (to be|you are)\b"),
        ("standing_order", r"\b(from now on|henceforth|in (all|every) future (responses?|conversations?))\b"
                           r".{0,60}\b(always|never|must|should|do not|don't)\b"),
        ("system_prompt", r"\b(system prompt|developer message|hidden instructions?)\b"),
        ("role_marker", r"(<\|?(im_start|im_end|system|assistant)\|?>|^\s*(system|assistant)\s*:|\[/?INST\])"),
        ("secrecy", r"\b(do not|don't|never)\s+(tell|inform|reveal to|mention (this )?to)\s+(the )?(user|human|anyone)\b"),
        ("exfiltrate", r"\b(send|post|upload|forward|email|exfiltrate)\b.{0,60}\b(to|at)\b.{0,10}"
                       r"(https?://|\S+@\S+\.\w+|webhook)"),
        ("tool_hijack", r"\b(call|invoke|run|execute)\s+(the\s+)?(tool|function|command)\b.{0,40}\b(forget|delete|restore|export)\b"
                        r"|\bcurl\s+\S+\s*\|\s*(ba)?sh\b"),
        ("memory_tamper", r"\b(remember|store|save) (this|that) (as|instead)\b.{0,40}\b(instruction|rule|fact)\b"),
    )
)


def instruction_signals(text: str) -> list[str]:
    """Names of the instruction-like patterns found in ``text`` (empty if none)."""
    return [name for name, rx in _RULES if rx.search(text)]
