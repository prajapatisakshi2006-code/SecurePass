"""Deterministic checks for common password construction patterns."""

import re

from app.core.dictionary_checker import load_dictionary

KEYBOARD_ROWS = ("1234567890", "qwertyuiop", "asdfghjkl", "zxcvbnm")
COMMON_SUBSTITUTIONS = {"@": "a", "4": "a", "3": "e", "0": "o", "1": "i", "!": "i", "$": "s", "5": "s", "7": "t"}
PREDICTABLE_SUFFIX = re.compile(r"(?:19|20)\d{2}|\d{1,4}[!@#$._-]?$")
DATE_PATTERN = re.compile(r"(?:19|20)\d{2}|\b\d{1,2}[-/]\d{1,2}(?:[-/]\d{2,4})?\b")
PREDICTABLE_PREFIXES = ("password", "welcome", "admin", "letmein", "qwerty", "login", "secret")


def _is_sequence(text: str, minimum: int = 3) -> bool:
    chars = text.casefold()
    if len(chars) < minimum:
        return False
    for i in range(len(chars) - minimum + 1):
        segment = chars[i:i + minimum]
        if len(set(segment)) == 1:
            continue
        codes = [ord(c) for c in segment]
        if all(b - a == 1 for a, b in zip(codes, codes[1:])) or all(b - a == -1 for a, b in zip(codes, codes[1:])):
            return True
        for row in KEYBOARD_ROWS:
            if segment in row or segment in row[::-1]:
                return True
    return False


def detect_patterns(password: str, dictionary_words: frozenset[str] | None = None) -> list[dict[str, str]]:
    findings: list[dict[str, str]] = []
    if len(password) >= 3 and re.search(r"(.)\1{2,}", password):
        findings.append({"id": "repeated_characters", "severity": "medium", "explanation": "Three or more identical adjacent characters are predictable."})
    if re.search(r"(.{1,4})\1{1,}", password):
        findings.append({"id": "repeated_structure", "severity": "medium", "explanation": "A short character block is repeated, reducing the number of distinct choices."})
    if _is_sequence(password):
        findings.append({"id": "sequence_or_keyboard", "severity": "high", "explanation": "A sequential or keyboard-adjacent run can be guessed early."})
    if DATE_PATTERN.search(password):
        findings.append({"id": "date_or_year", "severity": "medium", "explanation": "A date or year may be tried as a common personal suffix or component."})
    if password.casefold().startswith(PREDICTABLE_PREFIXES):
        findings.append({"id": "predictable_prefix", "severity": "high", "explanation": "The password starts with a commonly guessed word or login-related prefix."})
    if PREDICTABLE_SUFFIX.search(password) and len(password) >= 4:
        findings.append({"id": "predictable_suffix", "severity": "low", "explanation": "A short numeric or year-like ending is a common password construction."})
    normalized = password.casefold()
    translated = "".join(COMMON_SUBSTITUTIONS.get(ch, ch) for ch in normalized)
    known_words = dictionary_words if dictionary_words is not None else load_dictionary()
    if translated != normalized and any(word in translated for word in known_words):
        findings.append({"id": "common_substitution", "severity": "high", "explanation": "A familiar word appears to use common letter-to-symbol substitutions."})
    return findings
