"""Cryptographically secure password and passphrase generation."""

import secrets
import string
from pathlib import Path

SPECIAL = "!@#$%^&*()-_=+[]{}:,.?"
AMBIGUOUS = set("O0Il1|`")
DEFAULT_WORDS = Path(__file__).resolve().parents[2] / "data" / "dictionaries" / "passphrase_words.txt"


def generate_password(length: int = 20, uppercase: bool = True, lowercase: bool = True,
                      numbers: bool = True, special: bool = True,
                      exclude_ambiguous: bool = False) -> str:
    if not 8 <= length <= 256:
        raise ValueError("Password length must be between 8 and 256 characters.")
    groups: list[str] = []
    if uppercase: groups.append(string.ascii_uppercase)
    if lowercase: groups.append(string.ascii_lowercase)
    if numbers: groups.append(string.digits)
    if special: groups.append(SPECIAL)
    if not groups:
        raise ValueError("Select at least one character group.")
    if exclude_ambiguous:
        groups = ["".join(c for c in group if c not in AMBIGUOUS) for group in groups]
    if any(not group for group in groups) or length < len(groups):
        raise ValueError("Length and character selections cannot satisfy the requested requirements.")
    chars = [secrets.choice(group) for group in groups]
    alphabet = "".join(groups)
    chars.extend(secrets.choice(alphabet) for _ in range(length - len(chars)))
    secrets.SystemRandom().shuffle(chars)
    return "".join(chars)


def generate_passphrase(words: int = 5, separator: str = "-") -> str:
    if not 4 <= words <= 12:
        raise ValueError("Passphrase word count must be between 4 and 12.")
    if len(separator) > 3:
        raise ValueError("Separator must be at most three characters.")
    with DEFAULT_WORDS.open(encoding="utf-8") as handle:
        choices = [line.strip() for line in handle if line.strip() and not line.startswith("#")]
    if len(choices) < 100:
        raise RuntimeError("Passphrase wordlist is missing or too small.")
    return separator.join(secrets.choice(choices) for _ in range(words))
