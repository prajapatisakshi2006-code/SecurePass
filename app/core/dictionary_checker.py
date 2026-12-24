"""Case-insensitive local dictionary checks; never retain candidate strings."""

from pathlib import Path

DEFAULT_WORDLIST = Path(__file__).resolve().parents[2] / "data" / "dictionaries" / "common_passwords.txt"


def load_dictionary(path: str | Path = DEFAULT_WORDLIST) -> frozenset[str]:
    """Load one normalized word per line from a separately maintainable file."""
    try:
        with Path(path).open("r", encoding="utf-8") as handle:
            return frozenset(line.strip().casefold() for line in handle if line.strip() and not line.lstrip().startswith("#"))
    except FileNotFoundError:
        return frozenset()


def check_dictionary(password: str, words: frozenset[str] | None = None) -> bool:
    """Check exact normalized membership without returning or recording the password."""
    return password.casefold() in (words if words is not None else load_dictionary())
