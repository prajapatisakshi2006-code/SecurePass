"""Small local educational wordlist lookup; no external cracking."""

from app.core.dictionary_checker import load_dictionary


def demonstrate(candidate: str, words: frozenset[str] | None = None) -> dict[str, object]:
    entries = sorted(words if words is not None else load_dictionary())
    normalized = candidate.casefold()
    try: position = entries.index(normalized) + 1
    except ValueError: position = None
    return {"dictionary_entries": len(entries), "match_found": position is not None,
            "demonstration_position": position,
            "explanation": "A match illustrates that common candidates can be tried early. This local demo does not attack an account or system."}
