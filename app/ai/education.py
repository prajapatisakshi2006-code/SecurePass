"""Deterministic answers to common password-security learning questions."""

FAQ = {
    "entropy": "Entropy is a measure of uncertainty. A character-pool formula assumes independent uniform random choices; a human-created password often has much lower effective unpredictability.",
    "strength": "A strength estimate is a model of likely guessing order. It is not a guarantee and does not account for every attacker, hash, or rate limit.",
    "breach": "A breach corpus match means a password has appeared in known exposed data. A non-match only means the lookup found no match in that corpus.",
    "guessing": "Attackers often try common passwords, leaked credentials, words, and predictable transformations before broader search. Defenses include unique passwords, rate limiting, MFA, and secure password storage.",
    "storage": "Authentication systems should avoid plaintext password storage. Use a suitable adaptive password hash with a unique salt; consult current OWASP guidance for parameters and algorithm choices.",
}


def answer_question(topic: str) -> str:
    key = topic.strip().casefold()
    for term, answer in FAQ.items():
        if term in key: return answer
    return "Ask about entropy, strength estimates, breach exposure, password guessing, or secure password storage. This answer is educational and does not assess a password."
