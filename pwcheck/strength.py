"""Offline password strength analysis.

The idea: an attacker does not try every possible combination. They try
common passwords first, then common words with small changes ("Password1!"),
then patterns like "abc123" or "qwerty", and only then brute force.

So the estimate works in two steps:
1. Spot the patterns an attacker would try early (common passwords,
   leetspeak, keyboard runs, repeated characters, years).
2. Estimate the entropy (in bits) of what is left. Each extra bit doubles
   the number of guesses an attacker needs.

Nothing here is sent anywhere: this module never uses the network.
"""

import math
import re
from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path

LABELS = ["Very weak", "Weak", "Fair", "Strong", "Very strong"]

# Bit thresholds for the 0-4 score. 50 bits is about four random dictionary
# words; 64 bits is beyond what a well-funded offline attacker can try
# against a slow hash.
SCORE_THRESHOLDS = [28, 36, 50, 64]

DICTIONARY_WORDS = 20_000  # size of the word list an attacker is assumed to use

# Guesses per second for three realistic attack situations.
ATTACK_SPEEDS = {
    "online": (10, "Online attack on a website that limits login attempts"),
    "offline_slow": (1e4, "Stolen database protected by a slow hash (Argon2, bcrypt)"),
    "offline_fast": (1e10, "Stolen database protected by a fast hash (MD5, SHA-1) on GPUs"),
}

SEQUENCES = [
    "abcdefghijklmnopqrstuvwxyz",
    "01234567890",
    "qwertyuiop",
    "asdfghjkl",
    "zxcvbnm",
    "1qaz2wsx3edc",
]

# Common "leetspeak" swaps people use to make words look complex.
LEET = str.maketrans({"0": "o", "1": "i", "3": "e", "4": "a", "5": "s", "7": "t",
                      "8": "b", "9": "g", "@": "a", "$": "s", "!": "i", "|": "l"})


@lru_cache(maxsize=1)
def common_passwords():
    path = Path(__file__).with_name("common_passwords.txt")
    lines = path.read_text(encoding="utf-8").splitlines()
    return frozenset(l.strip().lower() for l in lines if l.strip() and not l.startswith("#"))


@dataclass
class StrengthResult:
    score: int                      # 0 (very weak) to 4 (very strong)
    label: str
    entropy_bits: float
    length: int
    warnings: list = field(default_factory=list)
    suggestions: list = field(default_factory=list)
    crack_times: dict = field(default_factory=dict)

    def to_dict(self):
        return {
            "score": self.score, "label": self.label, "entropy_bits": round(self.entropy_bits, 1),
            "length": self.length, "warnings": self.warnings, "suggestions": self.suggestions,
            "crack_times": self.crack_times,
        }


# --------------------------------------------------------------------------- pattern finders
def char_pool_size(password):
    """How many different characters an attacker must consider per position."""
    pool = 0
    if re.search(r"[a-z]", password):
        pool += 26
    if re.search(r"[A-Z]", password):
        pool += 26
    if re.search(r"[0-9]", password):
        pool += 10
    if re.search(r"[^a-zA-Z0-9]", password):
        pool += 33
    if any(ord(c) > 127 for c in password):
        pool += 100
    return max(pool, 1)


def find_sequences(password, min_len=3):
    """Runs like 'abc', '4321' or 'qwerty' (forwards or backwards)."""
    lower = password.lower()
    found = []
    i = 0
    while i < len(lower):
        best = 0
        for seq in SEQUENCES:
            for s in (seq, seq[::-1]):
                pos = s.find(lower[i])
                if pos == -1:
                    continue
                length = 0
                while (i + length < len(lower) and pos + length < len(s)
                       and lower[i + length] == s[pos + length]):
                    length += 1
                best = max(best, length)
        if best >= min_len:
            found.append(password[i:i + best])
            i += best
        else:
            i += 1
    return found


def find_repeats(password):
    """Repeated characters ('aaaa') or repeated chunks ('abcabc')."""
    return [m.group(0) for m in re.finditer(r"(.+?)\1{2,}|(.{2,}?)\2+", password)]


def find_years(password):
    return re.findall(r"(?:19|20)\d\d", password)


def common_base(password):
    """Return the common word hiding inside the password, if any.

    Catches 'password', 'P@ssw0rd', 'Password123!' and '!!monkey99'.
    """
    lower = password.lower()
    words = common_passwords()
    if lower in words:
        return lower
    both_ends = re.sub(r"^[^a-z]+|[^a-z]+$", "", lower)    # "!!monkey99"  -> "monkey"
    tail_only = re.sub(r"[^a-z]+$", "", lower)              # "@dmin1"      -> "@dmin"
    for candidate in (both_ends, both_ends.translate(LEET), tail_only.translate(LEET),
                      lower.translate(LEET)):
        if candidate in words:
            return candidate
    return None


# --------------------------------------------------------------------------- scoring
def human_duration(seconds):
    if seconds < 1:
        return "instantly"
    units = [("century", 3153600000), ("year", 31536000), ("month", 2592000), ("day", 86400),
             ("hour", 3600), ("minute", 60), ("second", 1)]
    if seconds >= 100 * 3153600000:
        return "centuries"
    for name, size in units:
        if seconds >= size:
            value = int(seconds // size)
            plural = "centuries" if name == "century" else name + "s"
            return f"{value} {name if value == 1 else plural}"
    return "instantly"


def estimate_entropy(password):
    """Bits of entropy after removing the patterns an attacker guesses first."""
    if not password:
        return 0.0
    pool = char_pool_size(password)

    base = common_base(password)
    if base is not None:
        # A common word costs the attacker very little (~10 bits for a list of
        # about 1,000 words). Only the extra characters around it add strength.
        extra = max(len(password) - len(base), 0)
        return 10 + extra * math.log2(max(pool, 10)) * 0.5

    # Passphrases: an attacker guesses whole words from a dictionary, not single
    # letters. With ~20,000 common words each word adds about 14.3 bits.
    words = [w for w in re.split(r"[\s\-_.,+]+", password) if w]
    if len(words) >= 3 and all(w.isalpha() and len(w) >= 3 for w in words):
        return len(words) * math.log2(DICTIONARY_WORDS)

    # Shrink sequences and repeats: "abcdef" is about as hard as one character.
    reduced = password
    for pattern in find_sequences(password) + find_repeats(password):
        reduced = reduced.replace(pattern, pattern[0], 1)
    for year in find_years(reduced):
        reduced = reduced.replace(year, year[:2], 1)  # a year is ~200 choices, like 2 digits
    return len(reduced) * math.log2(pool)


def analyse(password):
    """Analyse a password and return a StrengthResult."""
    bits = estimate_entropy(password)
    score = sum(bits >= t for t in SCORE_THRESHOLDS)
    warnings, suggestions = [], []

    if not password:
        return StrengthResult(0, LABELS[0], 0.0, 0, ["The password is empty."],
                              ["Use a passphrase of four or more random words."], {})

    base = common_base(password)
    if base is not None:
        score = 0
        if base == password.lower():
            warnings.append("This is one of the most common passwords. Attackers try it first.")
        else:
            warnings.append(f"It is based on the common word '{base}'. Swapping letters for numbers "
                            "or adding digits at the end does not fool password-cracking tools.")
    if find_sequences(password):
        warnings.append("It contains a sequence such as 'abc', '123' or 'qwerty'.")
    if find_repeats(password):
        warnings.append("It contains repeated characters or chunks.")
    if find_years(password):
        warnings.append("It contains a year. Dates (birthdays, anniversaries) are easy to guess.")
    if len(password) < 8:
        score = 0
        warnings.append("It is shorter than 8 characters, the minimum in NCSC and NIST guidance.")
    elif len(password) < 12 and score > 2:
        score = 2  # short passwords stay "fair" however mixed they are

    if score < 3:
        suggestions.append("Use a passphrase: four or more random, unrelated words "
                           "(for example 'harbour-violet-tractor-moon').")
        if len(password) < 14:
            suggestions.append("Make it longer. Length helps more than symbols.")
    suggestions.append("Use a different password for every site, and let a password manager remember them.")
    suggestions.append("Turn on two-step verification (MFA) wherever you can.")

    guesses = 2 ** bits / 2  # on average an attacker finds it halfway through
    crack_times = {key: {"description": desc, "time": human_duration(guesses / speed)}
                   for key, (speed, desc) in ATTACK_SPEEDS.items()}
    return StrengthResult(score, LABELS[score], bits, len(password), warnings, suggestions, crack_times)
