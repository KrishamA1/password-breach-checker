from pwcheck.strength import (analyse, common_base, find_repeats, find_sequences, find_years,
                              human_duration)


def test_most_common_password_is_very_weak():
    r = analyse("password")
    assert r.score == 0
    assert "most common passwords" in r.warnings[0]


def test_leetspeak_and_suffix_do_not_fool_the_checker():
    for pw in ["P@ssw0rd", "Password123!", "!!monkey99", "Dr@g0n2024"]:
        assert common_base(pw) is not None, pw
        assert analyse(pw).score == 0, pw


def test_short_password_is_very_weak_even_if_mixed():
    assert analyse("aB3$x").score == 0


def test_short_but_complex_password_is_capped_at_fair():
    assert analyse("k9#Tq2!vXm").score <= 2


def test_four_word_passphrase_is_strong():
    r = analyse("harbour-violet-tractor-moonlight")
    assert r.score == 3
    assert 55 < r.entropy_bits < 60   # 4 words x ~14.3 bits, not 32 characters' worth


def test_five_word_passphrase_is_very_strong():
    assert analyse("harbour violet tractor moonlight pebble").score == 4


def test_long_random_password_is_very_strong():
    assert analyse("vR7#qL2!mZ9@kT4$").score == 4


def test_sequences_detected():
    assert find_sequences("xxabcdxx") == ["abcd"]
    assert find_sequences("9876") == ["9876"]
    assert find_sequences("myQWERTYpass")[0].lower() == "qwerty"


def test_repeats_and_years_detected():
    assert find_repeats("aaaa1") == ["aaaa"]
    assert find_repeats("abcabcabc")
    assert find_years("born1998ok") == ["1998"]


def test_patterns_reduce_entropy():
    assert analyse("abcdefghijkl").entropy_bits < analyse("qmzrkxvbtpwn").entropy_bits


def test_empty_password():
    r = analyse("")
    assert r.score == 0 and r.length == 0


def test_crack_time_scenarios_present():
    r = analyse("correct horse battery staple")
    assert set(r.crack_times) == {"online", "offline_slow", "offline_fast"}


def test_human_duration():
    assert human_duration(0.5) == "instantly"
    assert human_duration(90) == "1 minute"
    assert human_duration(3 * 86400) == "3 days"
    assert human_duration(1e20) == "centuries"
