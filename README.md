# Password Breach Checker

**Check how strong a password is, and whether it has already been leaked in a data breach, without ever sending your password anywhere.**

![Python](https://img.shields.io/badge/Python-3.10%2B-3776AB?logo=python&logoColor=white) ![Flask](https://img.shields.io/badge/Flask-web%20page-000000?logo=flask&logoColor=white) [![tests](https://github.com/KrishamA1/password-breach-checker/actions/workflows/tests.yml/badge.svg)](https://github.com/KrishamA1/password-breach-checker/actions/workflows/tests.yml) ![Privacy](https://img.shields.io/badge/privacy-k--anonymity-0e5e54)

| A weak password | A strong passphrase |
|---|---|
| ![Weak password result](docs/web-weak.png) | ![Strong password result](docs/web-strong.png) |

---

## Contents
1. [What is this?](#what-is-this)
2. [Why does it matter?](#why-does-it-matter)
3. [How can it check breaches without seeing my password?](#how-can-it-check-breaches-without-seeing-my-password)
4. [Getting started (step by step)](#getting-started-step-by-step)
5. [How to use it](#how-to-use-it)
6. [Understanding the result](#understanding-the-result)
7. [How it works (technical)](#how-it-works-technical)
8. [Project structure](#project-structure)
9. [Running the tests](#running-the-tests)
10. [Limitations](#limitations)
11. [Glossary](#glossary)
12. [References](#references)

---

## What is this?

A small tool with two parts:

1. **A strength check.** It looks at your password the way a hacker's cracking software would, and tells you how long it would take to guess and why.
2. **A breach check.** It asks the free [Have I Been Pwned](https://haveibeenpwned.com/Passwords) service whether the password appears among the **billions of passwords leaked** in real data breaches.

You can use it as a **web page** in your browser or as a **command-line tool** in a terminal.

## Why does it matter?

When a website is hacked, its users' passwords often end up published online. Attackers collect these lists and try the leaked passwords on other websites, betting that people reuse them. This is called **credential stuffing**, and it is one of the most common ways accounts get taken over.

So a password can *look* strong (`P@ssw0rd2024!`) and still be useless, because it is already on every attacker's list. This tool catches both problems:

- passwords that are **easy to guess**
- passwords that are **already leaked**

## How can it check breaches without seeing my password?

This is the clever part, and the reason the project exists.

**An analogy.** Imagine you want to know if your phone number is on a list of leaked numbers held by a stranger, but you don't want to tell them your number. So you ask: *"Please send me every leaked number that starts with 07700."* They send you a few hundred numbers, and you look for yours **yourself**. The stranger never learns which one you were interested in, or whether yours was there at all.

The tool does the same thing with passwords:

1. Your password is turned into a **SHA-1 hash** on your own computer. A hash is a fingerprint: a fixed string of 40 characters that the password produces, but that can't be turned back into the password.
   `password` → `5BAA61E4C9B93F3F0682250B6CF8331B7EE68FD8`
2. Only the **first 5 characters** (`5BAA6`) are sent to the service.
3. The service replies with **every leaked hash that starts with those 5 characters**, about 800–1,000 of them, plus how many times each one was seen.
4. Your computer looks for the **other 35 characters** in that list. The match happens on your machine, never on the server.

The tool also asks for **padding**: the service mixes in fake entries, so even the size of the reply reveals nothing. This technique is called **k-anonymity**: your request hides among many others that look exactly the same.

> Your password never leaves your computer, and neither does its full hash.

## Getting started (step by step)

You need **Python 3.10 or newer**. On Windows, install it from [python.org](https://www.python.org/downloads/) and tick **"Add Python to PATH"** during installation.

**1. Get the code.** Click the green **Code** button on GitHub, choose **Download ZIP**, and unzip it. If you use Git, you can clone it instead:
```bash
git clone https://github.com/KrishamA1/password-breach-checker.git
cd password-breach-checker
```

**2. Create a virtual environment.** This is a private box for this project's add-ons, so they don't mix with other Python projects on your computer:
```bash
python -m venv venv
```

**3. Switch it on:**
```bash
# Windows (PowerShell)
venv\Scripts\Activate.ps1
# macOS / Linux
source venv/bin/activate
```
You should now see `(venv)` at the start of the line. On Windows, if PowerShell says scripts are disabled, run `Set-ExecutionPolicy -Scope CurrentUser RemoteSigned` once and try again.

**4. Install what it needs:**
```bash
pip install -r requirements.txt
```

That's it.

## How to use it

### Option A: the web page (easiest)
```bash
python -m pwcheck.web
```
Then open **http://127.0.0.1:5000** in your browser, type a password and press **Check password**. Press `Ctrl + C` in the terminal to stop it.

The page runs **only on your own computer** (`127.0.0.1` means "this machine"). Nobody else can reach it.

### Option B: the command line
```bash
python -m pwcheck
```
You'll be asked for the password. **Nothing appears on screen while you type**: this is normal and deliberate. Example result:

```
  Strength: █░░░░  Very weak (0/4)
  Length: 11 characters, about 26.4 bits of entropy

  ✗ BREACHED: seen 666 times in data breaches.

  Estimated time to crack:
    • Online attack on a website that limits login attempts: 1 month
    • Stolen database protected by a slow hash (Argon2, bcrypt): 1 hour
    • Stolen database protected by a fast hash (MD5, SHA-1) on GPUs: instantly

  Problems:
    ! This password has appeared in data breaches. Never use it.
    ! It is based on the common word 'summer'. Swapping letters for numbers or adding digits at the end does not fool password-cracking tools.
    ! It contains a year. Dates (birthdays, anniversaries) are easy to guess.
```

### Option C: check a whole list (for IT admins)
Put one password per line in a file, then run:
```bash
python -m pwcheck --stdin < passwords.txt
```
```
 Line  Strength     Breach count
    1  Very weak    52,373,976
    2  Very weak    21,349
    3  Strong       0
```
The passwords themselves are **never printed**, only their line numbers.

### All options
| Option | What it does |
|---|---|
| `--offline` | Skip the breach check entirely. Nothing is sent over the internet. |
| `--json` | Print the result as JSON, for use by other programs |
| `--stdin` | Read passwords from a file or pipe, one per line |
| `--no-colour` | Plain text without colours |

The command finishes with **exit code 0** if the password is strong and not breached, and **1** otherwise. This lets scripts use it as a check.

> **Why can't I type the password after the command, like `pwcheck mypassword`?**
> Because anything typed on the command line is saved in your shell history and can be seen by other programs on the computer. The tool deliberately doesn't allow it.

## Understanding the result

| Score | Label | What it means |
|---|---|---|
| 0 | Very weak | Guessable in seconds, or already leaked |
| 1 | Weak | Would fall quickly to a determined attacker |
| 2 | Fair | OK against online guessing, weak if a database is stolen |
| 3 | Strong | Hard to crack even from a stolen database |
| 4 | Very strong | Beyond the reach of realistic attacks |

**Entropy (bits)** measures unpredictability. Every extra bit **doubles** the number of guesses an attacker needs: 50 bits means about 1,000,000,000,000,000 (10^15) possibilities.

**Time to crack** depends on what the attacker has:
- **Online attack:** they are typing guesses into a real login page, which usually slows them down or locks the account. About 10 guesses per second.
- **Slow hash:** they stole the database, but the site stored passwords with a deliberately slow method (Argon2 or bcrypt). About 10,000 guesses per second.
- **Fast hash:** they stole a database that used an outdated, fast method (MD5 or SHA-1), and they have powerful graphics cards. About 10 billion guesses per second.

**Best advice:** follow the UK NCSC's guidance and use **several random words** (`harbour-violet-tractor-moonlight`). Use a **password manager** so every site gets a different password, and turn on **two-step verification**.

## How it works (technical)

### Strength estimate (`pwcheck/strength.py`, fully offline)
Cracking tools don't try random combinations first. They try the most likely candidates, so the estimate checks for those first:

1. **Common passwords:** exact matches against a built-in list.
2. **Disguised common words:** `P@ssw0rd`, `Password123!` and `!!monkey99` are all spotted by undoing "leetspeak" swaps (`@`→`a`, `0`→`o`) and stripping extra digits and symbols. A password built on a common word gets about 10 bits, plus a little for the extras.
3. **Passphrases:** three or more words are scored **per word** (about 14.3 bits each, assuming a 20,000-word dictionary), not per letter. Otherwise a 32-letter passphrase would wrongly score 188 bits.
4. **Patterns:** sequences (`abc`, `4321`, `qwerty`), repeats (`aaaa`, `abcabc`) and years (`1998`) are shrunk before counting, because they add almost nothing.
5. **Brute-force entropy** for what's left: `length × log2(character pool)`. The pool is 26 for lowercase, +26 for uppercase, +10 for digits and +33 for symbols.
6. **Rules from guidance:** under 8 characters is always "Very weak" (NIST SP 800-63B and the NCSC both set 8 as a minimum). Under 12 characters is capped at "Fair".

### Breach check (`pwcheck/breach.py`)
```
SHA-1(password) = 5BAA6 | 1E4C9B93F3F0682250B6CF8331B7EE68FD8
                  ^^^^^   ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^
                  sent    kept on this computer
GET https://api.pwnedpasswords.com/range/5BAA6     (header Add-Padding: true)
→ "1E4C9B93F3F0682250B6CF8331B7EE68FD8:52373976" … found, so breached
```
Network errors are reported clearly ("Breach check failed") and never crash the tool.

### Web page (`pwcheck/web.py`)
- Binds to `127.0.0.1` only.
- Security headers: `Content-Security-Policy` (no inline or third-party scripts), `Cache-Control: no-store` (results never cached), `X-Content-Type-Options` and `Referrer-Policy`.
- The page inserts results with `textContent`, never `innerHTML`, so nothing in a result can be run as code (no XSS).
- Passwords are limited to 256 characters, and are never logged, stored or sent back in the response.

## Project structure
```
password-breach-checker/
├── pwcheck/
│   ├── strength.py            Offline strength analysis
│   ├── breach.py              k-anonymity breach lookup
│   ├── cli.py                 Command-line tool
│   ├── web.py                 Local web page (Flask)
│   ├── common_passwords.txt   Built-in list of common passwords
│   ├── templates/, static/    Web page HTML, CSS and JavaScript
├── tests/                     25 automated tests
├── docs/                      Screenshots
├── requirements.txt           Packages needed to run
└── requirements-dev.txt       Packages needed for testing
```

## Running the tests
```bash
pip install -r requirements-dev.txt
python -m pytest -v
```
The 25 tests run **without internet**, using a fake breach service. They prove, among other things, that:
- **only the 5-character prefix is ever sent**, never the password or the full hash
- padding is always requested
- `P@ssw0rd`, `Password123!` and `!!monkey99` are all caught as weak
- a breached password is always marked "Very weak", however long it is
- offline mode never touches the network
- the web page sends its security headers and rejects bad input

## Limitations
- The strength score is an **estimate**. Real cracking tools use huge word lists and rules, and the built-in list here is small. That's why the breach check matters: it covers billions of real leaked passwords.
- Personal information isn't detected: a pet's name or your street can still be guessable.
- The breach check needs internet access, and relies on Have I Been Pwned being available.

## Glossary
| Term | Meaning |
|---|---|
| **Hash** | A one-way fingerprint of some data. The same input always gives the same hash, but the hash can't be turned back into the input. |
| **SHA-1** | A hashing method that produces 40 hexadecimal characters. Here it's used only to look things up, not to protect stored passwords. |
| **k-anonymity** | Hiding a request among many others that look the same, so nobody can tell which one you meant |
| **Entropy** | How unpredictable a password is, measured in bits. Each bit doubles the work for an attacker. |
| **Credential stuffing** | Trying passwords leaked from one site on other sites |
| **Brute force** | Trying every possible combination |
| **Argon2 / bcrypt** | Deliberately slow hashing methods that websites *should* use to store passwords |
| **MFA / two-step verification** | Needing a second proof (like a code from your phone) as well as the password |

## References
- Have I Been Pwned: [Pwned Passwords](https://haveibeenpwned.com/Passwords) and [API documentation](https://haveibeenpwned.com/API/v3)
- Cloudflare: [Validating leaked passwords with k-anonymity](https://blog.cloudflare.com/validating-leaked-passwords-with-k-anonymity/)
- Troy Hunt: [Enhancing Pwned Passwords privacy with padding](https://www.troyhunt.com/enhancing-pwned-passwords-privacy-with-padding/)
- UK NCSC: [Three random words](https://www.ncsc.gov.uk/blog-post/three-random-words-or-thinkrandom-0)
- NIST [SP 800-63B](https://pages.nist.gov/800-63-3/sp800-63b.html): digital identity guidelines (passwords)

---
Built by [Krisham Rai](https://github.com/KrishamA1), MSc Advanced Cybersecurity, Cardiff Metropolitan University. For learning and personal use.
