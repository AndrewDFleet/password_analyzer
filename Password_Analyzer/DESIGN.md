# Technical Design Document — Password Strength Analyzer & Breach Checker

**Version:** 1.0 | **Course:** CSF 432 Network Security — University of Rhode Island

---

## Overview

A command-line Python tool that evaluates password strength using entropy-based analysis and checks for breach exposure via the HaveIBeenPwned (HIBP) API. The tool runs entirely locally, transmitting only a partial hash prefix to the external API. Output is a structured terminal report covering a quantitative strength score, rule-based breakdown, and breach status.

---

## Technical Goals

- Measure password strength using **Shannon entropy** rather than rule-checking alone, producing a bits-of-randomness score that reflects the actual search space an attacker must cover.
- Integrate with HIBP using the **k-Anonymity model** — only the first 5 characters of the SHA-1 hash are sent to the API, the suffix is matched locally, so the raw password is never transmitted.
- Score passwords on a **0–100 composite scale** combining entropy points and rule-based checks, mapped to Weak / Fair / Strong / Very Strong ratings.
- Expose a clean **CLI interface** via `argparse` with a `--no-breach` flag for offline use and `getpass` for secure hidden input.
- Keep each component modular and independently testable.

---

## Module Breakdown

| Function | Responsibility |
|---|---|
| `calculate_charset_size()` | Detects character pools present (lowercase, uppercase, digits, special) and returns total pool size. |
| `calculate_entropy()` | Computes `length × log₂(charset_size)` to produce entropy in bits. |
| `analyze_strength()` | Runs rule checks, builds score from 0–100, produces rating and suggestions list. |
| `check_breach()` | SHA-1 hashes the password, sends 5-char prefix to HIBP, matches suffix locally, returns breach count. |
| `print_report()` | Assembles and prints the three-section terminal report from strength and breach results. |
| `main()` | CLI entry point — parses args, handles `getpass` input, orchestrates the pipeline. |

---

## Entropy & Scoring

**Formula:** `entropy = length × log₂(charset_size)`

Charset size is the sum of pools present: lowercase (+26), uppercase (+26), digits (+10), special chars (+32). A 12-character password using all four pools yields ~78.7 bits of entropy. The composite score awards up to 30 pts for length, 20 pts for entropy, and 5–15 pts per passing rule check. A match against the common password list zeros the score entirely regardless of other criteria.

---

## HIBP k-Anonymity

The password is hashed with SHA-1 locally. Only the first 5 characters of the hash are sent to `api.pwnedpasswords.com/range/{prefix}`. The API returns all matching suffixes and their breach counts — the suffix is matched client-side. The API never receives enough information to reconstruct the queried password, and a passive observer sees only a 5-char hash prefix shared by thousands of unrelated hashes.

---

## Key Design Decisions

| Decision | Rationale |
|---|---|
| Entropy-first scoring | Rule-based checks can be trivially gamed. Entropy measures real search space. |
| k-Anonymity for HIBP | Raw password and full hash never leave the machine. |
| `getpass` for input | Prevents password echo to terminal during interactive use. |
| Password masking in output | Report displays `P**********!` — safe against shoulder-surfing and log exposure. |
| Common password hard-fail | A common password is always weak regardless of length or character variety. |

---

*Password Strength Analyzer & Breach Checker — University of Rhode Island*