# Incident Summary: Brute-Force Login Attempt

**Source:** `sample_auth.log` (made-up sample data, no real users or IPs)
**Severity:** Medium (no successful login from the attacking IP)

## What happened

An external IP, `203.0.113.50`, made 6 failed login attempts in under 45 seconds,
trying the usernames `admin`, `root` and `test`. This pattern is typical of an
automated brute-force or password-guessing tool. The detector flagged it with the
rule "5 or more failures within 2 minutes".

## Timeline

| Time | Event |
|------|-------|
| 2026-01-10 08:15 - 10:05 | Normal activity: many successful logins, a few isolated failures. |
| 2026-01-10 08:16, 09:15 | `192.168.1.25` fails for `admin` (3, then 2 attempts). Not flagged, below threshold. |
| 2026-01-10 08:21, 09:00 | `10.0.0.5` fails for `root` (2 attempts each time). Not flagged. |
| 2026-01-15 10:00:00 | `203.0.113.50` starts failing logins. |
| 2026-01-15 10:00:41 | 6th failure in 41 seconds. Alert raised. |

## Impact

- No successful login from `203.0.113.50` appears in the log.
- The attacker targeted privileged usernames (`admin`, `root`), which would be
  serious if one had a weak password.
- A few malformed lines were skipped by the parser.

## Recommendations

1. **Account lockout:** lock an account for a few minutes after several failed attempts.
2. **Rate limiting:** limit login attempts per IP (for example with fail2ban or a firewall rule).
3. **Disable direct root login** and use strong passwords or key-based SSH authentication.
4. **Multi-factor authentication** for admin accounts.
5. **Keep alerting on:** send these alerts to email or a monitoring tool so someone sees them quickly.
