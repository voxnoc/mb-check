# voxnoc-check.sh (Read-Only MagnusBilling & Asterisk Smoke Detector)

A single-file, zero-write, zero-network-egress bash smoke detector for MagnusBilling 7/8 and Asterisk 13/20 operators.

> **Which VoxNOC repo should I use?**
> - **`voxnoc/mb-check` (this repo):** 60-second zero-dependency self-service Bash smoke detector for fast terminal checks (zero output archive, zero Python required).
> - **`voxnoc/magnusbilling-readiness-check`:** Structured Python 3.8+ inventory tool producing Markdown/JSON evidence reports before maintenance or migration.

> **Disclaimer (MIT, AS IS, NO WARRANTY):** Run only on systems you own or are explicitly authorized to inspect. Output is informational only and is **not** a security audit, penetration test, or warranty. Never share unredacted server files or credentials in public groups.

## Inspect First, Then Run (Never `curl | bash`)

```sh
curl -fsSLO https://raw.githubusercontent.com/voxnoc/mb-check/main/voxnoc-check.sh
curl -fsSLO https://raw.githubusercontent.com/voxnoc/mb-check/main/SHA256SUMS
sha256sum -c SHA256SUMS
less voxnoc-check.sh
sudo bash voxnoc-check.sh --all
```

*Why `sudo`?* Strictly read-only access to `fail2ban-client status`, effective `sshd -T`, and root/asterisk-owned config and log files. Zero files are created or modified and zero services are restarted.

Run individual modules anytime:

```sh
sudo bash voxnoc-check.sh --cve       # Dec 2026 CVEs + CVE-2023-30258 code markers + bounded IoC counts
sudo bash voxnoc-check.sh --migrate   # MB7 -> MB8 lifecycle, chan_sip/PJSIP & custom dialplan inventory
sudo bash voxnoc-check.sh --survival  # Exposed 5038/3306, Fail2Ban PJSIP silence, sshd -T, disk & backup clues
```

## Example Output (Zero Secrets, Zero Raw Config Lines, Zero IPs)

```text
==================================================================
VoxNOC Read-Only Smoke Detector v1.0.0
Scope: informational only; not a security audit or warranty.
Policy: zero writes, zero outbound traffic, zero secret echo.
==================================================================
[INFO    ] DETECTED_STACK             mb_series=MB8 ast_major=20 mb_dir=/var/www/html/mbilling
[INFO    ] CVE-2026-83804             FIX_MARKER_PRESENT (getCallFileValue in Call0800WebController.php)
[CRITICAL] CVE-2026-151096            FIX_MARKER_MISSING (voicemail CRLF fix not detected; verify upstream commit e050c2c0)
[CRITICAL] CVE-2026-151097            FIX_MARKER_MISSING (DID destination auth fix not detected; verify upstream commit e050c2c0)
[INFO    ] ASTERISK_IOC_COUNT         NO_KNOWN_INDICATOR_DETECTED (voicemail_externnotify=0 did_shell_directives=0)
SUMMARY: critical=2 (cve=2, migrate=0, survival=0) warnings=0
STATUS: REVIEW_REQUIRED (informational only; not a security audit or warranty).
```

## What It Checks (Primary Sources Verified 2026-12-29 UTC)

1. **Zero File Writes & Zero Outbound Network Traffic:** Never modifies configs, never restarts Asterisk/MariaDB/Apache, and never sends a single byte over the network.
2. **Zero Secret Echo:** Prints boolean patch markers (`FIX_MARKER_PRESENT` / `FIX_MARKER_MISSING`) and integer counts (`PATTERN_COUNT=N`) only. Never prints raw lines from `res_config_mysql.conf`, `AsteriskAccess.php`, `pjsip.conf`, or cron/systemd files.
3. **Code-Level CVE Verification (Not Just Version Strings):**
   - **CVE-2026-83804** (`Call0800WebController.php`, [NVD record](https://nvd.nist.gov/vuln/detail/CVE-2026-83804)): checks for `getCallFileValue` (upstream commit `15780dac12197af9926f32b7605c4c8dd2c84ea7`).
   - **CVE-2026-151096** (`AsteriskAccess.php`, [NVD record](https://nvd.nist.gov/vuln/detail/CVE-2026-151096)): checks for `formatVoicemailEntry` (upstream commit `e050c2c030b38e68a3055a19977eeae377bb7bc1`).
   - **CVE-2026-151097** (`DiddestinationController.php`, [NVD record](https://nvd.nist.gov/vuln/detail/CVE-2026-151097)): checks for admin-only CSV import and `context` strip (upstream commit `e050c2c030b38e68a3055a19977eeae377bb7bc1`).
   - **CVE-2023-30258** (`lib/icepay/icepay.php`, [NVD record](https://nvd.nist.gov/vuln/detail/CVE-2023-30258)): checks for vulnerable `democ` + standalone `exec(` pattern (avoids false positives on `curl_exec`).
   - *Distro-backport caveat:* Always verify Debian/Ubuntu security backports and exact upstream commit hashes before classifying a host.
4. **Honest MagnusBilling 7 Lifecycle Notice:** Critical and security fixes for MagnusBilling 7 end December 31, 2026, and regular maintenance ends January 1, 2027. Existing installations continue running without patches, and in-place upgrades to MagnusBilling 8 are not supported.
5. **Asterisk 20 / MB8 Compatible (Low False-Positive Design):** Skips legacy `res_config_mysql.conf` and `allowguest` checks on Asterisk 20 PJSIP, reads effective `sshd -T`, checks `logger*.conf` and `/usr/lib64`, and notes firewall/reverse-proxy/external-backup caveats.

## Need a Full Audit, Migration, or 24/7 Operations?

Self-serve checkout is live via **USDT (BEP20 / Binance Pay)**:
- **Readiness Check ($99 one-time):** Full read-only report delivered within 24 hours of access and screening (credited toward Month 1 if you move to a monthly plan): https://voxnoc.com/readiness-check
- **MagnusBilling 7 to 8 Migration ($450 standalone):** Side-by-side build with live test calls and rollback ready ($450 credited back over your first 3 monthly bills if you start with Managed at $499/mo): https://voxnoc.com/magnusbilling-7-to-8-migration
- **24/7 Operations (`Watch` $149/mo | `Managed` $499/mo | `Managed+` $899/mo):** https://voxnoc.com/plans

## Free Technical References

- Security hardening & Dec 2026 advisories: https://voxnoc.com/knowledge/magnusbilling-security-hardening-cve
- MB7 to MB8 side-by-side migration guide: https://voxnoc.com/knowledge/magnusbilling-7-to-8-migration-steps
- Backup & restore verification guide: https://voxnoc.com/knowledge/magnusbilling-backup-restore
