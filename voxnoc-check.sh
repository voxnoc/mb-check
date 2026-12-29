#!/usr/bin/env bash
# voxnoc-check.sh - Read-only, zero-network MagnusBilling & Asterisk smoke detector
# License: MIT (AS IS, NO WARRANTY). Run only on systems you own or are authorized to inspect.
# Informational only: this script is NOT a full security audit, forensic investigation, or warranty.
# Zero file writes, zero service restarts, zero outbound network calls, zero secret echo.

set -uo pipefail
PATH="${PATH}:/usr/sbin:/sbin"

VERSION="1.0.0"
ROOT_PREFIX=""
MB_DIR=""
MB_DIR_EXPLICIT=0
AST_DIR="/etc/asterisk"
SPOOL_OUT="/var/spool/asterisk/outgoing"
LOG_AST="/var/log/asterisk"
MODE_CVE=0
MODE_MIGRATE=0
MODE_SURVIVAL=0

CRIT_CVE=0
CRIT_MB7=0
CRIT_SURVIVAL_SEC=0
CRIT_SURVIVAL_DISK=0
WARN_COUNT=0

usage() {
  cat <<'EOF'
Usage: sudo bash voxnoc-check.sh [--cve] [--migrate] [--survival] [--all] [--root DIR] [--mb-dir DIR] [--ast-dir DIR]
  --cve       Check code-level patch markers for Dec 2026 CVEs + CVE-2023-30258 and local IoC counts
  --migrate   Check MB7/MB8 lifecycle, chan_sip/PJSIP inventory, and custom dialplan risks
  --survival  Check 5 high-impact survival signals (ports, Fail2Ban PJSIP, sshd -T, disk, backup clues)
  --all       Run all 3 read-only modules (default if no module flag is provided)
  --root DIR  Optional filesystem root prefix for offline/fixture testing
  --version   Show version
  --help      Show this help
EOF
}

require_arg() {
  if [ "$2" -lt 2 ]; then
    echo "Missing value for $1" >&2
    usage >&2
    exit 2
  fi
}

while [ $# -gt 0 ]; do
  case "$1" in
    --cve) MODE_CVE=1 ;;
    --migrate) MODE_MIGRATE=1 ;;
    --survival) MODE_SURVIVAL=1 ;;
    --all) MODE_CVE=1; MODE_MIGRATE=1; MODE_SURVIVAL=1 ;;
    --root) require_arg "$1" "$#"; ROOT_PREFIX="$2"; shift ;;
    --mb-dir) require_arg "$1" "$#"; MB_DIR="$2"; MB_DIR_EXPLICIT=1; shift ;;
    --ast-dir) require_arg "$1" "$#"; AST_DIR="$2"; shift ;;
    --version) echo "voxnoc-check.sh ${VERSION}"; exit 0 ;;
    --help|-h) usage; exit 0 ;;
    *) echo "Unknown option: $1" >&2; usage >&2; exit 2 ;;
  esac
  shift
done

if [ "$MODE_CVE" -eq 0 ] && [ "$MODE_MIGRATE" -eq 0 ] && [ "$MODE_SURVIVAL" -eq 0 ]; then
  MODE_CVE=1; MODE_MIGRATE=1; MODE_SURVIVAL=1
fi

if [ "$MB_DIR_EXPLICIT" -eq 0 ]; then
  for cand in /var/www/html/mbilling /var/www/mbilling /var/www/html; do
    if [ -d "${ROOT_PREFIX}${cand}/protected" ]; then
      MB_DIR="$cand"
      break
    fi
  done
  [ -z "$MB_DIR" ] && MB_DIR="/var/www/html/mbilling"
fi

P_MB="${ROOT_PREFIX}${MB_DIR}"
P_AST="${ROOT_PREFIX}${AST_DIR}"
P_SPOOL="${ROOT_PREFIX}${SPOOL_OUT}"
P_LOG="${ROOT_PREFIX}${LOG_AST}"

emit() { printf '[%-8s] %-26s %s\n' "$1" "$2" "$3"; }

# Strip Asterisk ';' comment lines; bounded to 10 MB read for safety on live switches
count_conf_pattern() {
  local pat="$1" file="$2"
  if [ -r "$file" ]; then
    head -c 10485760 "$file" 2>/dev/null | grep -Ev '^[[:space:]]*;' 2>/dev/null | grep -Eic -- "$pat" 2>/dev/null || true
  else
    echo "0"
  fi
}

# Read RECENT tail of append-only log files (never head)
count_log_tail() {
  local pat="$1" file="$2"
  if [ -r "$file" ]; then
    tail -n 50000 "$file" 2>/dev/null | grep -Eic -- "$pat" 2>/dev/null || true
  else
    echo "0"
  fi
}

detect_ast_major() {
  if [ -n "$ROOT_PREFIX" ] && [ -r "${ROOT_PREFIX}/etc/voxnoc-fixture-ast-major" ]; then
    head -n 1 "${ROOT_PREFIX}/etc/voxnoc-fixture-ast-major" | tr -dc '0-9'
    return
  fi
  if command -v asterisk >/dev/null 2>&1; then
    asterisk -V 2>/dev/null | grep -Eo '[0-9]+' | head -n 1 || true
  fi
}

detect_mb_series() {
  if [ -r "${P_MB}/protected/components/AsteriskAccess.php" ]; then
    if grep -Eq 'pjsip_magnus|getPjsipEndpoint' "${P_MB}/protected/components/AsteriskAccess.php" 2>/dev/null; then
      echo "MB8"
      return
    fi
    echo "MB7_OR_OLDER"
    return
  fi
  echo "NOT_FOUND"
}

AST_MAJOR="$(detect_ast_major)"
MB_SERIES="$(detect_mb_series)"

echo "=================================================================="
echo "VoxNOC Read-Only Smoke Detector v${VERSION}"
echo "Scope: informational only; not a security audit or warranty."
echo "Policy: zero writes, zero outbound traffic, zero secret echo."
echo "=================================================================="
emit "INFO" "DETECTED_STACK" "mb_series=${MB_SERIES} ast_major=${AST_MAJOR:-unknown} mb_dir=${MB_DIR}"

if [ -z "$ROOT_PREFIX" ] && [ "$(id -u)" -ne 0 ]; then
  emit "WARN" "NOT_ROOT" "Running as non-root; re-run with sudo for fail2ban-client, sshd -T, and protected Asterisk files"
  WARN_COUNT=$((WARN_COUNT + 1))
fi

# ------------------------------------------------------------------
# MODULE 1: --cve (Code-level patch markers + bounded IoC counts)
# ------------------------------------------------------------------
run_cve() {
  echo ""
  echo "--- [MODULE: CVE & COMPROMISE SMOKE CHECK] ---"
  if [ ! -d "$P_MB" ]; then
    emit "INFO" "MB_PATH" "NOT_FOUND (${MB_DIR}); pass --mb-dir if installed elsewhere"
    return
  fi

  # CVE-2026-83804 (Call0800WebController.php CRLF call-file injection; commit 15780dac)
  local f_call="${P_MB}/protected/controllers/Call0800WebController.php"
  if [ -r "$f_call" ]; then
    if grep -q 'function getCallFileValue' "$f_call" 2>/dev/null; then
      emit "INFO" "CVE-2026-83804" "FIX_MARKER_PRESENT (getCallFileValue in Call0800WebController.php)"
    else
      emit "CRITICAL" "CVE-2026-83804" "FIX_MARKER_MISSING (unauth call-file CRLF fix not detected; verify upstream commit 15780dac)"
      CRIT_CVE=$((CRIT_CVE + 1))
    fi
  else
    emit "INFO" "CVE-2026-83804" "FILE_NOT_READABLE (Call0800WebController.php)"
  fi

  # CVE-2026-151096 (AsteriskAccess.php voicemail display-name CRLF; commit e050c2c0)
  local f_ast="${P_MB}/protected/components/AsteriskAccess.php"
  if [ -r "$f_ast" ]; then
    if grep -q 'function formatVoicemailEntry' "$f_ast" 2>/dev/null; then
      emit "INFO" "CVE-2026-151096" "FIX_MARKER_PRESENT (formatVoicemailEntry in AsteriskAccess.php)"
    else
      emit "CRITICAL" "CVE-2026-151096" "FIX_MARKER_MISSING (voicemail CRLF fix not detected; verify upstream commit e050c2c0)"
      CRIT_CVE=$((CRIT_CVE + 1))
    fi
  else
    emit "INFO" "CVE-2026-151096" "FILE_NOT_READABLE (AsteriskAccess.php)"
  fi

  # CVE-2026-151097 (DiddestinationController.php missing auth in DID Destination; commit e050c2c0)
  local f_did="${P_MB}/protected/controllers/DiddestinationController.php"
  if [ -r "$f_did" ]; then
    if grep -q 'function actionImportFromCsv' "$f_did" 2>/dev/null && grep -Eq "unset\(\\\$values\[['\"]context['\"]\]\)" "$f_did" 2>/dev/null; then
      emit "INFO" "CVE-2026-151097" "FIX_MARKER_PRESENT (admin guard and context strip in DiddestinationController.php)"
    else
      emit "CRITICAL" "CVE-2026-151097" "FIX_MARKER_MISSING (DID destination auth fix not detected; verify upstream commit e050c2c0)"
      CRIT_CVE=$((CRIT_CVE + 1))
    fi
  else
    emit "INFO" "CVE-2026-151097" "FILE_NOT_READABLE (DiddestinationController.php)"
  fi

  # CVE-2023-30258 (lib/icepay/icepay.php democ param + standalone exec, NOT curl_exec)
  local f_ice="${P_MB}/lib/icepay/icepay.php"
  if [ -r "$f_ice" ]; then
    if grep -Eq '\$_(GET|REQUEST)\[.*democ' "$f_ice" 2>/dev/null && grep -Eq '(^|[^A-Za-z0-9_])exec[[:space:]]*\(' "$f_ice" 2>/dev/null; then
      emit "CRITICAL" "CVE-2023-30258" "VULN_MARKER_PRESENT (legacy democ exec pattern in icepay.php)"
      CRIT_CVE=$((CRIT_CVE + 1))
    else
      emit "INFO" "CVE-2023-30258" "NO_KNOWN_INDICATOR_DETECTED (icepay.php present without democ exec marker)"
    fi
  else
    emit "INFO" "CVE-2023-30258" "NO_KNOWN_INDICATOR_DETECTED (icepay.php absent)"
  fi

  # Bounded read-only IoC counts (Zero-Secret-Echo: integer counts only, ';' comments stripped)
  local vm_hits did_hits call_files dropper_hits
  vm_hits="$(count_conf_pattern 'externnotify[[:space:]]*=' "${P_AST}/voicemail_magnus.conf")"
  did_hits="$(count_conf_pattern '(^|[^A-Za-z0-9_])(System|TrySystem|SHELL)[[:space:]]*\(' "${P_AST}/extensions_magnus_did.conf")"
  if [ "${vm_hits:-0}" -gt 0 ] || [ "${did_hits:-0}" -gt 0 ]; then
    emit "CRITICAL" "ASTERISK_IOC_COUNT" "voicemail_externnotify=${vm_hits} did_shell_directives=${did_hits} (inspect manually)"
    CRIT_CVE=$((CRIT_CVE + 1))
  else
    emit "INFO" "ASTERISK_IOC_COUNT" "NO_KNOWN_INDICATOR_DETECTED (voicemail_externnotify=0 did_shell_directives=0)"
  fi

  call_files=0
  if [ -d "$P_SPOOL" ] && [ -r "$P_SPOOL" ]; then
    call_files="$(find "$P_SPOOL" -maxdepth 1 -type f 2>/dev/null | head -n 500 | wc -l | tr -dc '0-9')"
  fi
  if [ "${call_files:-0}" -gt 20 ]; then
    emit "WARN" "SPOOL_CALL_FILES" "PATTERN_COUNT=${call_files} pending files in outgoing spool"
    WARN_COUNT=$((WARN_COUNT + 1))
  else
    emit "INFO" "SPOOL_CALL_FILES" "NO_KNOWN_INDICATOR_DETECTED (pending_files=${call_files:-0})"
  fi

  dropper_hits=0
  for dpath in "${ROOT_PREFIX}/root/prog" "${ROOT_PREFIX}/var/Crack" "${ROOT_PREFIX}/opt/sipserver"; do
    [ -e "$dpath" ] && dropper_hits=$((dropper_hits + 1))
  done
  if [ "$dropper_hits" -gt 0 ]; then
    emit "CRITICAL" "KNOWN_DROPPER_PATHS" "PATTERN_COUNT=${dropper_hits} suspicious legacy dropper path(s) present"
    CRIT_CVE=$((CRIT_CVE + 1))
  else
    emit "INFO" "KNOWN_DROPPER_PATHS" "NO_KNOWN_INDICATOR_DETECTED (count=0)"
  fi
}

# ------------------------------------------------------------------
# MODULE 2: --migrate (MB7 EOL complexity & PJSIP blast-radius check)
# ------------------------------------------------------------------
run_migrate() {
  echo ""
  echo "--- [MODULE: MB7 -> MB8 MIGRATION COMPLEXITY CHECK] ---"
  local os_id="unknown" os_ver="unknown"
  if [ -r "${ROOT_PREFIX}/etc/os-release" ]; then
    os_id="$(grep -E '^ID=' "${ROOT_PREFIX}/etc/os-release" | head -n 1 | cut -d= -f2 | tr -d '"')"
    os_ver="$(grep -E '^VERSION_ID=' "${ROOT_PREFIX}/etc/os-release" | head -n 1 | cut -d= -f2 | tr -d '"')"
  fi
  emit "INFO" "OS_RELEASE" "id=${os_id} version=${os_ver}"
  if [ "$os_id" = "centos" ] && [ "${os_ver%%.*}" = "7" ]; then
    emit "CRITICAL" "OS_LIFECYCLE" "CentOS 7 is End-of-Life; side-by-side migration to a supported Debian/Ubuntu host is required"
    CRIT_MB7=$((CRIT_MB7 + 1))
  fi

  if [ "$MB_SERIES" = "MB7_OR_OLDER" ]; then
    emit "CRITICAL" "MB7_LIFECYCLE" "MB7 detected. Critical and security fixes end Dec 31, 2026 and regular maintenance ends Jan 1, 2027; existing installations keep running without patches, and in-place upgrades to MB8 are not supported."
    CRIT_MB7=$((CRIT_MB7 + 1))
  elif [ "$MB_SERIES" = "MB8" ]; then
    emit "INFO" "MB_LIFECYCLE" "MB8 code markers detected (verify latest upstream security commits)"
  fi

  local sip_peers=0 pjsip_eps=0 custom_dial_sip=0
  for sf in "${P_AST}/sip_magnus.conf" "${P_AST}/sip_magnus_user.conf" "${P_AST}/sip_buddies.conf"; do
    if [ -r "$sf" ]; then
      local s_cnt
      s_cnt="$(head -c 10485760 "$sf" 2>/dev/null | grep -Ev '^[[:space:]]*;' | grep -E '^\[[^]]+\]' | grep -Ev '^\[(general|authentication)\]' | wc -l | tr -dc '0-9')"
      sip_peers=$((sip_peers + ${s_cnt:-0}))
    fi
  done
  for pf in "${P_AST}/pjsip_magnus.conf" "${P_AST}/pjsip_magnus_user.conf"; do
    [ -r "$pf" ] && pjsip_eps=$((pjsip_eps + $(count_conf_pattern '^type[[:space:]]*=[[:space:]]*endpoint' "$pf")))
  done
  for cf in "${P_AST}"/*_custom*.conf; do
    [ -r "$cf" ] && custom_dial_sip=$((custom_dial_sip + $(count_conf_pattern 'Dial\(SIP/' "$cf")))
  done

  emit "INFO" "SIP_INVENTORY" "chan_sip_sections=${sip_peers} pjsip_endpoints=${pjsip_eps}"
  if [ "$custom_dial_sip" -gt 0 ]; then
    emit "WARN" "CUSTOM_DIAL_SIP" "PATTERN_COUNT=${custom_dial_sip} Dial(SIP/...) reference(s) in *_custom*.conf need PJSIP rewrite before cutover"
    WARN_COUNT=$((WARN_COUNT + 1))
  else
    emit "INFO" "CUSTOM_DIAL_SIP" "NO_KNOWN_INDICATOR_DETECTED (count=0)"
  fi

  if [ -n "$AST_MAJOR" ] && [ "$AST_MAJOR" -lt 20 ]; then
    emit "WARN" "ASTERISK_MAJOR" "Asterisk ${AST_MAJOR} detected; MB8 targets Asterisk 20 with PJSIP and rebuilt app_mbilling.so"
    WARN_COUNT=$((WARN_COUNT + 1))
  fi

  if [ -r "${ROOT_PREFIX}/usr/lib/asterisk/modules/app_mbilling.so" ] || [ -r "${ROOT_PREFIX}/usr/lib64/asterisk/modules/app_mbilling.so" ]; then
    emit "INFO" "APP_MBILLING" "PRESENT (rebuild against Asterisk 20 headers during migration; never copy binary across OS/Asterisk majors)"
  else
    emit "INFO" "APP_MBILLING" "NOT_FOUND_IN_DEFAULT_MODULE_DIR"
  fi
}

# ------------------------------------------------------------------
# MODULE 3: --survival (5 business-ending binary alarms)
# ------------------------------------------------------------------
run_survival() {
  echo ""
  echo "--- [MODULE: 5-SIGNAL SURVIVAL CHECK] ---"
  local skip_live=0
  [ -n "$ROOT_PREFIX" ] && skip_live=1

  # 1. Exposed AMI 5038 / MySQL 3306 / HTTP 80 (firewall and reverse-proxy aware)
  if [ "$skip_live" -eq 0 ] && command -v ss >/dev/null 2>&1; then
    local ss_out
    ss_out="$(ss -tuln 2>/dev/null || true)"
    if printf '%s\n' "$ss_out" | grep -Eq '(0\.0\.0\.0|\*|\[::\]):5038\b'; then
      emit "CRITICAL" "EXPOSED_AMI_5038" "Asterisk AMI port 5038 bound to wildcard interface (bind to 127.0.0.1 or verify firewall blocks external access)"
      CRIT_SURVIVAL_SEC=$((CRIT_SURVIVAL_SEC + 1))
    else
      emit "INFO" "EXPOSED_AMI_5038" "NO_KNOWN_INDICATOR_DETECTED"
    fi
    if printf '%s\n' "$ss_out" | grep -Eq '(0\.0\.0\.0|\*|\[::\]):3306\b'; then
      emit "CRITICAL" "EXPOSED_MYSQL_3306" "MariaDB/MySQL port 3306 bound to wildcard interface (bind to 127.0.0.1 or verify firewall blocks external access)"
      CRIT_SURVIVAL_SEC=$((CRIT_SURVIVAL_SEC + 1))
    else
      emit "INFO" "EXPOSED_MYSQL_3306" "NO_KNOWN_INDICATOR_DETECTED"
    fi
    if printf '%s\n' "$ss_out" | grep -Eq '(0\.0\.0\.0|\*|\[::\]):80\b' && ! printf '%s\n' "$ss_out" | grep -Eq ':443\b'; then
      emit "WARN" "HTTP_ONLY_CHECK" "Port 80 listening without local 443 (ignore if TLS terminates at an external reverse proxy/tunnel)"
      WARN_COUNT=$((WARN_COUNT + 1))
    fi
  else
    emit "INFO" "PORT_BINDINGS" "SKIPPED_IN_OFFLINE_FIXTURE_MODE"
  fi

  # 2. Fail2Ban PJSIP silent-failure detector (all logger*.conf + multi-jail sum + nft/iptables clue)
  local has_sec_log=0
  for lconf in "${P_AST}"/logger*.conf; do
    if [ -r "$lconf" ] && grep -Ev '^[[:space:]]*;' "$lconf" 2>/dev/null | grep -Eq '^[[:space:]]*[^=]+=>.*\bsecurity\b'; then
      has_sec_log=1
      break
    fi
  done
  if [ "$has_sec_log" -eq 0 ] && [ -d "$P_AST" ]; then
    emit "CRITICAL" "ASTERISK_SEC_LOG" "No active 'security' channel found in logger*.conf (Fail2Ban PJSIP filters remain blind without it)"
    CRIT_SURVIVAL_SEC=$((CRIT_SURVIVAL_SEC + 1))
  elif [ "$has_sec_log" -eq 1 ]; then
    emit "INFO" "ASTERISK_SEC_LOG" "security channel marker present in logger*.conf"
  fi

  if [ "$skip_live" -eq 0 ] && command -v fail2ban-client >/dev/null 2>&1; then
    local f2b_status f2b_rc fw_hint="unknown"
    f2b_status="$(fail2ban-client status 2>/dev/null)"
    f2b_rc=$?
    if command -v nft >/dev/null 2>&1; then fw_hint="nftables-present"; elif command -v iptables >/dev/null 2>&1; then fw_hint="iptables-present"; fi
    if [ "$f2b_rc" -ne 0 ]; then
      emit "INFO" "FAIL2BAN_RUNTIME" "PERMISSION_DENIED_OR_STOPPED (re-run with sudo to inspect active jails; fw=${fw_hint})"
    else
      local jails_found total_banned=0 j_cnt=0 sec_file="${P_LOG}/security" failed_tail=0
      [ ! -r "$sec_file" ] && [ -r "${P_LOG}/security.log" ] && sec_file="${P_LOG}/security.log"
      jails_found="$(printf '%s\n' "$f2b_status" | grep -Eio '(asterisk|pjsip|magnus|sip)[^,[:space:]]*' | sort -u || true)"
      if [ -z "$jails_found" ]; then
        emit "CRITICAL" "FAIL2BAN_ASTERISK" "No active asterisk/pjsip/sip jail detected in fail2ban-client status (fw=${fw_hint})"
        CRIT_SURVIVAL_SEC=$((CRIT_SURVIVAL_SEC + 1))
      else
        for j in $jails_found; do
          j_cnt=$((j_cnt + 1))
          local jb
          jb="$(fail2ban-client status "$j" 2>/dev/null | awk -F: '/Currently banned/{gsub(/[^0-9]/,"",$2); print $2}' | head -n 1)"
          total_banned=$((total_banned + ${jb:-0}))
        done
        failed_tail="$(count_log_tail 'FailedACL|InvalidPassword|ChallengeResponseFailed|Wrong password' "$sec_file")"
        if [ "$total_banned" -eq 0 ] && [ "${failed_tail:-0}" -gt 50 ]; then
          emit "CRITICAL" "FAIL2BAN_SILENT" "jails=${j_cnt} total_banned=0 despite recent_auth_failures=${failed_tail} in last 50k lines (fw=${fw_hint}; verify PJSIP filter and banaction)"
          CRIT_SURVIVAL_SEC=$((CRIT_SURVIVAL_SEC + 1))
        else
          emit "INFO" "FAIL2BAN_ASTERISK" "jails=${j_cnt} total_banned=${total_banned} recent_auth_failures=${failed_tail:-0} fw=${fw_hint}"
        fi
      fi
    fi
  else
    emit "INFO" "FAIL2BAN_RUNTIME" "SKIPPED_OR_NOT_INSTALLED"
  fi

  # 3. SSH posture via sshd -T (handles Ubuntu 24.04 sshd_config.d and ssh.socket)
  if [ "$skip_live" -eq 0 ] && command -v sshd >/dev/null 2>&1; then
    local ssh_dump ssh_rc root_login pass_auth
    ssh_dump="$(sshd -T 2>/dev/null)"
    ssh_rc=$?
    if [ "$ssh_rc" -ne 0 ]; then
      emit "INFO" "SSH_POSTURE" "SKIPPED_REQUIRES_ROOT (re-run with sudo for effective sshd -T)"
    else
      root_login="$(printf '%s\n' "$ssh_dump" | awk '$1=="permitrootlogin"{print $2}' | head -n 1)"
      pass_auth="$(printf '%s\n' "$ssh_dump" | awk '$1=="passwordauthentication"{print $2}' | head -n 1)"
      if [ "$root_login" = "yes" ] && [ "$pass_auth" = "yes" ]; then
        emit "WARN" "SSH_POSTURE" "permitrootlogin=yes and passwordauthentication=yes (effective sshd -T)"
        WARN_COUNT=$((WARN_COUNT + 1))
      else
        emit "INFO" "SSH_POSTURE" "permitrootlogin=${root_login:-unknown} passwordauthentication=${pass_auth:-unknown}"
      fi
    fi
  else
    emit "INFO" "SSH_POSTURE" "SKIPPED_IN_OFFLINE_FIXTURE_MODE"
  fi

  # 4. Disk exhaustion check (df -P, read-only)
  if [ "$skip_live" -eq 0 ] && command -v df >/dev/null 2>&1; then
    local max_pct
    max_pct="$(df -P / /var 2>/dev/null | awk 'NR>1{gsub(/%/,"",$5); if($5+0>m) m=$5+0} END{print m+0}')"
    if [ "${max_pct:-0}" -ge 90 ]; then
      emit "CRITICAL" "DISK_HEADROOM" "usage=${max_pct}% (>=90% risks MariaDB/CDR write failure)"
      CRIT_SURVIVAL_DISK=$((CRIT_SURVIVAL_DISK + 1))
    elif [ "${max_pct:-0}" -ge 80 ]; then
      emit "WARN" "DISK_HEADROOM" "usage=${max_pct}% (>=80% review CDR/log retention)"
      WARN_COUNT=$((WARN_COUNT + 1))
    else
      emit "INFO" "DISK_HEADROOM" "NO_KNOWN_INDICATOR_DETECTED (max_usage=${max_pct:-0}%)"
    fi
  else
    emit "INFO" "DISK_HEADROOM" "SKIPPED_IN_OFFLINE_FIXTURE_MODE"
  fi

  # 5. Off-site backup clue check (scans cron, spool crontabs, and systemd .service units; zero secret echo)
  local offsite_clues=0
  for cpath in \
    "${ROOT_PREFIX}/etc/crontab" \
    "${ROOT_PREFIX}/etc/cron.d"/* \
    "${ROOT_PREFIX}/var/spool/cron/crontabs/root" \
    "${ROOT_PREFIX}/var/spool/cron/root" \
    "${ROOT_PREFIX}/etc/systemd/system"/*.service; do
    if [ -r "$cpath" ] && [ -f "$cpath" ]; then
      if grep -Eiq 'rclone|restic|borg|s3://|b2:|rsync[[:space:]].*@|scp[[:space:]]' "$cpath" 2>/dev/null; then
        offsite_clues=$((offsite_clues + 1))
      fi
    fi
  done
  if [ "$offsite_clues" -eq 0 ]; then
    emit "WARN" "BACKUP_OFFSITE_CLUE" "NO_LOCAL_OFFSITE_JOB_DETECTED (verify external, hypervisor, or pull backups independently)"
    WARN_COUNT=$((WARN_COUNT + 1))
  else
    emit "INFO" "BACKUP_OFFSITE_CLUE" "LOCAL_OFFSITE_JOB_MARKER_FOUND (count=${offsite_clues}; verify restore drills independently)"
  fi

  # Deliberately skips res_config_mysql.conf and allowguest on Asterisk 20 PJSIP to prevent false positives.
}

[ "$MODE_CVE" -eq 1 ] && run_cve
[ "$MODE_MIGRATE" -eq 1 ] && run_migrate
[ "$MODE_SURVIVAL" -eq 1 ] && run_survival

CRIT_SURVIVAL=$((CRIT_SURVIVAL_SEC + CRIT_SURVIVAL_DISK))
TOTAL_CRIT=$((CRIT_CVE + CRIT_MB7 + CRIT_SURVIVAL))
echo ""
echo "=================================================================="
echo "SUMMARY: critical=${TOTAL_CRIT} (cve=${CRIT_CVE}, migrate=${CRIT_MB7}, survival=${CRIT_SURVIVAL}) warnings=${WARN_COUNT}"
if [ "$TOTAL_CRIT" -eq 0 ] && [ "$WARN_COUNT" -eq 0 ]; then
  echo "STATUS: NO_KNOWN_INDICATOR_DETECTED (informational only; not a security audit or warranty)."
  echo "NOTE: Surface smoke checks do not verify CDR billing accuracy, hidden backdoors, or backup restore drills."
  echo "=================================================================="
  exit 0
fi

echo "STATUS: REVIEW_REQUIRED (informational only; not a security audit or warranty)."
echo ""
echo "[NEXT STEPS]"
if [ "$CRIT_CVE" -gt 0 ]; then
  echo "- Free CVE Reference: https://voxnoc.com/knowledge/magnusbilling-security-hardening-cve"
  echo "- Readiness Check (\$99, report within 24h of access and screening, USDT BEP20 / Binance Pay, credited to Month 1 if you upgrade): https://voxnoc.com/readiness-check"
fi
if [ "$CRIT_MB7" -gt 0 ]; then
  echo "- Free MB7 -> MB8 Migration Steps: https://voxnoc.com/knowledge/magnusbilling-7-to-8-migration-steps"
  echo "- Side-by-Side Migration (\$450 standalone; credited back over first 3 Managed \$499/mo bills, USDT BEP20 / Binance Pay): https://voxnoc.com/magnusbilling-7-to-8-migration"
fi
if [ "$CRIT_SURVIVAL_SEC" -gt 0 ]; then
  if [ "$CRIT_CVE" -eq 0 ]; then
    echo "- Free Hardening Reference: https://voxnoc.com/knowledge/magnusbilling-security-hardening-cve"
  fi
  echo "- Independent External Watch (\$149/mo) or Managed (\$499/mo, USDT BEP20 / Binance Pay): https://voxnoc.com/plans"
fi
if [ "$CRIT_SURVIVAL_DISK" -gt 0 ]; then
  echo "- Free Backup & Restore Reference: https://voxnoc.com/knowledge/magnusbilling-backup-restore"
  echo "- Managed Operations with daily off-site backups (\$499/mo): https://voxnoc.com/plans"
fi
if [ "$TOTAL_CRIT" -eq 0 ] && [ "$WARN_COUNT" -gt 0 ]; then
  echo "- Free Hardening & Backup Guides: https://voxnoc.com/knowledge/magnusbilling-backup-restore"
  echo "- Want a full 24h Readiness Check (\$99, USDT BEP20 / Binance Pay)? https://voxnoc.com/readiness-check"
fi
echo "=================================================================="
exit 0
