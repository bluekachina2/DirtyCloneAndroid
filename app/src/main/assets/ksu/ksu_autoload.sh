#!/system/bin/sh
# ksu_autoload.sh — DirtyClone / CVE-2026-43503 -> KernelSU-Next late-load
# Supports: SELinux fallbacks, direct insmod, --soft-reboot, vendor_modprobe domain switch,
# partition protection (BLKROSET), disabling KSU modules, and cleanup.

set -u
LOG=/data/local/tmp/ksu_autoload.log
TMP=/data/local/tmp
KSud="${KSUD_PATH:-$TMP/ksud}"
MAGISKPOLICY="$TMP/magiskpolicy"

# Extras flags (passed from AutoRoot via env vars)
PROTECT_PARTITIONS="${PROTECT_PARTITIONS:-1}"
DISABLE_KSU_MODULES="${DISABLE_KSU_MODULES:-0}"
SOFT_REBOOT_AFTER="${SOFT_REBOOT_AFTER:-0}"
VENDOR_MODPROBE_FALLBACK="${VENDOR_MODPROBE_FALLBACK:-1}"

: > "$LOG"
log() { echo "[$(date +%H:%M:%S)] $*" | tee -a "$LOG"; }

log "=== KSU autoload start ==="
log "id: $(id 2>&1)"
log "context: $(cat /proc/self/attr/current 2>&1)"
log "uname: $(uname -r 2>&1)"

# ---------- KMI detection ----------
UNAME=$(uname -r 2>/dev/null)
case "$UNAME" in
  *5.15*android13*) KMI="android13-5.15" ;;
  *5.15*android14*) KMI="android14-5.15" ;;
  *6.1*android14*)  KMI="android14-6.1" ;;
  *6.6*android16*)  KMI="android16-6.6" ;;
  *6.6*)            KMI="android15-6.6" ;;
  *6.12*android16*) KMI="android16-6.12" ;;
  *6.12*android17*) KMI="android17-6.12" ;;
  *6.18*android17*) KMI="android17-6.18" ;;
  *) log "FATAL: unsupported kernel: $UNAME"; exit 10 ;;
esac
KO="$TMP/aarch64_${KMI}_kernelsu.ko"
log "KMI=$KMI KO=$KO"

[ -x "$KSud" ] || { log "FATAL: $KSud missing/not executable"; exit 11; }
[ -f "$KO" ]  || { log "FATAL: $KO missing"; exit 12; }

# ---------- Recovery: disable KSU modules ----------
if [ "$DISABLE_KSU_MODULES" -eq 1 ]; then
  log "--- Disabling all KernelSU modules ---"
  if [ -d /data/adb/modules ]; then
    for d in /data/adb/modules/*; do
      [ -d "$d" ] && touch "$d/disable" 2>/dev/null && log "  disabled $(basename "$d")"
    done
  fi
fi

# ---------- Partition protection (BLKROSET) ----------
if [ "$PROTECT_PARTITIONS" -eq 1 ]; then
  log "--- Partition protection: marking critical partitions read-only ---"
  if command -v blockdev >/dev/null 2>&1; then
    for part in super misc steady; do
      for dev in /dev/block/by-name/$part /dev/block/platform/*/by-name/$part; do
        [ -e "$dev" ] && blockdev --setro "$dev" 2>/dev/null && log "  RO: $dev"
      done
    done
    for dev in /dev/block/by-name/*_a /dev/block/by-name/*_b; do
      [ -e "$dev" ] && blockdev --setro "$dev" 2>/dev/null
    done
  else
    log "  blockdev not found; skipping partition protection"
  fi
fi

# ---------- Approach 1: diagnose SELinux state ----------
log "--- Approach 1: diagnose ---"
SELINUX_STATE=$(getenforce 2>/dev/null)
log "getenforce: $SELINUX_STATE"
DENIALS=$(dmesg 2>/dev/null | grep -c 'avc: denied' || true)
log "avc denied count: $DENIALS"
dmesg 2>/dev/null | grep 'avc: denied' | tail -20 | tee -a "$LOG"

SETENFORCE_OUT=$(setenforce 0 2>&1)
SETENFORCE_RC=$?
log "setenforce 0 rc=$SETENFORCE_RC out=$SETENFORCE_OUT"
if [ "$SETENFORCE_RC" -eq 0 ] && [ "$(getenforce 2>/dev/null)" = "Permissive" ]; then
  log "SELinux now Permissive — proceeding"
  SELINUX_OK=1
else
  log "setenforce failed/denied — need fallback"
  SELINUX_OK=0
fi

# ---------- Approach 2: magiskpolicy --live ----------
if [ "$SELINUX_OK" -ne 1 ] && [ -x "$MAGISKPOLICY" ]; then
  log "--- Approach 2: magiskpolicy --live ---"
  "$MAGISKPOLICY" --live \
    "allow shell self:capability sys_module" \
    "allow shell shell:process setcurrent" \
    "allow shell kernel:system module_load" \
    "allow shell vendor_file:system module_load" 2>&1 | tee -a "$LOG"

  setenforce 0 2>&1 | tee -a "$LOG"
  if [ "$(getenforce 2>/dev/null)" = "Permissive" ]; then
    log "SELinux now Permissive after magiskpolicy"
    SELINUX_OK=1
  else
    log "setenforce still denied after magiskpolicy"
    SELINUX_OK=0
  fi
else
  [ -x "$MAGISKPOLICY" ] || log "magiskpolicy not found/executable — skipping Approach 2"
fi

# ---------- Approach 3: domain switch (init / vendor_modprobe) ----------
if [ "$SELINUX_OK" -ne 1 ]; then
  log "--- Approach 3: domain switch ---"
  DOMAINS="u:r:init:s0 u:r:vendor_modprobe:s0 u:r:shell:s0"
  [ "$VENDOR_MODPROBE_FALLBACK" -eq 0 ] && DOMAINS="u:r:init:s0 u:r:shell:s0"
  for DOM in $DOMAINS; do
    log "trying domain $DOM"
    OUT=$(sh -c "echo '$DOM' > /proc/self/attr/current 2>&1; cat /proc/self/attr/current" 2>&1)
    log "domain switch result: $OUT"
    case "$OUT" in
      *"u:r:init:s0"*|*"u:r:vendor_modprobe:s0"*)
        log "domain switch to $DOM appears successful"
        SELINUX_OK=2
        break
        ;;
    esac
  done
fi

# ---------- late-load via ksud ----------
log "--- ksud late-load (KMI=$KMI) ---"
SOFT_FLAG=""
[ "$SOFT_REBOOT_AFTER" -eq 1 ] && SOFT_FLAG="--soft-reboot"

if [ "$SELINUX_OK" -eq 2 ]; then
  sh -c "echo 'u:r:init:s0' > /proc/self/attr/current 2>/dev/null; $KSud late-load --kmi $KMI $SOFT_FLAG 2>&1" | tee -a "$LOG"
else
  "$KSud" late-load --kmi "$KMI" $SOFT_FLAG 2>&1 | tee -a "$LOG"
fi
RC=$?
log "late-load rc=$RC"

sleep 2

IS_LIVE=$(cat /proc/modules 2>/dev/null | grep -i kernelsu || true)
if [ -n "$IS_LIVE" ]; then
  log "KernelSU module is LIVE after ksud late-load"
else
  log "WARN: kernelsu not in /proc/modules after late-load — trying direct insmod fallback"
  dmesg 2>/dev/null | tail -30 | tee -a "$LOG"

  log "--- Fallback: insmod $KO ---"
  INSMOD_OUT=$(insmod "$KO" 2>&1)
  INSMOD_RC=$?
  log "insmod rc=$INSMOD_RC out=$INSMOD_OUT"

  IS_LIVE=$(cat /proc/modules 2>/dev/null | grep -i kernelsu || true)
  if [ -z "$IS_LIVE" ]; then
    log "--- Fallback: insmod -f $KO ---"
    INSMOD_F_OUT=$(insmod -f "$KO" 2>&1)
    INSMOD_F_RC=$?
    log "insmod -f rc=$INSMOD_F_RC out=$INSMOD_F_OUT"
    dmesg 2>/dev/null | tail -30 | tee -a "$LOG"
  fi
fi

# ---------- verify ----------
log "--- verify ---"
cat /proc/modules 2>/dev/null | grep -i kernelsu | tee -a "$LOG"
"$KSud" debug info 2>&1 | tee -a "$LOG"
log "su check: (skipped in late-load mode)"

# ---------- Recovery: clear cached .ko if recovery mode requested ----------
if [ "$DISABLE_KSU_MODULES" -eq 1 ]; then
  log "--- Clearing pre-staged kernelsu.ko ---"
  rm -f /sdcard/Download/shark/kernelsu.ko 2>/dev/null
fi

log "=== KSU autoload end ==="
exit 0
