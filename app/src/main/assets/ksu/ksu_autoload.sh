#!/system/bin/sh
# ksu_autoload.sh — DirtyClone -> KernelSU late-load with SELinux + direct insmod fallbacks

set -u
LOG=/data/local/tmp/ksu_autoload.log
TMP=/data/local/tmp
KSud="$TMP/ksud"
MAGISKPOLICY="$TMP/magiskpolicy"
KO_13="$TMP/aarch64_android13-5.15_kernelsu.ko"
KO_14="$TMP/aarch64_android14-5.15_kernelsu.ko"

: > "$LOG"
log() { echo "[$(date +%H:%M:%S)] $*" | tee -a "$LOG"; }

log "=== KSU autoload start ==="
log "id: $(id 2>&1)"
log "context: $(cat /proc/self/attr/current 2>&1)"
log "uname: $(uname -r 2>&1)"

# ---------- KMI detection ----------
UNAME=$(uname -r 2>/dev/null)
case "$UNAME" in
  *5.15*android13*) KMI="android13-5.15"; KO="$KO_13" ;;
  *5.15*android14*) KMI="android14-5.15"; KO="$KO_14" ;;
  *android14-5.15*) KMI="android14-5.15"; KO="$KO_14" ;;
  *android13-5.15*) KMI="android13-5.15"; KO="$KO_13" ;;
  *) log "FATAL: unsupported kernel: $UNAME"; exit 10 ;;
esac
log "KMI=$KMI KO=$KO"

[ -x "$KSud" ] || { log "FATAL: $KSud missing/not executable"; exit 11; }
[ -f "$KO" ]  || { log "FATAL: $KO missing"; exit 12; }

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

# ---------- Approach 3: domain switch ----------
if [ "$SELINUX_OK" -ne 1 ]; then
  log "--- Approach 3: domain switch ---"
  for DOM in "u:r:init:s0" "u:r:vendor_modprobe:s0" "u:r:shell:s0"; do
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
if [ "$SELINUX_OK" -eq 2 ]; then
  sh -c "echo 'u:r:init:s0' > /proc/self/attr/current 2>/dev/null; $KSud late-load --kmi $KMI 2>&1" | tee -a "$LOG"
else
  "$KSud" late-load --kmi "$KMI" 2>&1 | tee -a "$LOG"
fi
RC=$?
log "late-load rc=$RC"

sleep 2

# Check if kernelsu module is live
IS_LIVE=$(cat /proc/modules 2>/dev/null | grep -i kernelsu || true)
if [ -n "$IS_LIVE" ]; then
  log "KernelSU module is LIVE after ksud late-load"
else
  # ---------- Fallback: direct insmod / insmod -f ----------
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
log "su check:"
"$KSud" debug su -c id 2>&1 | tee -a "$LOG" || true

log "=== KSU autoload end ==="
exit 0
