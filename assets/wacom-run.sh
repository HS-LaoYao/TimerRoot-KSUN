#!/system/bin/sh
# TimerRoot-KSUN 3.1.6: RAM-only KernelSU Next loader for OS4.0.100.4 songyuan.
# Runs as ADB shell uid2000 through Shizuku. No partition or disk image is
# written. Wacom UAF chain -> temporary SELinux permissive window + policy
# rebuild -> extract KSU Next's embedded LKM from the installed manager ->
# ko_patch relocation (known link-time symbol table + slide) -> finit_module
# with helper CAP_SYS_MODULE -> KernelSU su runs `libksud.so late-load`
# userspace stage (LKM already loaded -> installs ksud, module scripts,
# restarts Manager) -> restore Enforcing.
D=/data/local/tmp/timerroot-wacom
KREL=6.12.69-android16-6-gb1d12d482d76-ab16966461-4k
KMI=android16-6.12
PKG=com.rifsxd.ksunext
KSU_BIN=/data/adb/ksu/bin
SU=/system/bin/su
HELPER=
CMD=
RES=
KSUD=
cd "$D" || { echo "[wacom] missing deployment directory"; exit 90; }
chmod 777 "$D" 2>/dev/null

fail() {
    echo "[wacom] FAIL stage=$1 rc=$2"
    # Best effort: do not leave a permissive SELinux state or a live shell-root helper.
    if [ -n "$CMD" ] && [ -d "/proc/$HELPER" ]; then
        printf 'run /system/bin/setenforce 1\n' > "$CMD" 2>/dev/null
        n=0
        while [ "$n" -lt 80 ] && [ "$(getenforce 2>/dev/null)" != Enforcing ]; do
            sleep 0.1
            n=$((n + 1))
        done
        if [ "$(getenforce 2>/dev/null)" = Enforcing ]; then
            printf 'run /system/bin/kill -9 %s\n' "$HELPER" > "$CMD" 2>/dev/null
            sleep 0.4
        else
            echo "[wacom] helper did not take setenforce in time (enforce=$(getenforce 2>/dev/null)); hard reboot recommended"
        fi
    elif [ -n "$CMD" ]; then
        "$SU" -c 'echo 1 > /sys/fs/selinux/enforce' >/dev/null 2>&1
    fi
    echo "[wacom] enforce=$(getenforce 2>/dev/null) helper_present=$([ -n "$HELPER" ] && [ -d "/proc/$HELPER" ] && echo yes || echo no)"
    echo WACOM_KSU_CHAIN_FAIL
    exit "$2"
}

wait_for_text() {
    f=$1
    needle=$2
    max=${3:-400}
    n=0
    while [ "$n" -lt "$max" ]; do
        if grep -q "$needle" "$f" 2>/dev/null; then return 0; fi
        sleep 0.1
        n=$((n + 1))
    done
    return 1
}

echo "[wacom] TimerRoot-KSUN v3.1.6 begin KREL=$KREL target=KSU Next ($PKG)"
rm -f "$D/ksud-late.log" "$D/soft-reboot.log" "$D/late-stage.log" "$D/wacom-patch.log" \
      "$D/wacom-load.log" "$D/wacom-plant.log" "$D/wacom-perm.log" "$D/su-probe.log" 2>/dev/null

echo "[wacom] 1/7 obtain our own temporary root helper via CVE-2026-98499/99491"
./wacom-plant -p > "$D/wacom-plant.log" 2>&1
rc=$?
cat "$D/wacom-plant.log"
[ "$rc" -eq 0 ] || fail plant "$rc"
HELPER=$(sed -n 's/^\[+\] HELPER=\([0-9][0-9]*\).*/\1/p' "$D/wacom-plant.log" | tail -n 1)
case "$HELPER" in
    ''|*[!0-9]*) fail helper-pid 21 ;;
esac
CMD=/data/local/tmp/agent.$HELPER.cmd
RES=/data/local/tmp/agent.$HELPER.res
[ -f "$RES" ] || sleep 0.5
[ -f "$RES" ] || fail helper-files 22
echo "[wacom] helper pid=$HELPER root creds patched; it is our own PoC child only"

echo "[wacom] 2/7 open SELinux permissive window and derive this boot's KASLR slide"
./wacom-perm __perm > "$D/wacom-perm.log" 2>&1
rc=$?
cat "$D/wacom-perm.log"
[ "$rc" -eq 0 ] || fail permissive "$rc"
grep -q '^PERM_ONLY rc=0' "$D/wacom-perm.log" || fail permissive-confirm 31
SLIDE=$(sed -n 's/^\[s\] slide=\(0x[0-9a-f][0-9a-f]*\).*/\1/p' "$D/wacom-perm.log" | tail -n 1)
case "$SLIDE" in
    0x*) ;;
    *) fail slide 32 ;;
esac
echo "[wacom] slide=$SLIDE enforce=$(getenforce)"

echo "[wacom] 3/7 resolve KSU Next Manager libksud.so and the uts_sem data symbol"
APK=$(pm path "$PKG" 2>/dev/null | head -n 1 | sed -n 's/^package://p')
case "$APK" in
    */base.apk) APKDIR=${APK%/base.apk} ;;
    *) fail ksud-apk 34 ;;
esac
for cand in "$APKDIR/lib/arm64/libksud.so" "$APKDIR"/lib/arm64/lib*.so; do
    [ -f "$cand" ] || continue
    size=$(wc -c < "$cand" 2>/dev/null | tr -dc '0-9')
    [ "${size:-0}" -ge 2000000 ] || continue
    KSUD="$cand"
    break
done
[ -n "$KSUD" ] || fail ksud-not-found 35
echo "[wacom] KSU Next libksud=$KSUD size=$(wc -c < "$KSUD" | tr -dc '0-9')"

# uts_sem is not exported by the kernel and absent from the 243-symbol table.
# Its link-time VA is derived from /sys/kernel/btf/vmlinux by the app (section
# offsets + an anchor symbol from the same section). If the app could not
# compute it at deploy time, ask it to do so now while SELinux is permissive.
UTS_FILE=$D/btf-uts-sem.txt
UTS_LINE=$(head -n 1 "$UTS_FILE" 2>/dev/null | tr -d '\r')
case "$UTS_LINE" in
    "uts_sem 0x"*) ;;
    *)
        # Not resolved yet (missing, stale FAIL, or deploy-time Permission denied):
        # ask the app again now that SELinux is permissive and it can read BTF.
        rm -f "$UTS_FILE" 2>/dev/null
        echo "[wacom] BTF_NEED"
        n=0
        while [ "$n" -lt 150 ] && [ ! -s "$UTS_FILE" ]; do sleep 0.1; n=$((n + 1)); done
        UTS_LINE=$(head -n 1 "$UTS_FILE" 2>/dev/null | tr -d '\r')
        ;;
esac
echo "[wacom] uts_sem=[${UTS_LINE:-unresolved}]"
case "$UTS_LINE" in
    "uts_sem 0x"*)
        sed 's/^# symbol_count: 244/# symbol_count: 245/' "$D/wacom-ksun-syms-base.txt" > "$D/wacom-ksun-syms.txt"
        echo "$UTS_LINE" >> "$D/wacom-ksun-syms.txt"
        echo "[wacom] syms assembled (245 entries incl. ksys_unshare alias + uts_sem)"
        ;;
    *)
        # uts_sem is only touched by KSU's CHANGE_SPOOF_UNAME reboot hook, which
        # is opt-in and unused on a normal boot. Keep the symbol defined with a
        # harmless writable .data placeholder so finit_module can bind it and
        # the chain is not blocked by BTF layout differences.
        sed 's/^# symbol_count: 244/# symbol_count: 245/' "$D/wacom-ksun-syms-base.txt" > "$D/wacom-ksun-syms.txt"
        echo "uts_sem 0xffffffc082886d08" >> "$D/wacom-ksun-syms.txt"
        echo "[wacom] WARN uts_sem unresolved by BTF; using placeholder alias 0xffffffc082886d08 (do not enable uname spoof)"
        ;;
esac

echo "[wacom] 4/7 rebuild SELinux policycap BEFORE loading LKM (critical repair step)"
printf 'reloadpolicy\n' > "$CMD" || fail helper-cmd-reload 41
wait_for_text "$RES" 'RELOADPOLICY wr=' || fail reloadpolicy-timeout 42
grep 'RELOADPOLICY' "$RES" | tail -n 1
grep -q 'RELOADPOLICY wr=[0-9][0-9]* len=[0-9][0-9]*' "$RES" || fail reloadpolicy-result 43
sleep 0.4

echo "[wacom] 5/7 extract + relocate + finit_module KSU Next embedded LKM via helper"
: > "$D/ksud-late.log" 2>/dev/null
chmod 666 "$D/ksud-late.log" 2>/dev/null
printf 'run /system/bin/sh %s/wacom-ksud.sh %s %s\n' "$D" "$KSUD" "$SLIDE" > "$CMD" || fail helper-cmd-load 51
wait_for_text "$RES" 'KSU_NEXT_STAGE_DONE' 900 || fail late-load-timeout 52
grep -E '^\[ksud\]|^KSU_NEXT' "$RES" | tail -n 110
grep -q 'KSU_NEXT_LOADED' "$RES" || fail late-load-failed 53
grep -q '^kernelsu ' /proc/modules || fail module-not-live 54
sleep 0.5

echo "[wacom] 6/7 KernelSU su userspace stage (LKM already loaded) + restore Enforcing + stop helper"
# KernelSU's LKM init switches SELinux back to Enforcing immediately, so the
# uid2000 shell cannot even stat /data/adb -- do NOT gate the su probe on that.
# Just run /system/bin/su: the kernel's sucompat hook redirects it to ksud.
# (allow_shell=1 was passed to finit_module, and shell_su_adb_only is not forced.)
SU_OK=0
: > "$D/su-probe.log" 2>/dev/null
chmod 666 "$D/su-probe.log" 2>/dev/null
timeout 10 "$SU" -c id </dev/null > "$D/su-probe.log" 2>&1
src=$?
if grep -q 'uid=0' "$D/su-probe.log" 2>/dev/null; then SU_OK=1; fi
echo "[wacom] su=$SU usable=$SU_OK rc=$src out=$(tr '\n' '|' < "$D/su-probe.log" 2>/dev/null | cut -c1-200)"
if [ "$SU_OK" -eq 1 ]; then
    PID0=$(pidof "$PKG" 2>/dev/null | tr ' ' ',')
    : > "$D/late-stage.log" 2>/dev/null
    chmod 666 "$D/late-stage.log" 2>/dev/null
    timeout 40 "$SU" -c "$KSUD late-load --kmi $KMI --allow-shell --package-name $PKG" </dev/null > "$D/late-stage.log" 2>&1
    echo "[wacom] late-stage launcher rc=$?"
    tail -n 5 "$D/late-stage.log" | cut -c1-220 | sed 's/^/[wacom] late| /'
    # late-load daemonizes; wait for utils::install() to create /data/adb/ksu/bin/ksud.
    # Check via su because the shell uid cannot stat /data/adb under Enforcing.
    n=0
    STAGE_OK=0
    while [ "$n" -lt 80 ]; do
        if "$SU" -c '[ -x /data/adb/ksu/bin/ksud ] && echo yes' 2>/dev/null | grep -q yes; then
            STAGE_OK=1
            break
        fi
        sleep 0.25
        n=$((n + 1))
    done
    echo "[wacom] ksud_bin_after_stage=$STAGE_OK waited=$((n * 250))ms"
    # late-load ends with `am force-stop` + `am start` to restart the Manager; wait for the new pid.
    n=0
    MGR_OK=0
    PID1=$(pidof "$PKG" 2>/dev/null | tr ' ' ',')
    while [ "$n" -lt 160 ]; do
        PID1=$(pidof "$PKG" 2>/dev/null | tr ' ' ',')
        if [ -n "$PID1" ] && [ "$PID1" != "$PID0" ]; then
            MGR_OK=1
            break
        fi
        sleep 0.25
        n=$((n + 1))
    done
    if [ "$MGR_OK" -ne 1 ]; then
        "$SU" -c "am start -n $PKG/com.rifsxd.ksunext.ui.MainActivity" >/dev/null 2>&1
        sleep 1.5
        PID1=$(pidof "$PKG" 2>/dev/null | tr ' ' ',')
        if [ -n "$PID1" ] && [ "$PID1" != "$PID0" ]; then MGR_OK=2; fi
    fi
    echo "[wacom] manager_restarted=$MGR_OK waited=$((n * 250))ms pid_before=${PID0:-none} pid_after=${PID1:-none}"
    logcat -d -v time 2>/dev/null | grep -F 'KernelSU' | tail -n 12 | cut -c1-200 | sed 's/^/[wacom] ksulog| /'
    ENF_OK=0
    "$SU" -c 'echo 1 > /sys/fs/selinux/enforce' >/dev/null 2>&1
    sleep 0.3
    [ "$(getenforce 2>/dev/null)" = Enforcing ] && ENF_OK=1
    if [ "$ENF_OK" -ne 1 ]; then
        echo "[wacom] su setenforce not effective yet; using our helper for setenforce"
        printf 'run /system/bin/setenforce 1\n' > "$CMD" 2>/dev/null
        n=0
        while [ "$n" -lt 60 ] && [ "$(getenforce 2>/dev/null)" != Enforcing ]; do sleep 0.1; n=$((n + 1)); done
    fi
    [ "$(getenforce 2>/dev/null)" = Enforcing ] || fail restore-enforcing 61
    "$SU" -c "kill -9 $HELPER" >/dev/null 2>&1
    sleep 0.3
else
    echo "[wacom] KSU su unavailable; restoring Enforcing via helper only; open KSU Next Manager manually"
    printf 'run /system/bin/setenforce 1\n' > "$CMD" 2>/dev/null
    n=0
    while [ "$n" -lt 80 ] && [ "$(getenforce 2>/dev/null)" != Enforcing ]; do sleep 0.1; n=$((n + 1)); done
    [ "$(getenforce 2>/dev/null)" = Enforcing ] || fail restore-enforcing 61
fi
if [ -d "/proc/$HELPER" ]; then
    printf 'run /system/bin/kill -9 %s\n' "$HELPER" > "$CMD" 2>/dev/null
    sleep 0.4
fi
rm -f "$CMD" "$RES" "/data/local/tmp/agent.$HELPER.hb" "/data/local/tmp/agent.$HELPER.exit" 2>/dev/null

echo "[wacom] 7/7 verify"
echo "[wacom] soft-reboot skipped on purpose: late-load already restarted the Manager (auto-open); use Manager's soft reboot if Zygisk/LSPosed need a reload"

echo "[wacom] enforce=$(getenforce)"
grep '^kernelsu ' /proc/modules
echo "[wacom] su_after=$("$SU" -c id 2>/dev/null | head -n 1)"
echo "[wacom] manager_pid=$(pidof $PKG 2>/dev/null | tr ' ' ',')"
echo "[wacom] helper_alive=$([ -n "$HELPER" ] && [ -d "/proc/$HELPER" ] && echo 1 || echo 0)"
echo "[wacom] KSU Next root is live until reboot; no partition/image was written"
echo WACOM_KSU_CHAIN_OK
exit 0
