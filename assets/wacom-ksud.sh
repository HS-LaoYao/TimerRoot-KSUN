#!/system/bin/sh
# TimerRoot-KSUN 3.1.4: load KSU Next's own embedded android16-6.12 LKM
# without ksuinit's /proc/kallsyms path (which needs CAP_SYS_ADMIN to write
# kptr_restrict). The LKM is extracted from the installed manager's libksud,
# relocated with the known link-time symbol table + boot slide, its vermagic
# patched to this kernel, then loaded with finit_module by our helper (which
# holds CAP_SYS_MODULE). Runs as a child of the Wacom helper (uid 0, caps
# 0x0e00050000) while the SELinux permissive window is open.
# Args: $1 = libksud.so path, $2 = KASLR slide (hex)
KSUD="$1"
SLIDE="$2"
D=/data/local/tmp/timerroot-wacom
PKG=com.rifsxd.ksunext
KMI=android16-6.12
KREL=6.12.69-android16-6-gb1d12d482d76-ab16966461-4k
RAW=$D/ksu-next.ko
PATCHED=$D/ksu-patched.ko
SYMS=$D/wacom-ksun-syms.txt
OUT=$D/ksud-late.log

export PATH=/system/bin:/system/xbin:/sbin:/vendor/bin:/data/adb/ksu/bin

finish() {
    echo KSU_NEXT_STAGE_DONE
}

echo "[ksud] wrapper uid=$(id -u) ctx=$(cat /proc/self/attr/current 2>/dev/null) slide=$SLIDE"
echo "[ksud] libksud=$KSUD"
case "$SLIDE" in
    0x*) ;;
    *) echo "[ksud] KSU_NEXT_FAIL bad-slide"; finish; exit 2 ;;
esac
if [ ! -x "$KSUD" ]; then
    echo "[ksud] KSU_NEXT_FAIL not-executable"
    finish
    exit 3
fi

: > "$OUT" 2>/dev/null
"$KSUD" --version > "$OUT" 2>&1
echo "[ksud] version: $(head -n 1 "$OUT" 2>/dev/null)"

# 1. Extract the KSU Next LKM embedded in the manager's libksud.so.
rm -f "$RAW" "$PATCHED" 2>/dev/null
"$KSUD" debug extract-binary android16-6.12_kernelsu.ko "$RAW" >> "$OUT" 2>&1
erc=$?
esz=$(wc -c < "$RAW" 2>/dev/null | tr -dc '0-9')
sig=$(od -An -tx1 -N4 "$RAW" 2>/dev/null | tr -d ' \n')
echo "[ksud] extract rc=$erc size=${esz:-0} sig=${sig:-none}"
if [ "$erc" -ne 0 ] || [ -z "$esz" ] || [ "$esz" -lt 100000 ]; then
    echo "[ksud] KSU_NEXT_FAIL extract-failed"
    finish
    exit 4
fi
if [ "$sig" != "7f454c46" ]; then
    echo "[ksud] KSU_NEXT_FAIL extracted-asset-not-elf (sig=$sig)"
    finish
    exit 4
fi

# 2. Relocate all undefined symbols we know (221 kernel + ksys_unshare alias +
#    BTF-resolved uts_sem) to SHN_ABS = link VA + slide; patch vermagic.
if [ ! -s "$SYMS" ]; then
    echo "[ksud] KSU_NEXT_FAIL syms-missing ($SYMS)"
    finish
    exit 5
fi
"$D/wacom-ko-patch" "$RAW" "$PATCHED" "$SYMS" "$SLIDE" "$KREL" > "$D/wacom-patch.log" 2>&1
prc=$?
tail -n 12 "$D/wacom-patch.log" | sed 's/^/[ksud] patch| /'
echo "[ksud] ko_patch rc=$prc"
if [ "$prc" -ne 0 ] || [ ! -s "$PATCHED" ]; then
    echo "[ksud] KSU_NEXT_FAIL ko-patch-failed"
    finish
    exit 6
fi

# 3. finit_module with our helper's credentials (CAP_SYS_MODULE).
"$D/wacom-load" "$PATCHED" allow_shell=1 > "$D/wacom-load.log" 2>&1
lrc=$?
sed 's/^/[ksud] load| /' "$D/wacom-load.log" | tail -n 8
echo "[ksud] wacom-load rc=$lrc"

i=0
ok=0
while [ "$i" -lt 30 ]; do
    if grep -qE '^kernelsu[[:space:]]' /proc/modules 2>/dev/null; then
        ok=1
        break
    fi
    sleep 0.2
    i=$((i + 1))
done

if [ "$ok" -eq 1 ]; then
    echo "[ksud] KSU_NEXT_LOADED module=kernelsu via=ko-patch+finit_module"
else
    echo "[ksud] KSU_NEXT_FAIL module-not-loaded rc=$lrc"
fi

# 4. KernelSU's su entry is the hard-coded path /system/bin/su: the kernel
#    hooks execve on that exact name and re-execs /data/adb/ksud as root.
#    If /data/adb/ksud is missing, bootstrap it from the manager's libksud
#    (same binary) while we still have uid0 + permissive SELinux.
if [ ! -f /data/adb/ksud ]; then
    cp "$KSUD" /data/adb/ksud 2>>"$OUT"
    brc=$?
    chmod 755 /data/adb/ksud 2>>"$OUT"
    chown 0:0 /data/adb/ksud 2>>"$OUT"
    chcon u:object_r:ksu_file:s0 /data/adb/ksud 2>/dev/null
    bsz=$(wc -c < /data/adb/ksud 2>/dev/null | tr -dc '0-9')
    echo "[ksud] bootstrap /data/adb/ksud rc=$brc size=${bsz:-0}"
else
    bsz=$(wc -c < /data/adb/ksud 2>/dev/null | tr -dc '0-9')
    echo "[ksud] /data/adb/ksud already present size=${bsz:-0}"
fi

# Diagnostics: helper has CAP_SYSLOG; permissive window is still open here.
echo "[ksud] DIAG modules=$(grep -iE 'kernelsu' /proc/modules 2>&1 | tr '\n' '|')"
echo "[ksud] DIAG dmesg_tail:"
# Filter out the noisy audit/WiFi spam: only lines that explain module loading.
dmesg 2>/dev/null | grep -iE 'kernelsu|Unknown symbol|version magic|vermagic|module|finit|init_module' | tail -n 30 | cut -c1-240 | sed 's/^/[ksud] dmesg| /'
dmesg 2>/dev/null | tail -n 8 | cut -c1-220 | sed 's/^/[ksud] dmesgraw| /'
echo "[ksud] DIAG dmesg_err=$(dmesg 2>&1 >/dev/null | head -n 2 | tr '\n' '|')"
echo "[ksud] DIAG logcat_ksu:"
logcat -d -v time 2>/dev/null | grep -F 'KernelSU' | tail -n 12 | cut -c1-220 | sed 's/^/[ksud] logcat| /'

finish
exit 0
