package org.openroot.timerroot;

import android.content.Context;

import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

/**
 * Assets for the second Songyuan port (OS4.0.100.4, kernel gb1d12d482d76).
 *
 * Stage one is the open-source Wacom CVE-2026-98499/99491 chain adapted to
 * this exact vmlinux. It gives our own helper uid0 credentials (effective caps
 * = Android's 0x0e00050000 bounding set, which includes CAP_SYS_MODULE but
 * NOT CAP_SYS_ADMIN). Stage two extracts KernelSU Next's embedded
 * android16-6.12 LKM from the installed Manager's libksud.so, relocates its
 * undefined symbols with the link-time table + boot slide, patches vermagic,
 * and loads it with finit_module. ksuinit's own late-load path is bypassed
 * because it writes /proc/sys/kernel/kptr_restrict (needs CAP_SYS_ADMIN).
 *
 * One symbol, uts_sem (not exported, not in the 243-symbol table), is located
 * from /sys/kernel/btf/vmlinux: DATASEC offsets + an anchor symbol in the same
 * section whose link VA is known. If the app cannot read BTF while SELinux is
 * enforcing, wacom-run.sh asks again during the permissive window via the
 * BTF_NEED handshake.
 * Only RAM and /data/local/tmp are changed; every effect disappears on reboot.
 */
final class WacomKsuLoader {
    private WacomKsuLoader() {}

    static final String DIR = "/data/local/tmp/timerroot-wacom";
    static final String UTS_FILE = DIR + "/btf-uts-sem.txt";
    static final String SYMS_ASSET = "wacom-ksun-syms-base.txt";
    static final String BTF_PATH = "/sys/kernel/btf/vmlinux";
    static final String RELEASE = DeviceCheck.WACOM_KSU_LOADER_RELEASE;

    static final class FileSpec {
        final String asset, remote;
        final int mode;
        final String sha256;

        FileSpec(String asset, String remote, int mode, String sha256) {
            this.asset = asset;
            this.remote = remote;
            this.mode = mode;
            this.sha256 = sha256;
        }
    }

    static final FileSpec[] FILES = {
            new FileSpec("wacom-plant", "wacom-plant", 0755,
                    "c5f6f9495d741d3b7f6933295cb9cdb267e81fdb9288fb3b66fe9f45c1ed0bba"),
            new FileSpec("wacom-perm", "wacom-perm", 0755,
                    "9d7e113f96e0b77e359eef92b6f8a7b4ca569d4db68c7e227befc7c929e82d14"),
            new FileSpec("wacom-ko-patch", "wacom-ko-patch", 0755,
                    "ba1e62c97e5929cd73d84184cec7af88cd45990a28b25cf03ff5774dcc982cdd"),
            new FileSpec("wacom-load", "wacom-load", 0755,
                    "227d9ff315df2e50a77f96c1278ab2a7c71a89ac4913a6c8cfa512aabdc31e47"),
            new FileSpec("wacom-ksud.sh", "wacom-ksud.sh", 0755,
                    "720853cb45c60c002dd4f76387ff1cb4a1dc009135c65e34ead234ee8aabc9cf"),
            new FileSpec("wacom-run.sh", "wacom-run.sh", 0755,
                    "59d27fead555127aa11cd2364caba6ea31919e0233ec6727dcbd9d40fec9bac4"),
            new FileSpec(SYMS_ASSET, "wacom-ksun-syms-base.txt", 0644,
                    "6417059f0b430f8a081085a82cbbebe25447fbb902f0f5910af33fccaa8ae99f")
    };

    static boolean supported(String release) {
        return RELEASE.equals(release);
    }

    static void deployAll(Context context, KsuLoader.Sink sink) throws Exception {
        for (FileSpec f : FILES) {
            byte[] data;
            try (InputStream in = context.getAssets().open(f.asset)) {
                data = ShizukuBridge.readAll(in);
            }
            String localSha = KsuLoader.sha256(data);
            if (!f.sha256.equalsIgnoreCase(localSha)) {
                throw new SecurityException("内嵌 Wacom KSU Next 加载资产哈希不符：" + f.asset);
            }
            String remoteSha = ShizukuBridge.writeVerified(
                    data, DIR + "/" + f.remote, f.sha256, f.mode);
            sink.line("[app] deploy " + f.remote + " (" + data.length + " B) sha256=" +
                    remoteSha + " ✅");
        }

        // Best effort at deploy time: try to read BTF now (SELinux may deny the
        // app domain; then the permissive-window handshake computes it later).
        try {
            byte[] btf = readBtfFromApp();
            String how = "app";
            if (btf == null) {
                btf = ShizukuBridge.readFileBytes(BTF_PATH);
                how = "shizuku";
            }
            String symsText = readAssetText(context, SYMS_ASSET);
            String line = resolveUtsSem(btf, symsText);
            if (line != null) {
                byte[] payload = (line + "\n").getBytes(StandardCharsets.US_ASCII);
                ShizukuBridge.writeVerified(payload, UTS_FILE, KsuLoader.sha256(payload), 0644);
                sink.line("[app] BTF uts_sem resolved at deploy (" + how + "): " + line);
            } else {
                sink.line("[app] BTF uts_sem not resolved at deploy; will retry in permissive window");
            }
        } catch (Throwable t) {
            sink.line("[app] BTF deploy-time attempt skipped: " + t);
        }
    }

    /** Called on the worker thread when wacom-run.sh prints the BTF_NEED marker. */
    static void handleBtfQuery(Context context, KsuLoader.Sink sink) {
        try {
            byte[] btf = readBtfFromApp();
            String how = "app";
            if (btf == null) {
                sink.line("[app] BTF direct read failed; asking Shizuku shell");
                btf = ShizukuBridge.readFileBytes(BTF_PATH);
                how = "shizuku";
            }
            String symsText = readAssetText(context, SYMS_ASSET);
            sink.line("[app] BTF read (" + how + ") bytes=" + btf.length);
            StringBuilder dbg = new StringBuilder();
            String line = resolveUtsSem(btf, symsText, dbg);
            if (line == null) {
                writeMarker("FAIL unresolved");
                sink.line("[app] BTF uts_sem NOT resolved (layout mismatch?): " + dbg);
                return;
            }
            writeMarker(line);
            sink.line("[app] BTF uts_sem resolved (" + how + "): " + line);
        } catch (Throwable t) {
            sink.line("[app] BTF handler failed: " + t);
            try {
                writeMarker("FAIL exception");
            } catch (Throwable ignored) {
            }
        }
    }

    private static byte[] readBtfFromApp() {
        try (FileInputStream in = new FileInputStream(BTF_PATH)) {
            byte[] data = ShizukuBridge.readAll(in);
            return data.length > 24 ? data : null;
        } catch (Throwable t) {
            return null;
        }
    }

    private static String readAssetText(Context context, String asset) throws IOException {
        try (InputStream in = context.getAssets().open(asset)) {
            return new String(ShizukuBridge.readAll(in), StandardCharsets.US_ASCII);
        }
    }

    private static void writeMarker(String line) throws Exception {
        File f = new File(UTS_FILE);
        // A deploy-time marker written through Shizuku is shell-owned 0644;
        // delete it first so the app uid can always create a fresh one.
        if (f.exists() && !f.delete()) {
            throw new IOException("cannot replace " + UTS_FILE);
        }
        try (FileOutputStream out = new FileOutputStream(f)) {
            out.write((line + "\n").getBytes(StandardCharsets.US_ASCII));
        }
        // wacom-run.sh runs as a different uid; make sure the marker is world-readable.
        f.setReadable(true, false);
    }

    /**
     * Parse vmlinux BTF and compute the link-time VA of the global variable
     * uts_sem. vmlinux BTF DATASEC entries store section-relative 32-bit
     * offsets; the absolute VA is anchorVA + (targetOffset - anchorOffset)
     * where the anchor is any known symbol in the same DATASEC. All anchors
     * must agree or the result is rejected.
     */
    private static String resolveUtsSem(byte[] data, String symsText) {
        return resolveUtsSem(data, symsText, null);
    }

    private static String resolveUtsSem(byte[] data, String symsText, StringBuilder dbg) {
        if (data == null || data.length < 32) {
            if (dbg != null) dbg.append("short len=").append(data == null ? -1 : data.length);
            return null;
        }
        ByteBuffer bb = ByteBuffer.wrap(data).order(ByteOrder.LITTLE_ENDIAN);
        if ((bb.getShort(0) & 0xffff) != 0xeb9f) {
            if (dbg != null) dbg.append("bad magic=0x")
                    .append(Integer.toHexString(bb.getShort(0) & 0xffff)).append(" len=").append(data.length);
            return null;
        }
        int hdrLen = bb.getInt(4);
        int typeOff = bb.getInt(8);
        int typeLen = bb.getInt(12);
        int strOff = bb.getInt(16);
        int strLen = bb.getInt(20);
        long typesStartL = (long) hdrLen + (typeOff & 0xffffffffL);
        long typesEndL = typesStartL + (typeLen & 0xffffffffL);
        long strsStartL = (long) hdrLen + (strOff & 0xffffffffL);
        long strsEndL = strsStartL + (strLen & 0xffffffffL);
        if (typesStartL < 0 || typesEndL > data.length || strsEndL > data.length) return null;
        int typesStart = (int) typesStartL, typesEnd = (int) typesEndL;
        int strsStart = (int) strsStartL, strsEnd = (int) strsEndL;

        Map<String, Long> anchors = new HashMap<>();
        for (String raw : symsText.split("\n")) {
            String l = raw.trim();
            if (l.isEmpty() || l.startsWith("#")) continue;
            String[] p = l.split("\\s+");
            if (p.length == 2 && p[1].startsWith("0x")) {
                try {
                    anchors.put(p[0], Long.parseUnsignedLong(p[1].substring(2), 16));
                } catch (NumberFormatException ignored) {
                }
            }
        }
        if (anchors.isEmpty()) return null;

        int pos = typesStart;
        int typeId = 1;
        int[] varNameOff = new int[1 << 16];
        Set<String> solutions = new LinkedHashSet<>();

        while (pos + 12 <= typesEnd) {
            int nameOff = bb.getInt(pos);
            int info = bb.getInt(pos + 4);
            int kind = (info >>> 24) & 0x1f;
            int vlen = info & 0xffff;
            int body = pos + 12;
            int extra;
            switch (kind) {
                case 1: extra = 4; break;                  // INT
                case 3: extra = 12; break;                 // ARRAY
                case 4: case 5: extra = vlen * 12; break;  // STRUCT / UNION
                case 6: extra = vlen * 8; break;           // ENUM
                case 13: extra = vlen * 8; break;          // FUNC_PROTO
                case 14: extra = 4; break;                 // VAR
                case 15: extra = vlen * 12; break;         // DATASEC
                case 17: extra = 4; break;                 // DECL_TAG
                case 19: extra = vlen * 12; break;         // ENUM64
                default: extra = 0; break;
            }
            if (body + extra > typesEnd) return null;
            if (kind == 14) {
                if (typeId >= varNameOff.length) {
                    varNameOff = Arrays.copyOf(varNameOff, varNameOff.length * 2);
                }
                varNameOff[typeId] = nameOff;
            } else if (kind == 15) {
                long targetOff = -1;
                boolean hasTarget = false;
                List<String> an = new ArrayList<>();
                List<Long> ao = new ArrayList<>();
                for (int i = 0; i < vlen; i++) {
                    int t = bb.getInt(body + i * 12);
                    long off = bb.getInt(body + i * 12 + 4) & 0xffffffffL;
                    if (t <= 0 || t >= typeId || t >= varNameOff.length) continue;
                    int no = varNameOff[t];
                    if (no == 0) continue;
                    String vn = cstr(data, strsStart, strsEnd, no);
                    if (vn == null) continue;
                    if (vn.equals("uts_sem")) {
                        hasTarget = true;
                        targetOff = off;
                    } else if (anchors.containsKey(vn)) {
                        an.add(vn);
                        ao.add(off);
                    }
                }
                if (hasTarget && targetOff >= 0) {
                    Set<Long> cands = new LinkedHashSet<>();
                    for (int i = 0; i < an.size(); i++) {
                        cands.add(anchors.get(an.get(i)) + (targetOff - ao.get(i)));
                    }
                    if (dbg != null) {
                        dbg.append("ds=").append(cstr(data, strsStart, strsEnd, nameOff))
                                .append(" targetOff=0x").append(Long.toHexString(targetOff))
                                .append(" anchors=").append(an.size()).append(" cands=").append(cands.size());
                        for (Long c : cands) dbg.append(" 0x").append(Long.toHexString(c));
                        dbg.append("; ");
                    }
                    if (cands.size() == 1) {
                        long cand = cands.iterator().next();
                        boolean aligned = (cand & 7L) == 0;
                        boolean inRange = Long.compareUnsigned(cand, 0xffffffc080000000L) >= 0
                                && Long.compareUnsigned(cand, 0xffffffc084000000L) <= 0;
                        if (aligned && inRange) {
                            solutions.add(String.format(Locale.US, "uts_sem 0x%016x", cand));
                        }
                    }
                }
            }
            pos = body + extra;
            typeId++;
        }
        if (!solutions.isEmpty()) return solutions.iterator().next();
        if (dbg != null && dbg.length() == 0) {
            dbg.append("no datasec contains uts_sem; types=").append(typeId - 1)
                    .append(" len=").append(data.length);
        }
        return null;
    }

    private static String cstr(byte[] data, int strsStart, int strsEnd, int off) {
        if (off < 0) return null;
        int p = strsStart + off;
        if (p < strsStart || p >= strsEnd) return null;
        int e = p;
        while (e < strsEnd && data[e] != 0) e++;
        if (e >= strsEnd) return null;
        return new String(data, p, e - p, StandardCharsets.US_ASCII);
    }
}
