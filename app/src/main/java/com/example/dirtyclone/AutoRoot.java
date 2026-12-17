package com.example.dirtyclone;

import android.content.Context;

import java.io.BufferedReader;
import java.io.File;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.io.OutputStream;
import java.net.Socket;
import java.util.AbstractMap;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

public final class AutoRoot {

    static {
        System.loadLibrary("dirtyclone");
    }

    public static native boolean nativeRelayFinitModule(String koPath, String params);

    public static final class Result {
        public final String phase;
        public final String kmi;
        public final String selinuxPath;
        public final int lateLoadRc;
        public final boolean success;
        public final String log;

        public Result(String phase, String kmi, String selinuxPath, int lateLoadRc, boolean success, String log) {
            this.phase = phase;
            this.kmi = kmi;
            this.selinuxPath = selinuxPath;
            this.lateLoadRc = lateLoadRc;
            this.success = success;
            this.log = log;
        }
    }

    public interface LogCallback {
        void onLog(String line);
    }

    private static final String HOST = "127.0.0.1";
    private static final int PORT = 31337;

    private static final String[][] ASSETS = new String[][] {
            {"ksu/ksud", "ksud"},
            {"ksu/magiskpolicy", "magiskpolicy"},
            {"ksu/ksu_autoload.sh", "ksu_autoload.sh"},
            {"ksu/aarch64_android13-5.15_kernelsu.ko", "aarch64_android13-5.15_kernelsu.ko"},
            {"ksu/aarch64_android14-5.15_kernelsu.ko", "aarch64_android14-5.15_kernelsu.ko"},
            {"ksu/aarch64_android14-6.1_kernelsu.ko", "aarch64_android14-6.1_kernelsu.ko"},
            {"ksu/aarch64_android15-6.6_kernelsu.ko", "aarch64_android15-6.6_kernelsu.ko"},
            {"ksu/aarch64_android16-6.12_kernelsu.ko", "aarch64_android16-6.12_kernelsu.ko"},
            {"ksu/aarch64_android17-6.18_kernelsu.ko", "aarch64_android17-6.18_kernelsu.ko"}
    };

    private AutoRoot() {}

    public static Result run(Context context, LogCallback onLog, boolean preExploitDone) {
        StringBuilder log = new StringBuilder();

        logLine(log, onLog, "=== AutoRoot start ===");

        boolean hasMagisk = isMagiskRooted();
        String phase = hasMagisk ? "magisk" : "dirtyclone";
        logLine(log, onLog, "phase=" + phase + " (magiskRooted=" + hasMagisk + ")");

        List<Map.Entry<File, String>> extracted = extractAssets(context, log, onLog);

        String envPrefix = buildEnvPrefix();

        String out;
        if (hasMagisk) {
            pushViaSu(extracted, log, onLog);
            out = runViaSu(envPrefix + "sh /data/local/tmp/ksu_autoload.sh");
        } else {
            waitForListener(log, onLog);
            pushViaNc(extracted, log, onLog);
            out = runViaNc(envPrefix + "sh /data/local/tmp/ksu_autoload.sh");
        }

        logLine(log, onLog, "--- script output ---");
        logLine(log, onLog, out == null ? "<no output>" : out);

        String kmi = "unknown";
        Matcher mKmi = Pattern.compile("KMI=([a-z0-9]+-[0-9.]+)").matcher(out == null ? "" : out);
        if (mKmi.find()) kmi = mKmi.group(1);

        String selinuxPath = "none";
        if (out != null) {
            if (out.contains("SELinux now Permissive — proceeding")) {
                selinuxPath = "setenforce";
            } else if (out.contains("SELinux now Permissive after magiskpolicy")) {
                selinuxPath = "magiskpolicy";
            } else if (out.contains("appears successful") && (out.contains("u:r:init:s0") || out.contains("u:r:vendor_modprobe:s0"))) {
                selinuxPath = "domain-switch";
            }
        }

        int lateLoadRc = -1;
        Matcher mRc = Pattern.compile("late-load rc=(-?\\d+)").matcher(out == null ? "" : out);
        if (mRc.find()) {
            try { lateLoadRc = Integer.parseInt(mRc.group(1)); } catch (Throwable ignored) {}
        }

        boolean success = out != null && (
                out.contains("lkm: true") ||
                out.contains("late_load: true") ||
                out.contains("runtime_mode: late_load") ||
                out.contains("Live")
        );

        if (!success && !hasMagisk && !"unknown".equals(kmi) && RootConfig.useApproach4A) {
            String koFile = "/data/local/tmp/aarch64_" + kmi + "_kernelsu.ko";
            logLine(log, onLog, "--- Approach 4A: @dfi_init finit_module (" + koFile + ") ---");
            boolean ok4A = false;
            try {
                ok4A = nativeRelayFinitModule(koFile, "");
            } catch (Throwable t) {
                logLine(log, onLog, "Approach 4A error: " + t);
            }
            logLine(log, onLog, "Approach 4A result: " + (ok4A ? "OK" : "FAILED"));
            if (ok4A) {
                String check = runViaNc("cat /proc/modules | grep -i kernelsu");
                logLine(log, onLog, "verify (4A): " + check);
                if (check != null && check.toLowerCase().contains("kernelsu")) {
                    success = true;
                    selinuxPath = "4A-relay-finit_module";
                }
            }
        }

        logLine(log, onLog, "parsed: kmi=" + kmi + " selinuxPath=" + selinuxPath
                + " lateLoadRc=" + lateLoadRc + " success=" + success);
        logLine(log, onLog, "=== AutoRoot end ===");

        return new Result(phase, kmi, selinuxPath, lateLoadRc, success, log.toString());
    }

    private static String buildEnvPrefix() {
        StringBuilder sb = new StringBuilder();
        sb.append("PROTECT_PARTITIONS=").append(RootConfig.protectPartitions ? 1 : 0).append(" ");
        sb.append("DISABLE_KSU_MODULES=").append(RootConfig.disableKsuModules ? 1 : 0).append(" ");
        sb.append("SOFT_REBOOT_AFTER=").append(RootConfig.softRebootAfter ? 1 : 0).append(" ");
        sb.append("VENDOR_MODPROBE_FALLBACK=").append(RootConfig.vendorModprobeFallback ? 1 : 0).append(" ");
        return sb.toString();
    }

    private static void logLine(StringBuilder sb, LogCallback cb, String msg) {
        sb.append(msg).append('\n');
        if (cb != null) cb.onLog(msg);
    }

    private static boolean isMagiskRooted() {
        try {
            Process p = Runtime.getRuntime().exec(new String[]{"su", "-c", "id"});
            int rc = p.waitFor();
            String txt = readAll(p.getInputStream());
            return rc == 0 && txt.contains("uid=0");
        } catch (Throwable ignored) {
            return false;
        }
    }

    private static List<Map.Entry<File, String>> extractAssets(Context context, StringBuilder log, LogCallback cb) {
        List<Map.Entry<File, String>> result = new ArrayList<>();
        for (String[] pair : ASSETS) {
            String assetPath = pair[0];
            String name = pair[1];
            try {
                File dst = new File(context.getFilesDir(), name);
                try (InputStream in = context.getAssets().open(assetPath)) {
                    try (OutputStream out = new java.io.FileOutputStream(dst)) {
                        byte[] buf = new byte[8192];
                        int n;
                        while ((n = in.read(buf)) != -1) out.write(buf, 0, n);
                    }
                }
                result.add(new AbstractMap.SimpleEntry<>(dst, name));
                logLine(log, cb, "extracted " + assetPath + " -> " + dst.getAbsolutePath() + " (" + dst.length() + " bytes)");
            } catch (Throwable t) {
                logLine(log, cb, "extract FAILED " + assetPath + ": " + t.getMessage());
            }
        }
        return result;
    }

    private static void pushViaSu(List<Map.Entry<File, String>> files, StringBuilder log, LogCallback cb) {
        for (Map.Entry<File, String> e : files) {
            String cmd = "cp '" + e.getKey().getAbsolutePath() + "' /data/local/tmp/" + e.getValue()
                    + " && chmod 0755 /data/local/tmp/" + e.getValue();
            runViaSu(cmd);
            logLine(log, cb, "su push -> /data/local/tmp/" + e.getValue());
        }
    }

    private static void pushViaNc(List<Map.Entry<File, String>> files, StringBuilder log, LogCallback cb) {
        for (Map.Entry<File, String> e : files) {
            String cmd = "cp '" + e.getKey().getAbsolutePath() + "' /data/local/tmp/" + e.getValue()
                    + " && chmod 0755 /data/local/tmp/" + e.getValue();
            runViaNc(cmd);
            logLine(log, cb, "nc cp -> /data/local/tmp/" + e.getValue());
        }
    }

    private static String runViaSu(String cmd) {
        try {
            Process p = Runtime.getRuntime().exec(new String[]{"su", "-c", cmd});
            String out = readAll(p.getInputStream()) + readAll(p.getErrorStream());
            p.waitFor();
            return out;
        } catch (Throwable t) {
            return t.getMessage();
        }
    }

    private static void waitForListener(StringBuilder log, LogCallback cb) {
        long deadline = System.currentTimeMillis() + 120_000L;
        while (System.currentTimeMillis() < deadline) {
            try (Socket ignored = new Socket(HOST, PORT)) {
                logLine(log, cb, "listener up on " + PORT);
                return;
            } catch (Throwable ignored) {
                try { Thread.sleep(1000L); } catch (InterruptedException ignored2) { return; }
            }
        }
        logLine(log, cb, "WARN: listener not detected within timeout");
    }

    private static String runViaNc(String cmd) {
        try (Socket s = new Socket(HOST, PORT)) {
            s.setSoTimeout(60_000);
            OutputStream os = s.getOutputStream();
            os.write((cmd + "\n").getBytes("UTF-8"));
            os.flush();
            InputStream is = s.getInputStream();
            return readAll(is);
        } catch (Throwable t) {
            return t.getMessage();
        }
    }

    private static String readAll(InputStream in) {
        if (in == null) return "";
        try (BufferedReader br = new BufferedReader(new InputStreamReader(in, "UTF-8"))) {
            StringBuilder sb = new StringBuilder();
            String line;
            while ((line = br.readLine()) != null) sb.append(line).append('\n');
            return sb.toString();
        } catch (Throwable ignored) {
            return "";
        }
    }
}
