package com.example.dirtyclone;

import android.os.Build;

import java.io.BufferedReader;
import java.io.File;
import java.io.InputStreamReader;
import java.util.Locale;

/**
 * Read-only device and privilege-environment diagnostics.
 *
 * This class never invokes su, changes boot state, writes partitions, or
 * executes module payloads. Property values are advisory because OEMs may
 * omit or rename bootloader properties.
 */
public final class DeviceEnvironment {
    private DeviceEnvironment() {}

    public static final class Snapshot {
        public final String model;
        public final String device;
        public final String android;
        public final String sdk;
        public final String securityPatch;
        public final String kernel;
        public final String abi;
        public final String fingerprint;
        public final String bootloader;
        public final String verifiedBoot;
        public final boolean kernelSuSysfs;
        public final boolean magiskFiles;
        public final boolean suBinaryPresent;

        Snapshot() {
            model = Build.MANUFACTURER + " " + Build.MODEL;
            device = Build.DEVICE + " / " + Build.PRODUCT;
            android = Build.VERSION.RELEASE;
            sdk = String.valueOf(Build.VERSION.SDK_INT);
            securityPatch = Build.VERSION.SECURITY_PATCH == null
                    ? "unknown" : Build.VERSION.SECURITY_PATCH;
            kernel = System.getProperty("os.version", "unknown");
            abi = Build.SUPPORTED_ABIS == null || Build.SUPPORTED_ABIS.length == 0
                    ? "unknown" : join(Build.SUPPORTED_ABIS);
            fingerprint = Build.FINGERPRINT == null ? "unknown" : Build.FINGERPRINT;
            String state = property("ro.boot.vbmeta.device_state");
            String flashLocked = property("ro.boot.flash.locked");
            if ("unlocked".equalsIgnoreCase(state) || "0".equals(flashLocked)) {
                bootloader = "UNLOCKED (reported by boot properties)";
            } else if ("locked".equalsIgnoreCase(state) || "1".equals(flashLocked)) {
                bootloader = "LOCKED (reported by boot properties)";
            } else {
                bootloader = "Unknown (OEM property unavailable)";
            }
            String vb = property("ro.boot.verifiedbootstate");
            verifiedBoot = vb.isEmpty() ? "unknown" : vb.toUpperCase(Locale.ROOT);
            kernelSuSysfs = new File("/sys/kernel/ksu").exists()
                    || new File("/proc/.ksu").exists();
            magiskFiles = new File("/sbin/.magisk").exists()
                    || new File("/debug_ramdisk/.magisk").exists();
            suBinaryPresent = new File("/system/bin/su").exists()
                    || new File("/system/xbin/su").exists()
                    || new File("/sbin/su").exists();
        }

        public String report(boolean magiskManager, boolean ksuNextManager,
                             boolean legacyKsuManager) {
            StringBuilder out = new StringBuilder();
            out.append("DEVICE\n").append(model).append("\n")
                    .append("Codename/product: ").append(device).append("\n")
                    .append("Android: ").append(android).append(" (API ").append(sdk).append(")\n")
                    .append("Security patch: ").append(securityPatch).append("\n")
                    .append("ABI: ").append(abi).append("\n")
                    .append("Kernel: ").append(kernel).append("\n")
                    .append("Build: ").append(fingerprint).append("\n\n")
                    .append("BOOT / ROOT ENVIRONMENT\n")
                    .append("Bootloader: ").append(bootloader).append("\n")
                    .append("Verified Boot state: ").append(verifiedBoot).append("\n")
                    .append("KernelSU sysfs marker: ").append(kernelSuSysfs ? "present" : "not found").append("\n")
                    .append("Magisk filesystem marker: ").append(magiskFiles ? "present" : "not found").append("\n")
                    .append("Common su binary path: ").append(suBinaryPresent ? "present" : "not found").append("\n")
                    .append("Magisk app: ").append(magiskManager ? "installed" : "not detected").append("\n")
                    .append("KernelSU-Next app: ").append(ksuNextManager ? "installed" : "not detected").append("\n")
                    .append("Legacy KernelSU app: ").append(legacyKsuManager ? "installed" : "not detected").append("\n\n")
                    .append("These checks are read-only hints, not proof of working root. ")
                    .append("DirtyClone does not request root authorization during diagnostics.");
            return out.toString();
        }
    }

    public static Snapshot collect() {
        return new Snapshot();
    }

    private static String property(String key) {
        Process process = null;
        try {
            process = Runtime.getRuntime().exec(new String[] {"/system/bin/getprop", key});
            try (BufferedReader reader = new BufferedReader(
                    new InputStreamReader(process.getInputStream()))) {
                String value = reader.readLine();
                return value == null ? "" : value.trim();
            }
        } catch (Exception ignored) {
            return "";
        } finally {
            if (process != null) process.destroy();
        }
    }

    private static String join(String[] values) {
        StringBuilder out = new StringBuilder();
        for (String value : values) {
            if (out.length() > 0) out.append(", ");
            out.append(value);
        }
        return out.toString();
    }
}
