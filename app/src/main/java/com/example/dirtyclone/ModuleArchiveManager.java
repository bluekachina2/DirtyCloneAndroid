package com.example.dirtyclone;

import android.content.Context;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.security.MessageDigest;
import java.util.HashSet;
import java.util.Properties;
import java.util.Set;
import java.util.regex.Pattern;
import java.util.zip.ZipEntry;
import java.util.zip.ZipInputStream;

/**
 * Safe, app-private module archive catalog.
 *
 * Imports and inspects module ZIPs without extracting their contents or
 * executing installer/service scripts. This is intentionally a staging
 * layer, not a Magisk/KernelSU runtime.
 */
public final class ModuleArchiveManager {
    private static final long MAX_ARCHIVE_BYTES = 100L * 1024L * 1024L;
    private static final long MAX_EXPANDED_BYTES = 256L * 1024L * 1024L;
    private static final long MAX_ENTRY_BYTES = 64L * 1024L * 1024L;
    private static final int MAX_ENTRIES = 4096;
    private static final int MAX_PROP_BYTES = 64 * 1024;
    private static final Pattern SAFE_ID = Pattern.compile("[A-Za-z][A-Za-z0-9._-]{1,63}");

    private final File moduleRoot;

    public ModuleArchiveManager(Context context) throws IOException {
        moduleRoot = new File(context.getFilesDir(), "modules");
        if (!moduleRoot.exists() && !moduleRoot.mkdirs()) {
            throw new IOException("Unable to create private module directory");
        }
        if (!moduleRoot.isDirectory()) throw new IOException("Module path is not a directory");
    }

    public static final class ModuleInfo {
        public final String id;
        public final String name;
        public final String version;
        public final String versionCode;
        public final String author;
        public final String description;
        public final String sha256;
        public final File archive;

        ModuleInfo(String id, Properties p, String sha256, File archive) {
            this.id = id;
            this.name = p.getProperty("name", id);
            this.version = p.getProperty("version", "unknown");
            this.versionCode = p.getProperty("versionCode", "");
            this.author = p.getProperty("author", "");
            this.description = p.getProperty("description", "");
            this.sha256 = sha256;
            this.archive = archive;
        }
    }

    /** Validate and stage the original ZIP; no ZIP member is written to disk. */
    public synchronized ModuleInfo importArchive(InputStream source, long declaredSize)
            throws IOException {
        if (source == null) throw new IOException("No archive selected");
        if (declaredSize > MAX_ARCHIVE_BYTES) throw new IOException("Archive exceeds 100 MiB limit");

        File incoming = File.createTempFile("module-", ".zip.tmp", moduleRoot);
        try {
            MessageDigest digest = sha256();
            long copied = copyBounded(source, incoming, digest, MAX_ARCHIVE_BYTES);
            if (copied == 0) throw new IOException("Empty archive");

            Properties props = inspectZip(incoming);
            String id = props.getProperty("id", "").trim();
            if (!SAFE_ID.matcher(id).matches()) {
                throw new IOException("module.prop has a missing or invalid id");
            }

            File targetDir = new File(moduleRoot, id);
            if (!targetDir.exists() && !targetDir.mkdirs()) {
                throw new IOException("Unable to create module staging directory");
            }
            if (!targetDir.isDirectory()) throw new IOException("Invalid module staging path");

            File target = new File(targetDir, "module.zip");
            File replacement = new File(targetDir, "module.zip.new");
            if (!incoming.renameTo(replacement)) {
                copyFile(incoming, replacement);
            }
            if (target.exists() && !target.delete()) {
                replacement.delete();
                throw new IOException("Unable to replace staged archive");
            }
            if (!replacement.renameTo(target)) {
                replacement.delete();
                throw new IOException("Unable to finalize staged archive");
            }

            Properties saved = new Properties();
            saved.setProperty("id", id);
            saved.setProperty("name", props.getProperty("name", id));
            saved.setProperty("version", props.getProperty("version", "unknown"));
            saved.setProperty("versionCode", props.getProperty("versionCode", ""));
            saved.setProperty("author", props.getProperty("author", ""));
            saved.setProperty("description", props.getProperty("description", ""));
            saved.setProperty("sha256", hex(digest.digest()));
            saved.setProperty("state", "staged");
            File metadata = new File(targetDir, "metadata.properties");
            try (FileOutputStream out = new FileOutputStream(metadata)) {
                saved.store(out, "DirtyClone module archive metadata; ZIP scripts are never executed");
                out.getFD().sync();
            }
            return new ModuleInfo(id, saved, saved.getProperty("sha256"), target);
        } finally {
            if (incoming.exists()) incoming.delete();
        }
    }

    private static Properties inspectZip(File archive) throws IOException {
        Properties props = null;
        Set<String> names = new HashSet<>();
        long expanded = 0;
        int entries = 0;
        try (ZipInputStream zip = new ZipInputStream(new FileInputStream(archive))) {
            ZipEntry entry;
            byte[] buffer = new byte[8192];
            while ((entry = zip.getNextEntry()) != null) {
                if (++entries > MAX_ENTRIES) throw new IOException("ZIP contains too many entries");
                String name = entry.getName();
                validateEntryName(name);
                if (!names.add(name)) throw new IOException("ZIP contains duplicate paths");
                long entryBytes = 0;
                ByteArrayOutputStream propBytes = "module.prop".equals(name)
                        ? new ByteArrayOutputStream() : null;
                int n;
                while ((n = zip.read(buffer)) != -1) {
                    entryBytes += n;
                    expanded += n;
                    if (entryBytes > MAX_ENTRY_BYTES || expanded > MAX_EXPANDED_BYTES) {
                        throw new IOException("ZIP expands beyond safety limits");
                    }
                    if (propBytes != null) {
                        if (propBytes.size() + n > MAX_PROP_BYTES) {
                            throw new IOException("module.prop is too large");
                        }
                        propBytes.write(buffer, 0, n);
                    }
                }
                if (propBytes != null) {
                    props = new Properties();
                    props.load(new java.io.ByteArrayInputStream(propBytes.toByteArray()));
                }
                zip.closeEntry();
            }
        }
        if (props == null) throw new IOException("ZIP is missing root module.prop");
        return props;
    }

    private static void validateEntryName(String name) throws IOException {
        if (name == null || name.length() == 0 || name.startsWith("/")
                || name.indexOf('\\\\') >= 0 || name.indexOf(':') >= 0
                || name.indexOf('\u0000') >= 0) {
            throw new IOException("Unsafe ZIP entry path");
        }
        String[] parts = name.split("/");
        for (String part : parts) {
            if ("..".equals(part) || ".".equals(part)) {
                throw new IOException("ZIP path traversal entry rejected");
            }
        }
    }


    /** Return the staged modules, including whether they are enabled in this app's sandbox. */
    public synchronized java.util.List<ModuleInfo> listModules() throws IOException {
        java.util.List<ModuleInfo> result = new java.util.ArrayList<>();
        File[] dirs = moduleRoot.listFiles();
        if (dirs == null) return result;
        for (File dir : dirs) {
            if (!dir.isDirectory() || !SAFE_ID.matcher(dir.getName()).matches()) continue;
            File archive = new File(dir, "module.zip");
            File metadata = new File(dir, "metadata.properties");
            if (!archive.isFile() || !metadata.isFile()) continue;
            Properties p = new Properties();
            try (InputStream in = new FileInputStream(metadata)) { p.load(in); }
            result.add(new ModuleInfo(dir.getName(), p, p.getProperty("sha256", ""), archive));
        }
        java.util.Collections.sort(result, (a, b) -> a.name.compareToIgnoreCase(b.name));
        return result;
    }

    /** Toggle catalog availability only; this does not change Android system state. */
    public synchronized void setEnabled(String id, boolean enabled) throws IOException {
        File dir = moduleDirectory(id);
        File metadata = new File(dir, "metadata.properties");
        if (!metadata.isFile()) throw new IOException("Module not found");
        Properties p = new Properties();
        try (InputStream in = new FileInputStream(metadata)) { p.load(in); }
        p.setProperty("state", enabled ? "enabled-sandbox" : "staged");
        try (FileOutputStream out = new FileOutputStream(metadata)) {
            p.store(out, "DirtyClone sandbox catalog state; no system activation");
            out.getFD().sync();
        }
    }

    public synchronized void remove(String id) throws IOException {
        File dir = moduleDirectory(id);
        deleteTree(dir);
    }

    /** Inspect script and system-modification markers without running or extracting them. */
    public synchronized String inspect(String id) throws IOException {
        File archive = new File(moduleDirectory(id), "module.zip");
        if (!archive.isFile()) throw new IOException("Module archive not found");
        StringBuilder report = new StringBuilder();
        try (ZipInputStream zip = new ZipInputStream(new FileInputStream(archive))) {
            ZipEntry entry;
            while ((entry = zip.getNextEntry()) != null) {
                String name = entry.getName();
                if (isExecutableHook(name)) report.append("SCRIPT: ").append(name).append("\n");
                if (isSystemPayload(name)) report.append("SYSTEM PAYLOAD: ").append(name).append("\n");
                zip.closeEntry();
            }
        }
        if (report.length() == 0) report.append("No recognized installer hooks or system payload paths found.\n");
        report.append("\nArchive contents are staged only. Scripts are not executed and system files are not mounted.");
        return report.toString();
    }

    private static boolean isExecutableHook(String name) {
        String base = name.substring(name.lastIndexOf('/') + 1);
        return "customize.sh".equals(base) || "post-fs-data.sh".equals(base)
                || "service.sh".equals(base) || "boot-completed.sh".equals(base)
                || "post-mount.sh".equals(base) || "action.sh".equals(base)
                || "uninstall.sh".equals(base) || "sepolicy.rule".equals(base);
    }

    private static boolean isSystemPayload(String name) {
        return name.startsWith("system/") || name.startsWith("vendor/")
                || name.startsWith("product/") || name.startsWith("system_ext/")
                || name.startsWith("odm/") || name.startsWith("zygisk/");
    }

    private File moduleDirectory(String id) throws IOException {
        if (id == null || !SAFE_ID.matcher(id).matches()) throw new IOException("Invalid module id");
        File dir = new File(moduleRoot, id).getCanonicalFile();
        if (!dir.getParentFile().equals(moduleRoot.getCanonicalFile())) {
            throw new IOException("Invalid module path");
        }
        if (!dir.isDirectory()) throw new IOException("Module not found");
        return dir;
    }

    private static void deleteTree(File file) throws IOException {
        File[] children = file.listFiles();
        if (children != null) for (File child : children) deleteTree(child);
        if (!file.delete()) throw new IOException("Unable to remove " + file.getName());
    }

    private static long copyBounded(InputStream in, File out, MessageDigest digest, long limit)
            throws IOException {
        long total = 0;
        byte[] buffer = new byte[8192];
        try (FileOutputStream file = new FileOutputStream(out)) {
            int n;
            while ((n = in.read(buffer)) != -1) {
                total += n;
                if (total > limit) throw new IOException("Archive exceeds size limit");
                digest.update(buffer, 0, n);
                file.write(buffer, 0, n);
            }
            file.getFD().sync();
        }
        return total;
    }

    private static void copyFile(File from, File to) throws IOException {
        try (InputStream in = new FileInputStream(from);
             FileOutputStream out = new FileOutputStream(to)) {
            byte[] buffer = new byte[8192];
            int n;
            while ((n = in.read(buffer)) != -1) out.write(buffer, 0, n);
            out.getFD().sync();
        }
    }

    private static MessageDigest sha256() throws IOException {
        try {
            return MessageDigest.getInstance("SHA-256");
        } catch (Exception e) {
            throw new IOException("SHA-256 unavailable", e);
        }
    }

    private static String hex(byte[] bytes) {
        StringBuilder out = new StringBuilder(bytes.length * 2);
        for (byte b : bytes) out.append(String.format(java.util.Locale.ROOT, "%02x", b & 0xff));
        return out.toString();
    }
}
