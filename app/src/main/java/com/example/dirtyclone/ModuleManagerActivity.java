package com.example.dirtyclone;

import android.app.Activity;
import android.content.Intent;
import android.net.Uri;
import android.os.Bundle;
import android.view.View;
import android.widget.Button;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;
import android.widget.Toast;

import java.io.InputStream;
import java.util.List;

/**
 * Integrated DirtyClone root-manager interface.
 *
 * Stock mode is fully usable for archive catalog and inspection. External
 * root-manager handoff is optional and user-initiated; no module scripts are
 * executed by this app.
 */
public final class ModuleManagerActivity extends Activity {
    private static final int PICK_ZIP = 41;
    private static final int SAVE_ZIP = 42;
    private String pendingExportId;
    private final java.util.Map<String, ModuleArchiveManager.ModuleInfo> modules =
            new java.util.LinkedHashMap<>();
    private LinearLayout list;
    private TextView status;
    private ModuleArchiveManager archives;
    private TextView shizukuStatus;
    private static final int SHIZUKU_REQUEST_CODE = 7314;
    private final rikka.shizuku.Shizuku.OnBinderReceivedListener binderReceived = this::refreshShizukuStatus;
    private final rikka.shizuku.Shizuku.OnBinderDeadListener binderDead = this::refreshShizukuStatus;
    private final rikka.shizuku.Shizuku.OnRequestPermissionResultListener permissionResult =
            (requestCode, grantResult) -> { if (requestCode == SHIZUKU_REQUEST_CODE) refreshShizukuStatus(); };

    @Override public void onCreate(Bundle state) {
        super.onCreate(state);
        LinearLayout root = new LinearLayout(this);
        root.setOrientation(LinearLayout.VERTICAL);
        root.setPadding(24, 20, 24, 20);

        TextView title = new TextView(this);
        title.setText("DirtyClone Root Manager");
        title.setTextSize(24);
        root.addView(title);

        TextView mode = new TextView(this);
        mode.setText("Built-in manager • Stock / non-rooted mode");
        mode.setTextSize(15);
        root.addView(mode);

        TextView explanation = new TextView(this);
        explanation.setText("The manager and module catalog run inside DirtyClone. "
                + "On a stock phone, you can import, validate and inspect module ZIPs. "
                + "System-level installation requires a compatible root backend.");
        explanation.setTextSize(13);
        root.addView(explanation);

        status = new TextView(this);
        status.setTextSize(14);
        root.addView(status);

        TextView shizukuTitle = new TextView(this);
        shizukuTitle.setText("\nOptional Shizuku access");
        shizukuTitle.setTextSize(18);
        root.addView(shizukuTitle);
        shizukuStatus = new TextView(this);
        shizukuStatus.setTextSize(13);
        root.addView(shizukuStatus);
        Button shizukuRefresh = new Button(this);
        shizukuRefresh.setText("Refresh Shizuku status");
        shizukuRefresh.setOnClickListener(v -> refreshShizukuStatus());
        root.addView(shizukuRefresh);
        Button shizukuPermission = new Button(this);
        shizukuPermission.setText("Authorize DirtyClone in Shizuku");
        shizukuPermission.setOnClickListener(v -> requestShizukuPermission());
        root.addView(shizukuPermission);
        Button shizukuOpen = new Button(this);
        shizukuOpen.setText("Open Shizuku app");
        shizukuOpen.setOnClickListener(v -> openShizukuApp());
        root.addView(shizukuOpen);

        Button diagnosticsButton = new Button(this);
        diagnosticsButton.setText("Device diagnostics");
        diagnosticsButton.setOnClickListener(v -> showDeviceDiagnostics());
        root.addView(diagnosticsButton);

        Button importButton = new Button(this);
        importButton.setText("Import module ZIP");
        importButton.setOnClickListener(v -> pickZip());
        root.addView(importButton);

        Button dirtyCloneButton = new Button(this);
        dirtyCloneButton.setText("Open DirtyClone");
        dirtyCloneButton.setOnClickListener(v ->
                startActivity(new Intent(this, DirtyCloneActivity.class)));
        root.addView(dirtyCloneButton);

        ScrollView scroll = new ScrollView(this);
        list = new LinearLayout(this);
        list.setOrientation(LinearLayout.VERTICAL);
        scroll.addView(list);
        root.addView(scroll, new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, 0, 1f));
        setContentView(root);

        try {
            archives = new ModuleArchiveManager(this);
            refresh();
        } catch (Exception e) {
            status.setText("Module catalog unavailable: " + e.getMessage());
        }
    }

    @Override protected void onStart() {
        super.onStart();
        rikka.shizuku.Shizuku.addBinderReceivedListenerSticky(binderReceived);
        rikka.shizuku.Shizuku.addBinderDeadListener(binderDead);
        rikka.shizuku.Shizuku.addRequestPermissionResultListener(permissionResult);
        refreshShizukuStatus();
    }

    @Override protected void onStop() {
        rikka.shizuku.Shizuku.removeBinderReceivedListener(binderReceived);
        rikka.shizuku.Shizuku.removeBinderDeadListener(binderDead);
        rikka.shizuku.Shizuku.removeRequestPermissionResultListener(permissionResult);
        super.onStop();
    }

    private void requestShizukuPermission() {
        try {
            if (!rikka.shizuku.Shizuku.pingBinder()) {
                Toast.makeText(this, "Start Shizuku first, then retry.", Toast.LENGTH_LONG).show();
                refreshShizukuStatus();
                return;
            }
            if (rikka.shizuku.Shizuku.checkSelfPermission()
                    == android.content.pm.PackageManager.PERMISSION_GRANTED) {
                refreshShizukuStatus();
                return;
            }
            rikka.shizuku.Shizuku.requestPermission(SHIZUKU_REQUEST_CODE);
        } catch (rikka.shizuku.Shizuku.ShizukuNotInstalledException
                | rikka.shizuku.Shizuku.RemoteException e) {
            Toast.makeText(this, "Shizuku unavailable: " + e.getMessage(), Toast.LENGTH_LONG).show();
        }
    }

    private void refreshShizukuStatus() {
        if (shizukuStatus == null) return;
        boolean installed = getPackageManager().getLaunchIntentForPackage("moe.shizuku.privileged.api") != null;
        boolean binder = false;
        boolean granted = false;
        int uid = -1;
        try {
            binder = rikka.shizuku.Shizuku.pingBinder();
            if (binder) {
                granted = rikka.shizuku.Shizuku.checkSelfPermission()
                        == android.content.pm.PackageManager.PERMISSION_GRANTED;
                uid = rikka.shizuku.Shizuku.getUid();
            }
        } catch (rikka.shizuku.Shizuku.ShizukuNotInstalledException
                | rikka.shizuku.Shizuku.RemoteException ignored) { }
        String state = !installed ? "Shizuku app: not detected"
                : !binder ? "Shizuku app: installed • service not running"
                : granted ? "Shizuku: connected • DirtyClone authorized"
                : "Shizuku: connected • authorization required";
        shizukuStatus.setText(state + "\nService UID: "
                + (uid < 0 ? "unavailable" : uid)
                + "\nShell/delegated access only; this is not root. On stock Android, start "
                + "Shizuku using Wireless debugging in its companion app, then authorize DirtyClone.");
    }

    private void openShizukuApp() {
        Intent launch = getPackageManager().getLaunchIntentForPackage("moe.shizuku.privileged.api");
        if (launch == null) {
            new android.app.AlertDialog.Builder(this).setTitle("Shizuku not installed")
                    .setMessage("Install the official Shizuku companion app, start its service, then return here.")
                    .setPositiveButton("OK", null).show();
        } else startActivity(launch);
    }

    private void pickZip() {
        Intent intent = new Intent(Intent.ACTION_OPEN_DOCUMENT);
        intent.addCategory(Intent.CATEGORY_OPENABLE);
        intent.setType("application/zip");
        intent.addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION);
        startActivityForResult(intent, PICK_ZIP);
    }

    @Override protected void onActivityResult(int requestCode, int resultCode, Intent data) {
        super.onActivityResult(requestCode, resultCode, data);
        if (resultCode != RESULT_OK || data == null || data.getData() == null) return;
        Uri uri = data.getData();
        if (requestCode == PICK_ZIP) {
            try (InputStream in = getContentResolver().openInputStream(uri)) {
                if (in == null) throw new IllegalStateException("Unable to read selected file");
                ModuleArchiveManager.ModuleInfo info = archives.importArchive(in, -1L);
                Toast.makeText(this, "Imported " + info.name, Toast.LENGTH_SHORT).show();
                refresh();
            } catch (Exception e) {
                Toast.makeText(this, "Import failed: " + e.getMessage(),
                        Toast.LENGTH_LONG).show();
            }
        } else if (requestCode == SAVE_ZIP) {
            try (java.io.OutputStream out = getContentResolver().openOutputStream(uri, "w")) {
                if (out == null) throw new IllegalStateException("Unable to write destination");
                ModuleArchiveManager.ModuleInfo info = modules.get(pendingExportId);
                if (info == null) throw new IllegalStateException("Module no longer exists");
                try (java.io.InputStream in = new java.io.FileInputStream(info.archive)) {
                    byte[] buffer = new byte[8192];
                    int n;
                    while ((n = in.read(buffer)) != -1) out.write(buffer, 0, n);
                }
                status.setText("ZIP exported. You can now select it in any compatible root manager.");
            } catch (Exception e) {
                status.setText("Export failed: " + e.getMessage());
            } finally {
                pendingExportId = null;
            }
        }
    }

    private void refresh() throws Exception {
        list.removeAllViews();
        modules.clear();
        List<ModuleArchiveManager.ModuleInfo> items = archives.listModules();
        boolean magisk = RuntimeHandoff.isInstalled(this, "com.topjohnwu.magisk");
        boolean kernelsuNext = RuntimeHandoff.isKernelSuNextManagerInstalled(this);
        boolean kernelsuLegacy = !kernelsuNext
                && RuntimeHandoff.isInstalled(this, RuntimeHandoff.KERNELSU_LEGACY_PACKAGE);
        StringBuilder detected = new StringBuilder();
        if (magisk) detected.append("Magisk manager app detected");
        if (kernelsuNext) {
            if (detected.length() > 0) detected.append("; ");
            detected.append("KernelSU-Next manager app detected");
        } else if (kernelsuLegacy) {
            if (detected.length() > 0) detected.append("; ");
            detected.append("legacy KernelSU manager app detected");
        }
        if (detected.length() == 0) detected.append("No known manager app detected");
        String kernelVersion = System.getProperty("os.version", "unknown");
        status.setText("Mode: Stock catalog + optional provider detection\n"
                + "Kernel: " + kernelVersion + "\n"
                + "Optional manager apps: " + detected + "\n"
                + "KernelSU-Next target: " + (kernelVersion.contains("5.15")
                    ? "5.15 kernel family detected; exact WildKernels build not verified"
                    : "target kernel family not detected") + "\n"
                + "Manager-app detection does not prove that the KernelSU-Next kernel "
                + "driver or root authorization is active. ZIPs remain staged only; "
                + "installation scripts are not executed by DirtyClone.");
        if (items.isEmpty()) {
            TextView empty = new TextView(this);
            empty.setText("\nNo modules imported yet.");
            list.addView(empty);
            return;
        }
        for (ModuleArchiveManager.ModuleInfo info : items) {
            modules.put(info.id, info);
            LinearLayout card = new LinearLayout(this);
            card.setOrientation(LinearLayout.VERTICAL);
            card.setPadding(0, 18, 0, 18);
            TextView heading = new TextView(this);
            heading.setText(info.name + "  •  " + info.version + "\nID: " + info.id);
            heading.setTextSize(17);
            card.addView(heading);
            TextView details = new TextView(this);
            details.setText(info.description + "\nSHA-256: " + info.sha256);
            card.addView(details);

            LinearLayout actions = new LinearLayout(this);
            Button inspect = new Button(this);
            inspect.setText("Inspect");
            inspect.setOnClickListener(v -> showReport(info));
            actions.addView(inspect);

            Button share = new Button(this);
            share.setText("Share to manager…");
            share.setOnClickListener(v -> shareToManager(info));
            actions.addView(share);

            Button export = new Button(this);
            export.setText("Export ZIP");
            export.setOnClickListener(v -> saveZip(info));
            actions.addView(export);

            Button remove = new Button(this);
            remove.setText("Remove");
            remove.setOnClickListener(v -> {
                try {
                    archives.remove(info.id);
                    refresh();
                } catch (Exception e) {
                    Toast.makeText(this, e.getMessage(), Toast.LENGTH_LONG).show();
                }
            });
            actions.addView(remove);
            card.addView(actions);
            list.addView(card);
            View divider = new View(this);
            divider.setBackgroundColor(0xff777777);
            list.addView(divider, new LinearLayout.LayoutParams(
                    LinearLayout.LayoutParams.MATCH_PARENT, 1));
        }
    }

    private void showDeviceDiagnostics() {
        boolean magisk = RuntimeHandoff.isInstalled(this, "com.topjohnwu.magisk");
        boolean ksuNext = RuntimeHandoff.isKernelSuNextManagerInstalled(this);
        boolean legacy = !ksuNext && RuntimeHandoff.isInstalled(
                this, RuntimeHandoff.KERNELSU_LEGACY_PACKAGE);
        String report = DeviceEnvironment.collect().report(magisk, ksuNext, legacy);
        new android.app.AlertDialog.Builder(this)
                .setTitle("Device diagnostics")
                .setMessage(report)
                .setPositiveButton("OK", null)
                .setNeutralButton("Share report", (dialog, which) -> {
                    Intent send = new Intent(Intent.ACTION_SEND);
                    send.setType("text/plain");
                    send.putExtra(Intent.EXTRA_TEXT, report);
                    startActivity(Intent.createChooser(send, "Share diagnostics"));
                })
                .show();
    }

    private void shareToManager(ModuleArchiveManager.ModuleInfo info) {
        try {
            RuntimeHandoff.share(this, info.archive);
        } catch (Exception e) {
            Toast.makeText(this, "Unable to open share chooser: " + e.getMessage(),
                    Toast.LENGTH_LONG).show();
        }
    }

    private void saveZip(ModuleArchiveManager.ModuleInfo info) {
        pendingExportId = info.id;
        Intent intent = new Intent(Intent.ACTION_CREATE_DOCUMENT);
        intent.addCategory(Intent.CATEGORY_OPENABLE);
        intent.setType("application/zip");
        intent.putExtra(Intent.EXTRA_TITLE, info.id + ".zip");
        startActivityForResult(intent, SAVE_ZIP);
    }

    private void showReport(ModuleArchiveManager.ModuleInfo info) {
        try {
            new android.app.AlertDialog.Builder(this)
                    .setTitle(info.name + " archive inspection")
                    .setMessage(archives.inspect(info.id))
                    .setPositiveButton("OK", null)
                    .show();
        } catch (Exception e) {
            Toast.makeText(this, e.getMessage(), Toast.LENGTH_LONG).show();
        }
    }
}
