package com.example.dirtyclone;

import android.content.Context;
import android.content.Intent;
import android.content.pm.PackageManager;
import android.net.Uri;

import java.io.File;

/** Shares a staged ZIP with the user-selected module manager; never runs it. */
public final class RuntimeHandoff {
    private RuntimeHandoff() {}

    /** KernelSU-Next's current manager application ID. */
    public static final String KERNELSU_NEXT_PACKAGE = "com.rifsxd.ksunext";

    /** Older KernelSU manager package ID, retained as an optional fallback. */
    public static final String KERNELSU_LEGACY_PACKAGE = "me.weishu.kernelsu";

    public static boolean isKernelSuNextManagerInstalled(Context context) {
        return isInstalled(context, KERNELSU_NEXT_PACKAGE);
    }

    public static boolean isKernelSuManagerInstalled(Context context) {
        return isKernelSuNextManagerInstalled(context)
                || isInstalled(context, KERNELSU_LEGACY_PACKAGE);
    }

    public static boolean isInstalled(Context context, String packageName) {
        try {
            context.getPackageManager().getPackageInfo(packageName, 0);
            return true;
        } catch (PackageManager.NameNotFoundException e) {
            return false;
        }
    }

    public static void share(Context context, File archive) {
        Uri uri = Uri.parse("content://" + context.getPackageName()
                + ".modules/modules/" + Uri.encode(archive.getParentFile().getName())
                + "/module.zip");
        Intent send = new Intent(Intent.ACTION_SEND);
        send.setType("application/zip");
        send.putExtra(Intent.EXTRA_STREAM, uri);
        send.addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION);
        context.startActivity(Intent.createChooser(send,
                "Choose an optional root manager"));
    }
}
