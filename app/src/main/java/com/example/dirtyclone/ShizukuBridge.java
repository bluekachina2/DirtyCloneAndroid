package com.example.dirtyclone;

import android.content.pm.PackageManager;
import rikka.shizuku.Shizuku;

public final class ShizukuBridge {

    public static final int REQ_SHIZUKU = 4242;

    private ShizukuBridge() {}

    public static boolean isBinderAlive() {
        try { return Shizuku.pingBinder(); } catch (Throwable t) { return false; }
    }

    public static boolean isAuthorized() {
        try {
            return isBinderAlive()
                    && !Shizuku.isPreV11()
                    && Shizuku.checkSelfPermission() == PackageManager.PERMISSION_GRANTED;
        } catch (Throwable t) { return false; }
    }

    public static void requestPermission() {
        try {
            if (!isBinderAlive()) return;
            Shizuku.requestPermission(REQ_SHIZUKU);
        } catch (Throwable ignored) {}
    }

    public static String run(String cmd) {
        try {
            if (!isAuthorized()) return "shizuku not authorized";
            Process p = Shizuku.newProcess(new String[]{"sh", "-c", cmd}, null, null);
            java.io.InputStream in = p.getInputStream();
            java.io.ByteArrayOutputStream out = new java.io.ByteArrayOutputStream();
            byte[] buf = new byte[4096];
            int n;
            while ((n = in.read(buf)) != -1) out.write(buf, 0, n);
            p.waitFor();
            return out.toString("UTF-8");
        } catch (Throwable t) {
            return "shizuku run error: " + t;
        }
    }
}
