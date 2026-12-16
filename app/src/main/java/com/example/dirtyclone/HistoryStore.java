package com.example.dirtyclone;

import android.content.Context;
import java.io.BufferedReader;
import java.io.File;
import java.io.FileReader;
import java.io.FileWriter;
import java.text.SimpleDateFormat;
import java.util.ArrayList;
import java.util.Date;
import java.util.List;
import java.util.Locale;

public final class HistoryStore {
    private static final String FILE = "dirtyclone_history.txt";
    private HistoryStore() {}

    public static void append(Context ctx, String line) {
        try {
            File f = new File(ctx.getFilesDir(), FILE);
            String ts = new SimpleDateFormat("yyyy-MM-dd HH:mm:ss", Locale.US).format(new Date());
            try (FileWriter w = new FileWriter(f, true)) {
                w.write(ts + " | " + line + "\n");
            }
        } catch (Throwable ignored) {}
    }

    public static List<String> load(Context ctx) {
        List<String> out = new ArrayList<>();
        try {
            File f = new File(ctx.getFilesDir(), FILE);
            if (!f.exists()) return out;
            try (BufferedReader r = new BufferedReader(new FileReader(f))) {
                String l;
                while ((l = r.readLine()) != null) out.add(l);
            }
        } catch (Throwable ignored) {}
        return out;
    }

    public static void clear(Context ctx) {
        try {
            File f = new File(ctx.getFilesDir(), FILE);
            if (f.exists()) f.delete();
        } catch (Throwable ignored) {}
    }
}
