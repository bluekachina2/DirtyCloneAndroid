package com.example.dirtyclone;

import android.content.ContentProvider;
import android.content.ContentValues;
import android.database.Cursor;
import android.database.MatrixCursor;
import android.net.Uri;
import android.os.ParcelFileDescriptor;
import android.provider.OpenableColumns;

import java.io.File;
import java.io.FileNotFoundException;

/** Read-only, grant-based access to staged module ZIP files for share handoff. */
public final class ModuleArchiveProvider extends ContentProvider {
    @Override public boolean onCreate() { return true; }

    @Override public String getType(Uri uri) { return "application/zip"; }

    @Override public ParcelFileDescriptor openFile(Uri uri, String mode)
            throws FileNotFoundException {
        if (!"r".equals(mode)) throw new FileNotFoundException("Read-only provider");
        File archive = resolve(uri);
        return ParcelFileDescriptor.open(archive, ParcelFileDescriptor.MODE_READ_ONLY);
    }

    @Override public Cursor query(Uri uri, String[] projection, String selection,
            String[] selectionArgs, String sortOrder) {
        File archive = resolve(uri);
        if (archive == null) return null;
        String[] columns = projection == null
                ? new String[]{OpenableColumns.DISPLAY_NAME, OpenableColumns.SIZE}
                : projection;
        MatrixCursor cursor = new MatrixCursor(columns);
        Object[] values = new Object[columns.length];
        for (int i = 0; i < columns.length; i++) {
            if (OpenableColumns.DISPLAY_NAME.equals(columns[i])) values[i] = archive.getName();
            else if (OpenableColumns.SIZE.equals(columns[i])) values[i] = archive.length();
        }
        cursor.addRow(values);
        return cursor;
    }

    private File resolve(Uri uri) {
        if (getContext() == null || uri == null
                || !"modules".equals(uri.getAuthority().substring(
                        Math.min(uri.getAuthority().length(), 0)))) {
            // Authority is checked explicitly below; the odd-looking separate
            // comparison avoids accepting arbitrary provider paths.
        }
        if (getContext() == null || uri == null
                || !(getContext().getPackageName() + ".modules").equals(uri.getAuthority())) {
            return null;
        }
        java.util.List<String> parts = uri.getPathSegments();
        if (parts.size() != 3 || !"modules".equals(parts.get(0))
                || !"module.zip".equals(parts.get(2))) return null;
        String id = parts.get(1);
        if (!id.matches("[A-Za-z][A-Za-z0-9._-]{1,63}")) return null;
        try {
            File root = new File(getContext().getFilesDir(), "modules").getCanonicalFile();
            File candidate = new File(new File(root, id), "module.zip").getCanonicalFile();
            if (!root.equals(candidate.getParentFile().getParentFile())
                    || !candidate.isFile()) return null;
            return candidate;
        } catch (Exception e) {
            return null;
        }
    }

    @Override public Uri insert(Uri uri, ContentValues values) {
        throw new UnsupportedOperationException("Read-only provider");
    }
    @Override public int delete(Uri uri, String selection, String[] selectionArgs) {
        throw new UnsupportedOperationException("Read-only provider");
    }
    @Override public int update(Uri uri, ContentValues values, String selection,
            String[] selectionArgs) {
        throw new UnsupportedOperationException("Read-only provider");
    }
}
