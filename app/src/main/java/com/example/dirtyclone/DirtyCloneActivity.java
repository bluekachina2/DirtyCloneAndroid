package com.example.dirtyclone;

import android.app.Activity;
import android.app.AlertDialog;
import android.content.Intent;
import android.net.IpSecAlgorithm;
import android.net.IpSecManager;
import android.net.IpSecTransform;
import android.net.Uri;
import android.os.Build;
import android.os.Bundle;
import android.os.Looper;
import android.os.PowerManager;
import android.os.SystemClock;
import android.util.Log;
import android.view.View;
import android.view.WindowManager;
import android.widget.Button;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;

import com.dirty.clone.Native;
import com.google.android.material.bottomnavigation.BottomNavigationView;
import com.google.android.material.card.MaterialCardView;

import java.io.BufferedReader;
import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileReader;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.io.OutputStream;
import java.net.DatagramSocket;
import java.net.InetAddress;

public final class DirtyCloneActivity extends Activity {
    private static final String STATE_OUTPUT = "dirtyclone.output";
    private static final String STATE_START_ENABLED = "dirtyclone.startEnabled";
    private static final String STATE_RESTORE_ENABLED = "dirtyclone.restoreEnabled";
    private static final String STATE_RUN_CONSUMED = "dirtyclone.runConsumed";
    private static final String PREFS = "dirtyclone.state";
    private static final String PREF_ATTEMPT_BOOT_ID = "attempt.bootId";
    private static final long REQUIRED_BOOT_STABLE_MS = 30_000L;
    private static final long MAX_BOOT_WAIT_MS = 120_000L;
    private static final String SHIZUKU_PKG = "moe.shizuku.privileged.api";
    private static final String SHIZUKU_PLAY_URL = "https://play.google.com/store/apps/details?id=" + SHIZUKU_PKG;
    private static final String SHIZUKU_GITHUB_URL = "https://github.com/RikkaApps/Shizuku/releases";

    private static final byte[] GRO_KEY = new byte[] {
            0x53,0x48,0x49,0x46,0x54,0x5f,0x4b,0x45,0x59,0x5f,
            0x50,0x4f,0x43,0x21,0x21,0x21,(byte)0xca,(byte)0xfe,(byte)0xba,(byte)0xbe
    };

    private TextView output;
    private TextView statusText;
    private Button startButton;
    private Button autoRootButton;
    private Button restoreButton;
    private Button wirelessButton;
    private Button installShizukuButton;
    private Button probeButton;
    private LinearLayout homeContainer;
    private LinearLayout logsContainer;
    private LinearLayout historyContainer;
    private LinearLayout aboutContainer;
    private TextView historyView;
    private TextView kernelValue, exploitValue, modelValue, fingerprintValue, selinuxValue, compatValue;

    private volatile Sa heldSa;
    private volatile PowerManager.WakeLock exploitWakeLock;
    private boolean runConsumed;

    // ... bootId, attemptAlreadyRecordedForThisBoot, recordAttemptForThisBoot, readKernelRelease,
    // detectKmi, preStageKsuModule, readCore, Sa, newSa, acquireExploitWakeLock,
    // releaseExploitWakeLock, bootCompleted, waitForDeviceSettle, runAutoRoot, startExploit,
    // restore, isShizukuInstalled, updateShizukuStatus, openShizukuInstall, makeRow,
    // makeInfoCard, addInfoRow, readSelinux, showRootManagerDialog, showExtrasDialog,
    // showManualDialog, refreshHistory, onCreate, onResume, onSaveInstanceState, onNewIntent,
    // onDestroy, report — all as in the previous file, plus the following additions:
