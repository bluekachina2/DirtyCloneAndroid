package com.example.dirtyclone

import android.content.Context
import java.io.File
import java.net.Socket

/**
 * AutoRoot — one-file automation for:
 *   1. Detecting whether the device is already rooted (Magisk) or needs DirtyClone
 *   2. Pushing bundled KSU assets (ksud, both 5.15 .ko files, ksu_autoload.sh)
 *   3. Running the SELinux fallback script (Approach 1 -> 2 -> 3 -> late-load)
 *   4. Parsing and returning a structured result
 */
object AutoRoot {

    data class Result(
        val phase: String,          // "magisk" or "dirtyclone"
        val kmi: String,            // "android13-5.15" / "android14-5.15" / "unknown"
        val selinuxPath: String,    // "setenforce" / "magiskpolicy" / "domain-switch" / "none"
        val lateLoadRc: Int,
        val success: Boolean,
        val log: String
    )

    private const val HOST = "127.0.0.1"
    private const val PORT = 31337

    private val ASSETS = listOf(
        "ksu/ksud" to "ksud",
        "ksu/aarch64_android13-5.15_kernelsu.ko" to "aarch64_android13-5.15_kernelsu.ko",
        "ksu/aarch64_android14-5.15_kernelsu.ko" to "aarch64_android14-5.15_kernelsu.ko",
        "ksu/ksu_autoload.sh" to "ksu_autoload.sh"
    )

    /**
     * Main entry point.
     * @param context Android context
     * @param onLog  optional callback for live log lines (invoked from background thread)
     * @param preExploitDone set true when DirtyClone exploit has already succeeded and the
     *                       root shell listener on 127.0.0.1:31337 is up. If false, this
     *                       method waits for the listener (or uses Magisk su if rooted).
     */
    fun run(
        context: Context,
        onLog: ((String) -> Unit)? = null,
        preExploitDone: Boolean = false
    ): Result {
        val log = StringBuilder()
        fun L(msg: String) {
            log.appendLine(msg)
            onLog?.invoke(msg)
        }

        L("=== AutoRoot start ===")

        val hasMagisk = isMagiskRooted()
        val phase = if (hasMagisk) "magisk" else "dirtyclone"
        L("phase=$phase (magiskRooted=$hasMagisk)")

        // 1. Extract assets to app-private filesDir
        val extracted = extractAssets(context, L)

        // 2. Decide which shell to use
        val out: String?
        if (hasMagisk) {
            // Push assets to /data/local/tmp via su, then run script
            pushViaSu(extracted, L)
            out = runViaSu("sh /data/local/tmp/ksu_autoload.sh")
        } else {
            // DirtyClone phase: listener should be up (or wait for it)
            if (!preExploitDone) {
                L("waiting for DirtyClone listener on $HOST:$PORT ...")
                waitForListener(L)
            } else {
                waitForListener(L)
            }
            // Push from /sdcard/Download to /data/local/tmp inside the root shell
            pushViaNc(extracted, L)
            out = runViaNc("sh /data/local/tmp/ksu_autoload.sh")
        }

        L("--- script output ---")
        L(out ?: "<no output>")

        // 3. Parse result
        val kmi = Regex("KMI=(android1[34]-5\\.15)").find(out ?: "")?.groupValues?.get(1) ?: "unknown"
        val selinuxPath = when {
            (out ?: "").contains("SELinux now Permissive — proceeding") -> "setenforce"
            (out ?: "").contains("SELinux now Permissive after magiskpolicy") -> "magiskpolicy"
            (out ?: "").contains("appears successful") && (out ?: "").contains("u:r:init:s0") -> "domain-switch"
            else -> "none"
        }
        val lateLoadRc = Regex("late-load rc=(-?\\d+)").find(out ?: "")?.groupValues?.get(1)?.toIntOrNull() ?: -1
        val success = (out ?: "").contains("Live", ignoreCase = true) ||
                (out ?: "").contains("lkm:true", ignoreCase = true) ||
                (out ?: "").contains("late_load:true", ignoreCase = true)

        L("parsed: kmi=$kmi selinuxPath=$selinuxPath lateLoadRc=$lateLoadRc success=$success")
        L("=== AutoRoot end ===")

        return Result(phase, kmi, selinuxPath, lateLoadRc, success, log.toString())
    }

    // -------------------- helpers --------------------

    private fun isMagiskRooted(): Boolean {
        return try {
            val p = Runtime.getRuntime().exec(arrayOf("su", "-c", "id"))
            val ok = p.waitFor() == 0
            val txt = p.inputStream.bufferedReader().readText()
            ok && txt.contains("uid=0")
        } catch (_: Exception) {
            false
        }
    }

    private fun extractAssets(context: Context, L: (String) -> Unit): List<Pair<File, String>> {
        val result = mutableListOf<Pair<File, String>>()
        ASSETS.forEach { (assetPath, name) ->
            try {
                val dst = File(context.filesDir, name)
                context.assets.open(assetPath).use { i ->
                    dst.outputStream().use { o -> i.copyTo(o) }
                }
                result.add(dst to name)
                L("extracted $assetPath -> ${dst.absolutePath} (${dst.length()} bytes)")
            } catch (e: Exception) {
                L("extract FAILED $assetPath: ${e.message}")
            }
        }
        return result
    }

    private fun pushViaSu(files: List<Pair<File, String>>, L: (String) -> Unit) {
        files.forEach { (src, name) ->
            val cmd = "cp '${src.absolutePath}' /data/local/tmp/$name && chmod 0755 /data/local/tmp/$name"
            runViaSu(cmd)
            L("su push -> /data/local/tmp/$name")
        }
    }

    private fun pushViaNc(files: List<Pair<File, String>>, L: (String) -> Unit) {
        // The DirtyClone root shell can read the app's filesDir (uid 0),
        // so we simply cp directly from filesDir path into /data/local/tmp.
        files.forEach { (src, name) ->
            val cmd = "cp '${src.absolutePath}' /data/local/tmp/$name && chmod 0755 /data/local/tmp/$name"
            runViaNc(cmd)
            L("nc cp -> /data/local/tmp/$name")
        }
    }

    private fun runViaSu(cmd: String): String? {
        return try {
            val p = Runtime.getRuntime().exec(arrayOf("su", "-c", cmd))
            val out = p.inputStream.bufferedReader().readText() +
                    p.errorStream.bufferedReader().readText()
            p.waitFor()
            out
        } catch (e: Exception) {
            e.message
        }
    }

    private fun waitForListener(L: (String) -> Unit) {
        val deadline = System.currentTimeMillis() + 120_000
        while (System.currentTimeMillis() < deadline) {
            try {
                Socket(HOST, PORT).use {
                    L("listener up on $PORT")
                    return
                }
            } catch (_: Exception) {
                Thread.sleep(1000)
            }
        }
        L("WARN: listener not detected within timeout")
    }

    private fun runViaNc(cmd: String): String? {
        return try {
            Socket(HOST, PORT).use { s ->
                s.soTimeout = 60_000
                s.getOutputStream().write((cmd + "\n").toByteArray())
                s.getOutputStream().flush()
                s.getInputStream().readBytes().toString(Charsets.UTF_8)
            }
        } catch (e: Exception) {
            e.message
        }
    }
}
