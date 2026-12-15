package com.example.dirtyclone

import android.content.Context
import java.io.File
import java.net.Socket

object AutoRoot {

    data class Result(
        val phase: String,          // "magisk" or "dirtyclone"
        val kmi: String,
        val selinuxPath: String,    // "setenforce" / "magiskpolicy" / "domain-switch" / "none"
        val lateLoadRc: Int,
        val success: Boolean,
        val log: String
    )

    private const val HOST = "127.0.0.1"
    private const val PORT = 31337

    fun run(context: Context): Result {
        val log = StringBuilder()
        log.appendLine("=== AutoRoot start ===")

        val hasMagisk = isMagiskRooted()
        val phase = if (hasMagisk) "magisk" else "dirtyclone"
        log.appendLine("phase=$phase (magiskRooted=$hasMagisk)")

        // 1. Push assets to /data/local/tmp
        pushAllAssets(context, log)

        // 2. Build command to run autoload script
        val cmd = "sh /data/local/tmp/ksu_autoload.sh"

        // 3. Execute in appropriate shell
        val out = if (hasMagisk) {
            runViaSu(cmd)
        } else {
            waitForListener(log)
            runViaNc(cmd)
        }
        log.appendLine(out ?: "<no output>")

        // 4. Parse result
        val kmi = Regex("KMI=(android1[34]-5\\.15)").find(out ?: "")?.groupValues?.get(1) ?: "unknown"
        val selinuxPath = when {
            (out ?: "").contains("SELinux now Permissive — proceeding") -> "setenforce"
            (out ?: "").contains("SELinux now Permissive after magiskpolicy") -> "magiskpolicy"
            (out ?: "").contains("domain switch to") && (out ?: "").contains("appears successful") -> "domain-switch"
            else -> "none"
        }
        val rc = Regex("late-load rc=(\\d+)").find(out ?: "")?.groupValues?.get(1)?.toIntOrNull() ?: -1
        val success = (out ?: "").contains("Live", true) ||
                (out ?: "").contains("lkm:true", true) ||
                (out ?: "").contains("late_load:true", true)

        return Result(phase, kmi, selinuxPath, rc, success, log.toString())
    }

    // ---------- helpers ----------

    private fun isMagiskRooted(): Boolean {
        return try {
            val p = Runtime.getRuntime().exec(arrayOf("su", "-c", "id"))
            p.waitFor()
            p.inputStream.bufferedReader().readText().contains("uid=0")
        } catch (_: Exception) { false }
    }

    private fun runViaSu(cmd: String): String? {
        return try {
            val p = Runtime.getRuntime().exec(arrayOf("su", "-c", cmd))
            val out = p.inputStream.bufferedReader().readText() +
                    p.errorStream.bufferedReader().readText()
            p.waitFor()
            out
        } catch (e: Exception) { e.message }
    }

    private fun waitForListener(log: StringBuilder) {
        val deadline = System.currentTimeMillis() + 120_000
        while (System.currentTimeMillis() < deadline) {
            try {
                Socket(HOST, PORT).use { log.appendLine("listener up on $PORT"); return }
            } catch (_: Exception) {
                Thread.sleep(1000)
            }
        }
        log.appendLine("WARN: listener not detected within timeout")
    }

    private fun runViaNc(cmd: String): String? {
        return try {
            Socket(HOST, PORT).use { s ->
                s.soTimeout = 60_000
                s.getOutputStream().write((cmd + "\n").toByteArray())
                s.getOutputStream().flush()
                s.getInputStream().readBytes().toString(Charsets.UTF_8)
            }
        } catch (e: Exception) { e.message }
    }

    private fun pushAllAssets(context: Context, log: StringBuilder) {
        val files = listOf(
            "ksu/ksud" to "/data/local/tmp/ksud",
            "ksu/magiskpolicy" to "/data/local/tmp/magiskpolicy",
            "ksu/aarch64_android13-5.15_kernelsu.ko" to "/data/local/tmp/aarch64_android13-5.15_kernelsu.ko",
            "ksu/aarch64_android14-5.15_kernelsu.ko" to "/data/local/tmp/aarch64_android14-5.15_kernelsu.ko",
            "ksu/ksu_autoload.sh" to "/data/local/tmp/ksu_autoload.sh"
        )
        files.forEach { (asset, dest) ->
            try {
                val tmp = File(context.filesDir, File(dest).name)
                context.assets.open(asset).use { i -> tmp.outputStream().use { o -> i.copyTo(o) } }
                // push via su if available, else leave for script to copy from filesDir
                if (isMagiskRooted()) {
                    Runtime.getRuntime().exec(arrayOf("su", "-c", "cp ${tmp.absolutePath} $dest && chmod 0755 $dest")).waitFor()
                } else {
                    // For dirtyclone phase, push via root shell after listener is up
                    // (simplified: copy to /sdcard then cp in root shell)
                    Runtime.getRuntime().exec(arrayOf("cp", tmp.absolutePath, "/sdcard/Download/${tmp.name}")).waitFor()
                }
                log.appendLine("pushed $asset -> $dest")
            } catch (e: Exception) {
                log.appendLine("push failed $asset: ${e.message}")
            }
        }
    }
}
