package org.matrix.TEESimulator.interception.luna

import java.io.File
import java.util.concurrent.ConcurrentHashMap
import org.matrix.TEESimulator.config.ConfigurationManager
import org.matrix.TEESimulator.logging.SystemLogger

/**
 * Injects `liblunatrace.so` into a target package the moment that package transacts with the
 * intercepted keystore service. The daemon receives the caller's real pid on every transaction,
 * which sidesteps the /proc visibility limits that keep shell-side process discovery from
 * seeing ordinary app processes under SELinux.
 *
 * Trigger list: /data/adb/tricky_store/luna_trace.txt (one package per line, '#' comments).
 * Injection is asynchronous so keystore handling is never blocked, once-per-pid, and capped at
 * [MAX_ATTEMPTS] tries per pid. Every outcome is logged through [SystemLogger] so it lands in
 * the diagnostic export even when injection fails.
 */
object LunaTraceInjector {
    private const val CONFIG_FILE = "/data/adb/tricky_store/luna_trace.txt"
    private const val INJECT_COMMAND_TEMPLATE = "exec ./inject %d liblunatrace.so entry"
    private const val MAX_ATTEMPTS = 3

    private val injectedPids = ConcurrentHashMap.newKeySet<Int>()
    private val pendingPids = ConcurrentHashMap.newKeySet<Int>()
    private val attempts = ConcurrentHashMap<Int, Int>()

    private fun readTraceList(): Set<String> =
        runCatching {
                File(CONFIG_FILE)
                    .readLines()
                    .map { it.trim() }
                    .filter { it.isNotEmpty() && !it.startsWith("#") }
                    .toSet()
            }
            .getOrDefault(emptySet())

    fun maybeInject(callingUid: Int, callingPid: Int) {
        if (callingPid <= 100) return
        if (injectedPids.contains(callingPid) || pendingPids.contains(callingPid)) return

        val wanted = readTraceList()
        if (wanted.isEmpty()) return

        val packages = ConfigurationManager.getPackagesForUid(callingUid)
        if (packages.none { it in wanted }) return

        val tryCount = attempts.merge(callingPid, 1, Int::plus) ?: 1
        if (tryCount > MAX_ATTEMPTS) return
        if (!pendingPids.add(callingPid)) return

        Thread(
                {
                    try {
                        SystemLogger.info("LunaTrace: injecting into pid=$callingPid (attempt $tryCount)")
                        val command = INJECT_COMMAND_TEMPLATE.format(callingPid)
                        val exit =
                            Runtime.getRuntime()
                                .exec(arrayOf("/system/bin/sh", "-c", command))
                                .waitFor()
                        if (exit == 0) {
                            injectedPids.add(callingPid)
                            SystemLogger.info("LunaTrace: injected pid=$callingPid")
                        } else {
                            SystemLogger.warning("LunaTrace: injection failed pid=$callingPid exit=$exit")
                        }
                    } catch (e: Exception) {
                        SystemLogger.warning("LunaTrace: injection error pid=$callingPid", e)
                    } finally {
                        pendingPids.remove(callingPid)
                    }
                },
                "lunatrace-inject",
            )
            .start()
    }
}
