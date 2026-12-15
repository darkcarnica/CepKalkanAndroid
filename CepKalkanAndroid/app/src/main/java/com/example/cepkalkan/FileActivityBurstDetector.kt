package com.example.cepkalkan

import java.util.ArrayDeque

/**
 * Detects unusually dense changes across distinct files in an opt-in watched folder set.
 * This is a warning heuristic, not proof of ransomware and not a file-operation blocker.
 */
internal class FileActivityBurstDetector(
    private val windowMs: Long = 15_000L,
    private val distinctPathThreshold: Int = 12,
    private val duplicateSuppressionMs: Long = 750L,
    private val alertCooldownMs: Long = 60_000L
) {
    private data class Activity(val path: String, val atMs: Long)

    private val events = ArrayDeque<Activity>()
    private val lastSeenByPath = HashMap<String, Long>()
    private var lastAlertAtMs = Long.MIN_VALUE

    @Synchronized
    fun record(path: String, nowMs: Long): Boolean {
        if (path.isBlank()) return false
        val previous = lastSeenByPath[path]
        if (previous != null && nowMs >= previous && nowMs - previous < duplicateSuppressionMs) {
            return false
        }

        val activity = Activity(path, nowMs)
        events.addLast(activity)
        lastSeenByPath[path] = nowMs

        while (events.isNotEmpty() && nowMs - events.peekFirst().atMs > windowMs) {
            val expired = events.removeFirst()
            if (lastSeenByPath[expired.path] == expired.atMs) {
                lastSeenByPath.remove(expired.path)
            }
        }

        val distinctPaths = events.asSequence().map { it.path }.toSet().size
        if (distinctPaths < distinctPathThreshold) return false
        if (lastAlertAtMs != Long.MIN_VALUE && nowMs - lastAlertAtMs < alertCooldownMs) return false

        lastAlertAtMs = nowMs
        events.clear()
        lastSeenByPath.clear()
        return true
    }
}
