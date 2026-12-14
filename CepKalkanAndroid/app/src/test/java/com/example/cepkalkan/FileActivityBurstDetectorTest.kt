package com.example.cepkalkan

import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class FileActivityBurstDetectorTest {
    @Test
    fun warnsWhenManyDistinctFilesChangeInShortWindow() {
        val detector = FileActivityBurstDetector(windowMs = 10_000L, distinctPathThreshold = 4)
        assertFalse(detector.record("/docs/a.txt", 100L))
        assertFalse(detector.record("/docs/b.txt", 200L))
        assertFalse(detector.record("/docs/c.txt", 300L))
        assertTrue(detector.record("/docs/d.txt", 400L))
    }

    @Test
    fun ignoresDuplicateEventsForSamePathWithinSuppressionWindow() {
        val detector = FileActivityBurstDetector(
            windowMs = 10_000L,
            distinctPathThreshold = 2,
            duplicateSuppressionMs = 1_000L
        )
        assertFalse(detector.record("/docs/a.txt", 100L))
        assertFalse(detector.record("/docs/a.txt", 500L))
        assertFalse(detector.record("/docs/a.txt", 900L))
        assertFalse(detector.record("/docs/b.txt", 1_200L))
    }

    @Test
    fun doesNotCombineChangesOutsideTheWindow() {
        val detector = FileActivityBurstDetector(windowMs = 1_000L, distinctPathThreshold = 3)
        assertFalse(detector.record("/docs/a.txt", 100L))
        assertFalse(detector.record("/docs/b.txt", 700L))
        assertFalse(detector.record("/docs/c.txt", 1_300L))
    }

    @Test
    fun enforcesAlertCooldown() {
        val detector = FileActivityBurstDetector(
            windowMs = 10_000L,
            distinctPathThreshold = 2,
            duplicateSuppressionMs = 0L,
            alertCooldownMs = 60_000L
        )
        assertFalse(detector.record("/docs/a.txt", 100L))
        assertTrue(detector.record("/docs/b.txt", 200L))
        assertFalse(detector.record("/docs/c.txt", 300L))
        assertFalse(detector.record("/docs/d.txt", 400L))
    }
}
