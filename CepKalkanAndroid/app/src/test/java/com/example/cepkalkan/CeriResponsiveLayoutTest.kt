package com.example.cepkalkan

import org.junit.Assert.assertEquals
import org.junit.Test

class CeriResponsiveLayoutTest {
    @Test
    fun smallPhoneKeepsUsableSideMargins() {
        assertEquals(292, CeriResponsiveLayout.contentWidthDp(320))
        assertEquals(332, CeriResponsiveLayout.contentWidthDp(360))
    }

    @Test
    fun wideScreensCapContentAndCenterIt() {
        assertEquals(720, CeriResponsiveLayout.contentWidthDp(1024))
        assertEquals(152, CeriResponsiveLayout.horizontalInsetDp(1024))
    }

    @Test
    fun veryNarrowResizableWindowNeverExceedsAvailableWidth() {
        assertEquals(252, CeriResponsiveLayout.contentWidthDp(280))
        assertEquals(0, CeriResponsiveLayout.horizontalInsetDp(1))
    }

    @Test
    fun shortcutsSwitchBetweenSingleAndTwoColumns() {
        assertEquals(1, CeriResponsiveLayout.shortcutColumns(400))
        assertEquals(2, CeriResponsiveLayout.shortcutColumns(480))
    }

    @Test
    fun reportAndSettingsColumnsFollowAvailableWidth() {
        assertEquals(2, CeriResponsiveLayout.reportStatColumns(520))
        assertEquals(3, CeriResponsiveLayout.reportStatColumns(560))
        assertEquals(2, CeriResponsiveLayout.settingsActionColumns(400))
        assertEquals(3, CeriResponsiveLayout.settingsActionColumns(600))
        assertEquals(4, CeriResponsiveLayout.settingsActionColumns(720))
    }

    @Test
    fun protectionBadgesShrinkOnCompactScreens() {
        assertEquals(88, CeriResponsiveLayout.protectionBadgeMaxWidthDp(340))
        assertEquals(112, CeriResponsiveLayout.protectionBadgeMaxWidthDp(420))
        assertEquals(144, CeriResponsiveLayout.protectionBadgeMaxWidthDp(560))
    }
}
