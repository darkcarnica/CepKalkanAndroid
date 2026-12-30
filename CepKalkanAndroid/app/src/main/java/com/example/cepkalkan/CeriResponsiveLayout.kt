package com.example.cepkalkan

/**
 * Shared width policy for the programmatic Çeri screens.
 *
 * Widths are expressed in dp so the same layout decisions work across
 * screen densities, rotation and resizable windows.
 */
internal object CeriResponsiveLayout {
    const val MAX_CONTENT_WIDTH_DP = 720

    fun contentWidthDp(
        screenWidthDp: Int,
        preferredSideInsetDp: Int = 14
    ): Int {
        val width = screenWidthDp.coerceAtLeast(1)
        val inset = preferredSideInsetDp.coerceAtLeast(0).coerceAtMost((width - 1) / 2)
        return (width - inset * 2).coerceAtLeast(1).coerceAtMost(MAX_CONTENT_WIDTH_DP)
    }

    fun horizontalInsetDp(screenWidthDp: Int): Int {
        val width = screenWidthDp.coerceAtLeast(1)
        return (width - contentWidthDp(width)) / 2
    }

    fun shortcutColumns(contentWidthDp: Int): Int =
        if (contentWidthDp < 480) 1 else 2

    fun reportStatColumns(contentWidthDp: Int): Int =
        if (contentWidthDp < 560) 2 else 3

    fun settingsActionColumns(contentWidthDp: Int): Int = when {
        contentWidthDp < 480 -> 2
        contentWidthDp < 720 -> 3
        else -> 4
    }

    fun protectionBadgeMaxWidthDp(contentWidthDp: Int): Int = when {
        contentWidthDp < 360 -> 88
        contentWidthDp < 480 -> 112
        else -> 144
    }
}
