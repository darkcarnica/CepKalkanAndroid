package com.example.cepkalkan

import android.app.KeyguardManager
import android.content.Context
import android.graphics.Color
import android.graphics.PixelFormat
import android.graphics.drawable.GradientDrawable
import android.os.Build
import android.os.Handler
import android.os.Looper
import android.os.PowerManager
import android.provider.Settings
import android.view.Gravity
import android.view.WindowManager
import android.widget.Button
import android.widget.LinearLayout
import android.widget.TextView

internal object ThreatAlertOverlayPolicy {
    fun shouldShow(
        userEnabled: Boolean,
        systemPermissionGranted: Boolean,
        screenInteractive: Boolean,
        deviceLocked: Boolean,
        confirmedThreat: Boolean
    ): Boolean = userEnabled && systemPermissionGranted && screenInteractive && !deviceLocked && confirmedThreat
}

/**
 * Optional, user-enabled overlay for exact known-threat hash matches only.
 * Review-level YARA and permission findings never reach this surface.
 */
object ThreatAlertOverlay {
    private const val PREFS = "ceri_threat_overlay"
    private const val KEY_ENABLED = "enabled"
    private const val AUTO_DISMISS_MS = 15_000L
    private val mainHandler = Handler(Looper.getMainLooper())
    @Volatile private var currentView: android.view.View? = null
    private var dismissTask: Runnable? = null

    fun isEnabled(context: Context): Boolean =
        context.getSharedPreferences(PREFS, Context.MODE_PRIVATE).getBoolean(KEY_ENABLED, false)

    fun setEnabled(context: Context, enabled: Boolean) {
        context.getSharedPreferences(PREFS, Context.MODE_PRIVATE).edit().putBoolean(KEY_ENABLED, enabled).apply()
        if (!enabled) dismiss(context)
    }

    fun showConfirmedThreat(context: Context, title: String, message: String) {
        val appContext = context.applicationContext
        val permission = Build.VERSION.SDK_INT < 23 || Settings.canDrawOverlays(appContext)
        val power = appContext.getSystemService(Context.POWER_SERVICE) as PowerManager
        val keyguard = appContext.getSystemService(Context.KEYGUARD_SERVICE) as KeyguardManager
        if (!ThreatAlertOverlayPolicy.shouldShow(
                userEnabled = isEnabled(appContext),
                systemPermissionGranted = permission,
                screenInteractive = power.isInteractive,
                deviceLocked = keyguard.isKeyguardLocked,
                confirmedThreat = true
            )
        ) return

        mainHandler.post {
            if (!isEnabled(appContext) || (Build.VERSION.SDK_INT >= 23 && !Settings.canDrawOverlays(appContext))) return@post
            val manager = appContext.getSystemService(Context.WINDOW_SERVICE) as WindowManager
            dismissTask?.let { mainHandler.removeCallbacks(it) }
            dismissTask = null
            currentView?.let { old -> runCatching { manager.removeView(old) } }
            val density = appContext.resources.displayMetrics.density
            fun dp(value: Int) = (value * density).toInt()

            val panel = LinearLayout(appContext).apply {
                orientation = LinearLayout.VERTICAL
                setPadding(dp(18), dp(14), dp(18), dp(12))
                background = GradientDrawable().apply {
                    setColor(Color.rgb(28, 30, 38))
                    cornerRadius = dp(18).toFloat()
                    setStroke(dp(2), Color.rgb(211, 66, 66))
                }
                elevation = dp(12).toFloat()
            }
            panel.addView(TextView(appContext).apply {
                text = title
                textSize = 16f
                setTextColor(Color.rgb(255, 226, 226))
                typeface = android.graphics.Typeface.DEFAULT_BOLD
            })
            panel.addView(TextView(appContext).apply {
                text = message
                textSize = 13f
                setTextColor(Color.WHITE)
                setPadding(0, dp(8), 0, dp(8))
            })
            panel.addView(Button(appContext).apply {
                text = "Kapat"
                setOnClickListener { dismiss(appContext) }
            })

            val overlayType = if (Build.VERSION.SDK_INT >= 26) {
                WindowManager.LayoutParams.TYPE_APPLICATION_OVERLAY
            } else {
                @Suppress("DEPRECATION")
                WindowManager.LayoutParams.TYPE_PHONE
            }
            val params = WindowManager.LayoutParams(
                (appContext.resources.displayMetrics.widthPixels - dp(28)).coerceAtLeast(dp(240)),
                WindowManager.LayoutParams.WRAP_CONTENT,
                overlayType,
                WindowManager.LayoutParams.FLAG_NOT_FOCUSABLE or
                    WindowManager.LayoutParams.FLAG_NOT_TOUCH_MODAL or
                    WindowManager.LayoutParams.FLAG_LAYOUT_IN_SCREEN,
                PixelFormat.TRANSLUCENT
            ).apply {
                gravity = Gravity.TOP or Gravity.CENTER_HORIZONTAL
                y = dp(24)
            }
            runCatching {
                manager.addView(panel, params)
                currentView = panel
                val timeout = Runnable { dismiss(appContext) }
                dismissTask = timeout
                mainHandler.postDelayed(timeout, AUTO_DISMISS_MS)
            }.onFailure {
                currentView = null
            }
        }
    }

    private fun dismiss(context: Context) {
        mainHandler.post {
            dismissTask?.let { mainHandler.removeCallbacks(it) }
            dismissTask = null
            val view = currentView ?: return@post
            currentView = null
            val manager = context.applicationContext.getSystemService(Context.WINDOW_SERVICE) as WindowManager
            runCatching { manager.removeView(view) }
        }
    }
}