package com.example.cepkalkan

import android.content.pm.ApplicationInfo
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class AppPackageOriginPolicyTest {
    @Test
    fun skipsFactoryInstalledAndUpdatedSystemApps() {
        assertTrue(AppPackageOriginPolicy.shouldSkipInstalledPackage(ApplicationInfo.FLAG_SYSTEM))
        assertTrue(
            AppPackageOriginPolicy.shouldSkipInstalledPackage(
                ApplicationInfo.FLAG_UPDATED_SYSTEM_APP
            )
        )
    }

    @Test
    fun skipsGooglePlayAndSamsungStoreInstalls() {
        assertTrue(
            AppPackageOriginPolicy.shouldSkipInstalledPackage(
                0, installingPackageName = "com.android.vending"
            )
        )
        assertTrue(
            AppPackageOriginPolicy.shouldSkipInstalledPackage(
                0, installingPackageName = "com.sec.android.app.samsungapps"
            )
        )
        assertFalse(
            AppPackageOriginPolicy.shouldSkipInstalledPackage(
                0, installingPackageName = "com.android.packageinstaller"
            )
        )
    }

    @Test
    fun doesNotSkipSideloadedOrUnknownInstallerApps() {
        assertFalse(AppPackageOriginPolicy.shouldSkipInstalledPackage(0))
        assertFalse(
            AppPackageOriginPolicy.shouldSkipInstalledPackage(
                0, installingPackageName = "com.android.packageinstaller"
            )
        )
        assertFalse(
            AppPackageOriginPolicy.shouldSkipInstalledPackage(
                0, installingPackageName = "com.unknown.installer"
            )
        )
    }
}
