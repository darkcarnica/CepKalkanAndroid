package com.example.cepkalkan

import android.content.pm.ApplicationInfo
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class AppPackageOriginPolicyTest {
    @Test
    fun factoryInstalledPackagesAreExcluded() {
        assertTrue(AppPackageOriginPolicy.shouldSkipInstalledPackage(ApplicationInfo.FLAG_SYSTEM, null))
        assertTrue(AppPackageOriginPolicy.shouldSkipInstalledPackage(ApplicationInfo.FLAG_UPDATED_SYSTEM_APP, null))
    }

    @Test
    fun playStoreAndSamsungStoreInstallsAreExcluded() {
        assertTrue(AppPackageOriginPolicy.shouldSkipInstalledPackage(0, "com.android.vending"))
        assertTrue(AppPackageOriginPolicy.shouldSkipInstalledPackage(0, "com.sec.android.app.samsungapps"))
        assertTrue(AppPackageOriginPolicy.shouldSkipInstalledPackage(0, null, "com.android.vending"))
    }

    @Test
    fun otherUserInstalledPackagesRemainScannable() {
        assertFalse(AppPackageOriginPolicy.shouldSkipInstalledPackage(0, "com.android.packageinstaller"))
        assertFalse(AppPackageOriginPolicy.shouldSkipInstalledPackage(0, null))
        assertFalse(AppPackageOriginPolicy.shouldSkipInstalledPackage(ApplicationInfo.FLAG_DEBUGGABLE, null))
    }
}
