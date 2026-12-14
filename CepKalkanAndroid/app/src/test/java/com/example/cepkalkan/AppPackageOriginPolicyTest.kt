package com.example.cepkalkan

import android.content.pm.ApplicationInfo
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class AppPackageOriginPolicyTest {
    @Test
    fun factoryInstalledAndSystemUpdatedPackagesAreExcluded() {
        assertTrue(AppPackageOriginPolicy.shouldSkipInstalledPackage(ApplicationInfo.FLAG_SYSTEM))
        assertTrue(AppPackageOriginPolicy.shouldSkipInstalledPackage(ApplicationInfo.FLAG_UPDATED_SYSTEM_APP))
    }

    @Test
    fun userInstalledPackagesRemainScannableRegardlessOfInstaller() {
        // Installer provenance is metadata, not evidence that a package is safe.
        assertFalse(AppPackageOriginPolicy.shouldSkipInstalledPackage(0))
        assertFalse(AppPackageOriginPolicy.shouldSkipInstalledPackage(ApplicationInfo.FLAG_DEBUGGABLE))
    }
}
