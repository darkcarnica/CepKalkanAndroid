package com.example.cepkalkan

import android.content.pm.ApplicationInfo
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class AppPackageOriginPolicyTest {
    @Test
    fun factoryInstalledPackagesAreClassifiedAsSystemManaged() {
        assertTrue(AppPackageOriginPolicy.isPreinstalledSystemApp(ApplicationInfo.FLAG_SYSTEM))
        assertTrue(AppPackageOriginPolicy.isPreinstalledSystemApp(ApplicationInfo.FLAG_UPDATED_SYSTEM_APP))
        assertTrue(
            AppPackageOriginPolicy.isPreinstalledSystemApp(
                ApplicationInfo.FLAG_SYSTEM or ApplicationInfo.FLAG_UPDATED_SYSTEM_APP
            )
        )
    }

    @Test
    fun ordinaryDownloadedPackagesAreNotSystemManaged() {
        assertFalse(AppPackageOriginPolicy.isPreinstalledSystemApp(0))
        assertFalse(AppPackageOriginPolicy.isPreinstalledSystemApp(ApplicationInfo.FLAG_DEBUGGABLE))
    }
}
