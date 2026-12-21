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
    fun skipsSamsungUpdateCenterAppsOnlyWhenBothPackagesHavePinnedSamsungSigner() {
        val samsungSigner =
            "34DF0E7A9F1CF1892E45C056B4973CD81CCF148A4050D11AEA4AC5A65F900A42"

        assertTrue(
            AppPackageOriginPolicy.isTrustedSamsungUpdate(
                targetPackageName = "com.samsung.android.voc",
                installerPackageName = "com.samsung.android.app.updatecenter",
                targetSignerSha256 = samsungSigner,
                installerSignerSha256 = samsungSigner
            )
        )
        assertTrue(
            AppPackageOriginPolicy.isTrustedSamsungUpdate(
                targetPackageName = "com.samsung.android.app.notes",
                installerPackageName = "com.samsung.android.app.updatecenter",
                targetSignerSha256 = "AA:BB, $samsungSigner",
                installerSignerSha256 = samsungSigner
            )
        )
    }

    @Test
    fun doesNotTrustSamsungUpdateCenterByNameOrPackageNamespaceAlone() {
        val samsungSigner =
            "34DF0E7A9F1CF1892E45C056B4973CD81CCF148A4050D11AEA4AC5A65F900A42"

        assertFalse(
            AppPackageOriginPolicy.isTrustedSamsungUpdate(
                "com.samsung.android.voc",
                "com.samsung.android.app.updatecenter",
                "00".repeat(32),
                samsungSigner
            )
        )
        assertFalse(
            AppPackageOriginPolicy.isTrustedSamsungUpdate(
                "com.example.fake",
                "com.samsung.android.app.updatecenter",
                samsungSigner,
                samsungSigner
            )
        )
        assertFalse(
            AppPackageOriginPolicy.isTrustedSamsungUpdate(
                "com.samsung.android.voc",
                "com.unknown.installer",
                samsungSigner,
                samsungSigner
            )
        )
        assertFalse(
            AppPackageOriginPolicy.isTrustedSamsungUpdate(
                "com.samsung.android.voc",
                "com.samsung.android.app.updatecenter",
                samsungSigner,
                null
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
