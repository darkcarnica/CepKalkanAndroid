package com.example.cepkalkan

import org.junit.Assert.assertEquals
import org.junit.Test

class InstalledApkScanPolicyTest {
    @Test
    fun quickScanChecksFactorySystemApkHashesWithoutPermissionAnalysis() {
        assertEquals(
            InstalledApkScanAction.HASH_AND_YARA,
            InstalledApkScanPolicy.action(
                DeviceScanMode.QUICK,
                preinstalledSystemApp = true,
                trustedStoreInstaller = false,
                verifiedSamsungUpdate = false
            )
        )
    }

    @Test
    fun deepScanChecksFactorySystemApksWithoutPermissionBasedVerdicts() {
        assertEquals(
            InstalledApkScanAction.HASH_AND_YARA,
            InstalledApkScanPolicy.action(
                DeviceScanMode.DEEP,
                preinstalledSystemApp = true,
                trustedStoreInstaller = false,
                verifiedSamsungUpdate = false
            )
        )
    }

    @Test
    fun quickScanChecksTrustedStoreApkHashesWithoutPermissionAnalysis() {
        assertEquals(
            InstalledApkScanAction.HASH_AND_YARA,
            InstalledApkScanPolicy.action(
                DeviceScanMode.QUICK,
                preinstalledSystemApp = false,
                trustedStoreInstaller = true,
                verifiedSamsungUpdate = false
            )
        )
    }

    @Test
    fun deepScanInspectsStoreAppsInsteadOfTrustingTheInstallerAsACleanVerdict() {
        assertEquals(
            InstalledApkScanAction.FULL_ANALYSIS,
            InstalledApkScanPolicy.action(
                DeviceScanMode.DEEP,
                preinstalledSystemApp = false,
                trustedStoreInstaller = true,
                verifiedSamsungUpdate = false
            )
        )
    }

    @Test
    fun verifiedSamsungUpdatedAppsKeepHashAndYaraChecksButSkipPermissionOnlyVerdicts() {
        assertEquals(
            InstalledApkScanAction.HASH_AND_YARA,
            InstalledApkScanPolicy.action(
                DeviceScanMode.DEEP,
                preinstalledSystemApp = false,
                trustedStoreInstaller = false,
                verifiedSamsungUpdate = true
            )
        )
        assertEquals(
            InstalledApkScanAction.HASH_AND_YARA,
            InstalledApkScanPolicy.action(
                DeviceScanMode.QUICK,
                preinstalledSystemApp = false,
                trustedStoreInstaller = false,
                verifiedSamsungUpdate = true
            )
        )
    }

    @Test
    fun onlyBaseApkReceivesPackageCapabilityAnalysis() {
        assertEquals(
            true,
            InstalledApkScanPolicy.shouldAnalyzeCapabilities(
                isBaseApk = true,
                action = InstalledApkScanAction.FULL_ANALYSIS
            )
        )
        assertEquals(
            false,
            InstalledApkScanPolicy.shouldAnalyzeCapabilities(
                isBaseApk = false,
                action = InstalledApkScanAction.FULL_ANALYSIS
            )
        )
        assertEquals(
            false,
            InstalledApkScanPolicy.shouldAnalyzeCapabilities(
                isBaseApk = true,
                action = InstalledApkScanAction.HASH_AND_YARA
            )
        )
    }

    @Test
    fun unknownOrSideloadedAppsReceiveFullAnalysisInBothModes() {
        listOf(DeviceScanMode.QUICK, DeviceScanMode.DEEP).forEach { mode ->
            assertEquals(
                InstalledApkScanAction.FULL_ANALYSIS,
                InstalledApkScanPolicy.action(
                    mode,
                    preinstalledSystemApp = false,
                    trustedStoreInstaller = false,
                    verifiedSamsungUpdate = false
                )
            )
        }
    }
}
