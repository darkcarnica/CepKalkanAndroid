rule Ceri_EICAR_Test_Signature
{
    meta:
        description = "Harmless EICAR test string used only to validate the local YARA-X pipeline"
        ceri_severity = "test"
        ceri_category = "scanner-validation"
    strings:
        $eicar = "EICAR-STANDARD-ANTIVIRUS-TEST-FILE" ascii
    condition:
        $eicar
}

rule Ceri_Android_SMS_Overlay_Accessibility_Combination
{
    meta:
        description = "Android package combines SMS capability, overlay access and accessibility service markers"
        author = "Çeri"
        ceri_severity = "review"
        ceri_category = "android-capability"
        note = "Capability correlation only; legitimate apps may expose these capabilities."
    strings:
        $sms_send = "android.permission.SEND_SMS" ascii wide
        $sms_read = "android.permission.READ_SMS" ascii wide
        $sms_receive = "android.permission.RECEIVE_SMS" ascii wide
        $overlay = "android.permission.SYSTEM_ALERT_WINDOW" ascii wide
        $accessibility = "android.permission.BIND_ACCESSIBILITY_SERVICE" ascii wide
    condition:
        (1 of ($sms_*)) and $overlay and $accessibility
}

rule Ceri_Android_Dynamic_Dex_Install_Combination
{
    meta:
        description = "Android package includes dynamic DEX loading and package installation request markers"
        author = "Çeri"
        ceri_severity = "review"
        ceri_category = "android-capability"
        note = "Dynamic code loading can be legitimate; this rule is a review signal only."
    strings:
        $dexclass = "dalvik/system/DexClassLoader" ascii wide
        $pathclass = "dalvik/system/PathClassLoader" ascii wide
        $memorydex = "dalvik/system/InMemoryDexClassLoader" ascii wide
        $load_dex = "DexFile.loadDex" ascii wide
        $install = "android.permission.REQUEST_INSTALL_PACKAGES" ascii wide
    condition:
        ($dexclass or $pathclass or $memorydex or $load_dex) and $install
}
