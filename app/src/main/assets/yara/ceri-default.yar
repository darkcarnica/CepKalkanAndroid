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


rule Ceri_Android_Credential_Overlay_Accessibility_Combination
{
    meta:
        description = "Android package combines overlay, accessibility and credential-capture related capabilities"
        author = "Çeri"
        ceri_severity = "review"
        ceri_category = "android-capability"
        note = "Capability correlation only; legitimate accessibility and password-manager apps may match."
    strings:
        $overlay = "android.permission.SYSTEM_ALERT_WINDOW" ascii wide
        $accessibility = "android.permission.BIND_ACCESSIBILITY_SERVICE" ascii wide
        $password = "android.permission.GET_ACCOUNTS" ascii wide
        $keylog = "onAccessibilityEvent" ascii wide
        $input = "android.view.inputmethod.InputMethod" ascii wide
    condition:
        $overlay and $accessibility and (1 of ($password, $keylog, $input))
}

rule Ceri_Android_Boot_Persistence_Sms_Combination
{
    meta:
        description = "Android package combines boot persistence with SMS capability"
        author = "Çeri"
        ceri_severity = "review"
        ceri_category = "android-capability"
        note = "Capability correlation only; messaging and device-management apps may match."
    strings:
        $boot = "android.permission.RECEIVE_BOOT_COMPLETED" ascii wide
        $sms_send = "android.permission.SEND_SMS" ascii wide
        $sms_read = "android.permission.READ_SMS" ascii wide
        $sms_receive = "android.permission.RECEIVE_SMS" ascii wide
        $service = "android.app.Service" ascii wide
    condition:
        $boot and (1 of ($sms_*)) and $service
}

rule Ceri_Android_Install_Accessibility_DynamicCode_Combination
{
    meta:
        description = "Android package combines app-install requests, accessibility and dynamic code loading"
        author = "Çeri"
        ceri_severity = "review"
        ceri_category = "android-capability"
        note = "Capability correlation only; plugin and enterprise apps may match."
    strings:
        $install = "android.permission.REQUEST_INSTALL_PACKAGES" ascii wide
        $accessibility = "android.permission.BIND_ACCESSIBILITY_SERVICE" ascii wide
        $dexclass = "dalvik/system/DexClassLoader" ascii wide
        $pathclass = "dalvik/system/PathClassLoader" ascii wide
        $memorydex = "dalvik/system/InMemoryDexClassLoader" ascii wide
    condition:
        $install and $accessibility and (1 of ($dexclass, $pathclass, $memorydex))
}

rule Ceri_Android_Native_Execution_SensitiveCapability_Combination
{
    meta:
        description = "Native or shell execution markers occur with sensitive Android capabilities"
        author = "Çeri"
        ceri_severity = "review"
        ceri_category = "android-capability"
        note = "Static strings can occur in legitimate utilities; manual review is required."
    strings:
        $runtime = "java/lang/Runtime;->exec" ascii wide
        $process = "java/lang/ProcessBuilder" ascii wide
        $sms = "android.permission.SEND_SMS" ascii wide
        $overlay = "android.permission.SYSTEM_ALERT_WINDOW" ascii wide
        $install = "android.permission.REQUEST_INSTALL_PACKAGES" ascii wide
    condition:
        (1 of ($runtime, $process)) and (1 of ($sms, $overlay, $install))
}
