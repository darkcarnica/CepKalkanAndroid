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

rule Ceri_Android_NotificationListener_SMS_Combination
{
    meta:
        description = "Android package combines notification access with SMS-reading capability"
        author = "Çeri"
        ceri_severity = "review"
        ceri_category = "android-capability"
        note = "Notification access and SMS APIs can be legitimate; this is a review signal."
    strings:
        $notification = "android.permission.BIND_NOTIFICATION_LISTENER_SERVICE" ascii wide
        $sms_read = "android.permission.READ_SMS" ascii wide
        $sms_receive = "android.permission.RECEIVE_SMS" ascii wide
        $notification_text = "android.service.notification.NotificationListenerService" ascii wide
    condition:
        $notification and $notification_text and (1 of ($sms_*))
}

rule Ceri_Android_Accessibility_Clipboard_Overlay_Combination
{
    meta:
        description = "Android package combines accessibility events, clipboard access and overlay capability"
        author = "Çeri"
        ceri_severity = "review"
        ceri_category = "android-capability"
        note = "Assistive tools may legitimately use these APIs; manual review is required."
    strings:
        $accessibility = "android.permission.BIND_ACCESSIBILITY_SERVICE" ascii wide
        $event = "onAccessibilityEvent" ascii wide
        $clipboard = "android.content.ClipboardManager" ascii wide
        $overlay = "android.permission.SYSTEM_ALERT_WINDOW" ascii wide
    condition:
        $accessibility and $event and $clipboard and $overlay
}

rule Ceri_Android_Boot_DeviceAdmin_SMS_Combination
{
    meta:
        description = "Android package combines boot persistence, device administration and SMS capability"
        author = "Çeri"
        ceri_severity = "review"
        ceri_category = "android-capability"
        note = "Device-management and messaging tools can match; this is not a malware verdict."
    strings:
        $boot = "android.permission.RECEIVE_BOOT_COMPLETED" ascii wide
        $admin = "android.app.action.DEVICE_ADMIN_ENABLED" ascii wide
        $sms_send = "android.permission.SEND_SMS" ascii wide
        $sms_read = "android.permission.READ_SMS" ascii wide
    condition:
        $boot and $admin and (1 of ($sms_*))
}

rule Ceri_Android_DynamicCode_Network_Combination
{
    meta:
        description = "Android package combines dynamic DEX loading with network communication"
        author = "Çeri"
        ceri_severity = "review"
        ceri_category = "android-capability"
        note = "Plugin systems and modular apps can legitimately load code dynamically."
    strings:
        $dex = "dalvik/system/DexClassLoader" ascii wide
        $memory_dex = "dalvik/system/InMemoryDexClassLoader" ascii wide
        $network = "java/net/HttpURLConnection" ascii wide
        $socket = "java/net/Socket" ascii wide
        $internet = "android.permission.INTERNET" ascii wide
    condition:
        (1 of ($dex, $memory_dex)) and (1 of ($network, $socket)) and $internet
}

rule Ceri_Android_FileEncryption_Ransomware_Review
{
    meta:
        description = "Android package combines file-encryption APIs with broad shared-storage write capability"
        author = "Çeri"
        ceri_severity = "review"
        ceri_category = "file-encryption-risk"
        note = "Encryption is common in legitimate apps; static matching cannot prove ransomware behavior."
    strings:
        $cipher = "javax/crypto/Cipher" ascii wide
        $aes = "AES/GCM/NoPadding" ascii wide
        $chacha = "ChaCha20-Poly1305" ascii wide
        $storage = "android.permission.MANAGE_EXTERNAL_STORAGE" ascii wide
        $delete = "java/io/File;->delete" ascii wide
        $rename = "java/io/File;->renameTo" ascii wide
    condition:
        $cipher and (1 of ($aes, $chacha)) and $storage and (1 of ($delete, $rename))
}

rule Ceri_Android_NativeShell_SensitiveCapability_Combination
{
    meta:
        description = "Android package combines shell execution with a sensitive device capability"
        author = "Çeri"
        ceri_severity = "review"
        ceri_category = "android-capability"
        note = "Administrative and diagnostic apps may legitimately invoke processes."
    strings:
        $runtime = "java/lang/Runtime;->exec" ascii wide
        $process = "java/lang/ProcessBuilder" ascii wide
        $accessibility = "android.permission.BIND_ACCESSIBILITY_SERVICE" ascii wide
        $overlay = "android.permission.SYSTEM_ALERT_WINDOW" ascii wide
        $sms = "android.permission.SEND_SMS" ascii wide
    condition:
        (1 of ($runtime, $process)) and (1 of ($accessibility, $overlay, $sms))
}

rule Ceri_Android_HiddenLauncher_BootPersistence_Combination
{
    meta:
        description = "Android package combines launcher-component control with boot persistence"
        author = "Çeri"
        ceri_severity = "review"
        ceri_category = "persistence-risk"
        note = "Launchers and kiosk tools may manage component visibility legitimately."
    strings:
        $boot = "android.permission.RECEIVE_BOOT_COMPLETED" ascii wide
        $component = "setComponentEnabledSetting" ascii wide
        $launcher = "android.intent.category.LAUNCHER" ascii wide
        $main = "android.intent.action.MAIN" ascii wide
    condition:
        $boot and $component and $launcher and $main
}

rule Ceri_Android_WebViewCredential_Overlay_Combination
{
    meta:
        description = "Android package combines JavaScript-enabled WebView, overlay and accessibility capability"
        author = "Çeri"
        ceri_severity = "review"
        ceri_category = "credential-risk"
        note = "Hybrid apps and accessibility tools can match; inspect the actual WebView usage."
    strings:
        $webview = "android.webkit.WebView" ascii wide
        $javascript = "setJavaScriptEnabled" ascii wide
        $bridge = "addJavascriptInterface" ascii wide
        $overlay = "android.permission.SYSTEM_ALERT_WINDOW" ascii wide
        $accessibility = "android.permission.BIND_ACCESSIBILITY_SERVICE" ascii wide
    condition:
        $webview and (1 of ($javascript, $bridge)) and $overlay and $accessibility
}

rule Ceri_Android_Sideload_DynamicDex_Combination
{
    meta:
        description = "Android package combines app-install requests with dynamic DEX loading"
        author = "Çeri"
        ceri_severity = "review"
        ceri_category = "dropper-risk"
        note = "Enterprise deployment and plugin managers may legitimately install or load code."
    strings:
        $install = "android.permission.REQUEST_INSTALL_PACKAGES" ascii wide
        $installer = "android/content/pm/PackageInstaller" ascii wide
        $dex = "dalvik/system/DexClassLoader" ascii wide
        $memory_dex = "dalvik/system/InMemoryDexClassLoader" ascii wide
    condition:
        (1 of ($install, $installer)) and (1 of ($dex, $memory_dex))
}

rule Ceri_Android_Contacts_SMS_Network_Combination
{
    meta:
        description = "Android package combines contacts and SMS access with network communication"
        author = "Çeri"
        ceri_severity = "review"
        ceri_category = "data-exfiltration-risk"
        note = "Communication and backup apps may legitimately use these capabilities."
    strings:
        $contacts = "android.permission.READ_CONTACTS" ascii wide
        $sms = "android.permission.READ_SMS" ascii wide
        $internet = "android.permission.INTERNET" ascii wide
        $http = "java/net/HttpURLConnection" ascii wide
        $socket = "java/net/Socket" ascii wide
    condition:
        $contacts and $sms and $internet and (1 of ($http, $socket))
}

