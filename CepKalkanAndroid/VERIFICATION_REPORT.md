# Çeri 1.3.0 — Doğrulama ve dağıtım durumu

## CI ile doğrulananlar

- Android 17 SDK / API 37 hedefiyle Debug APK derlemesi başarılı.
- APK hizalama ve imza bütünlüğü denetimi başarılı.
- YARA-X JNI motoru emülatörde yükleniyor ve zararsız yerleşik test imzasını eşleştiriyor.
- Sentetik APK içindeki AndroidManifest taraması başarılı.
- Domain feed yenileme ve manuel alan adlarını koruma testleri başarılı.
- Önceki tamamlanmış CI referansı: GitHub Actions run #190 (08d906b1...); 4/4 enstrümantasyon testi geçti.

## Dağıtım imzası

- Google Play için Debug APK kullanılmaz; mağaza yüklemesi imzalı Android App Bundle (.aab) ile yapılır.
- Özel upload keystore takma adı: ceri-release.
- Beklenen upload sertifikası SHA-256:
  CEC78B956D65C7C8F309F33EBA1F7E0B61A62781727B3C69B75CC90CB8AEE191
- GitHub Actions, ANDROID_KEYSTORE_BASE64 ve ANDROID_KEYSTORE_PASSWORD Repository secrets değerlerini bekler.
- Secret değerleri bulunamaz veya sertifika eşleşmezse AAB üretimi yapılmaz; aynı depodan açılan güvenilir PR / release çalıştırması artık yeşil başarıyla kapanmaz.

## Son yapılan CI düzeltmeleri

- Test APK'sı Android'in Debug anahtarıyla; yalnızca Release AAB özel Çeri upload anahtarıyla imzalanır.
- AAB, jarsigner ve sertifika SHA-256 kontrolünden geçirilir.
- Aynı PR/branch için eşzamanlı Actions çalıştırmaları bir concurrency grubuyla sınırlandırılır.

## Google Play öncesi politika kontrolleri

Manifestte MANAGE_EXTERNAL_STORAGE ve QUERY_ALL_PACKAGES izinleri bulunur. Antivirüs uygulamaları bu izinler için izin verilen kullanım kategorileri arasında yer alabilir; ancak Play Console'da ilgili izin beyanlarının yapılması ve Google Play onayı gerekir. VPN ve özel foreground-service kullanımları da mağaza beyanlarında doğru açıklanmalıdır.

## Bekleyen doğrulama

Son yapılan Release imzalama/CI düzenlemeleri için yeni workflow çalıştırmasının tamamlanması ve imzalı .aab artifact'inin oluşması gerekir. Bu rapor AAB'nin üretildiğini veya Play Console tarafından kabul edildiğini iddia etmez.
