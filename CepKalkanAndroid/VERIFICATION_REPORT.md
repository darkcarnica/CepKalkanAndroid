# CepKalkan 0.2.1 — Doğrulama raporu

## Tamamlanan kontroller

- `AndroidManifest.xml` XML ayrıştırıcısından hatasız geçti.
- `FileSafety.kt`, Kotlin/JVM derleyicisi ile Android API'leri için test yer tutucuları kullanılarak derlendi.
- Test: iç içe klasörlerde dosya tarama.
- Test: bilinen SHA-256 değeriyle eşleşme bulma.
- Test: toplam belge/klasör öğesi sınırının uygulanması.
- Test: SHA-256 liste dosyasını içe aktarma ve tekrar eden kayıtları tekilleştirme.
- Test: geçersiz yeni listeyi reddetme ve mevcut geçerli listenin korunması.
- Tüm yukarıdaki mantık testleri geçti.

## Yapılmayan doğrulamalar

- Android Gradle Plugin ile gerçek APK derlemesi.
- Emülatör veya fiziksel Android cihazda kurulum/çalışma testi.
- APK Signature Scheme v1/v2/v3/v4 için bağımsız doğrulama.
- YARA/libyara motoru entegrasyonu.

## Derleme engeli

Derleme ortamında Android SDK ve Gradle bulunmuyor. Gradle dağıtımı ve Android SDK paketlerini indirmek için dış ağ/DNS erişimi de kullanılamıyor. Bu sebeple bu teslim bir kaynak proje arşividir; APK değildir.
