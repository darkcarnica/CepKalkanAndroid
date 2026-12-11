# CepKalkan Android

Kaynak proje sürümü: **0.2.1**

Bu depo şu anda proje tanıtımını ve kurulum notlarını içerir. Kaynak arşivi henüz depoya yüklenmemiştir.

## Kaynak arşivini ekleme
`CepKalkanAndroid_0.2.1_Source.zip` dosyasını GitHub deposunun ana sayfasından **Add file → Upload files** ile yükleyip commit edin. Ardından ZIP'i indirip çıkararak içindeki `CepKalkanAndroid` klasörünü Android Studio ile açabilirsiniz.

## Gereksinimler
- JDK 17 veya üzeri
- Android SDK Platform 35
- Android Gradle Plugin 8.6.1
- Kotlin Android plugin 2.0.20

## Doğrulama durumu
Bu teslim hazır APK değildir. 0.2.1 doğrulama raporunda AndroidManifest XML kontrolü ve Kotlin/JVM mantık testlerinin geçtiği; gerçek APK derlemesi ile emülatör/fiziksel cihaz testinin henüz yapılmadığı belirtilmiştir.

## Uygulamanın sınırları
CepKalkan profesyonel antivirüs veya gerçek zamanlı sistem koruması değildir. Yalnızca kullanıcının Android dosya seçicisiyle erişim verdiği klasörleri tarayabilir. YARA/libyara motoru bu sürümde bulunmaz.
