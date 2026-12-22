# Çeri 1.4.4 — Google Play gönderim hazırlığı

Bu belge, Play Console beyanları ve inceleme kanıtları için teknik envanterdir. İzinlerin uygunluğu ve yayımlama kararı Google Play incelemesine aittir; başarılı CI veya imzalı AAB, mağaza onayı anlamına gelmez.

## Sürüm ve imza

- Sürüm adayı: **1.4.4** (versionCode **32**); henüz yayımlanmış değildir.
- Paket kimliği: `com.example.cepkalkan`.
- AAB, CI tarafından mevcut Çeri Play yükleme anahtarıyla imzalanır.
- GitHub Release, Google Play Console'a otomatik yükleme yapmaz. GitHub Release yayımlama ayrıca elle başlatılır; Android 8/API 26 ve Android 17/API 37 testlerinin başarılı olmasını, imza doğrulamasını ve Issue #18 ile Issue #20'nin kabul koşulları tamamlanarak kapanmış olmasını gerektirir.

## Kısıtlı izin beyanları

### `MANAGE_EXTERNAL_STORAGE` — Tüm dosyalara erişim

**Uygulamadaki amaç:** Çeri'nin temel cihaz güvenliği özelliği olan derin taramada, Android'in izin verdiği ortak depolama dosyalarını taramak. Kullanıcı ayrıca desteklenen ortak klasörlerde isteğe bağlı dosya izlemeyi etkinleştirebilir.

**İnceleme sırasında gösterilecek akış:** Akıllı tarama veya dosya izleme seçilir; Çeri, tüm dosyalara erişimin neden gerektiğini açıklayan ekranı gösterir; kullanıcı isterse Android'in Çeri'ye özel erişim ayarını açar. Uygulama Android'in koruduğu `Android/data`, `Android/obb` ve diğer uygulamaların özel verilerine eriştiğini iddia etmez.

**Beyan notu:** Play formunda, dosya seçici/Storage Access Framework veya MediaStore'un otomatik/derin tarama kapsamını neden karşılamadığını somut olarak açıklayın. Yalnızca tek dosya seçilen işlemler için daha dar sistem dosya seçicisi kullanılmalıdır. Bu izin yalnızca Çeri'nin cihaz tarama ve antivirüs işlevi için gerekliyse korunmalıdır.

### `QUERY_ALL_PACKAGES` — Yüklü uygulama görünürlüğü

**Uygulamadaki amaç:** Kullanıcının başlattığı akıllı tarama ve uygulama denetiminde görünür yüklü paketleri; hassas izinler, paket ayarları, dışa açık bileşenler ve imza bilgileri bakımından cihaz üzerinde incelemek.

**Kullanıcı açıklaması:** Akıllı tarama / uygulama denetimi başlamadan önce uygulama envanterinin hangi alanlarının incelendiğini ve cihaz dışına gönderilmediğini açıklayan onay ekranı gösterilir.

**Beyan notu:** Play formunda antivirüs/cihaz güvenliği ana işleviyle ilişkiyi ve hedeflenmiş `<queries>` bildirimlerinin neden yeterli olmadığını açıklayın. Uygulama listesi reklam, analitik veya başka amaçlarla kullanılmamalıdır.

### `VpnService` — Yerel DNS koruması

**Uygulamadaki amaç:** Kullanıcının elle içe aktardığı alan adı listesine göre isteğe bağlı DNS filtresi sağlamak.

**Gerçek ağ kapsamı:**
- Hizmet, yalnızca sanal DNS adresine yönlendirilen IPv4 UDP DNS sorgularını işler; tüm cihaz trafiğini veya web sayfası içeriğini tünellemez.
- Alan adı, cihazdaki içe aktarılmış engel listesiyle karşılaştırılır.
- Engellenmeyen sorgular, Cloudflare'ın `1.1.1.1:853` hizmetine `one.one.one.one` sunucu adı doğrulamasıyla şifreli DNS-over-TLS olarak gönderilir.
- Cloudflare DNS çözümleyicisi sorgulanan alan adlarını ve bağlantının kaynak IP adresini görebilir.
- IPv6 DNS ve uygulamaların kendi DNS-over-HTTPS trafiği bu filtrenin kapsamı dışındadır.
- VPN ekranından önce Çeri'nin kendi ağ gizliliği açıklaması gösterilir; ardından Android'in sistem VPN izni istenir. Kullanıcı reddederse hizmet başlamaz.

**Mağaza açıklaması ve beyan:** Yerel DNS filtrelemenin isteğe bağlı olduğu, genel amaçlı VPN olmadığı, hangi DNS verilerinin hangi sağlayıcıya şifreli gönderildiği ve sınırları açıkça yazılmalıdır. `VpnService` kullanımı mağaza listelemesinde de belgelenmelidir.

## Foreground service (FGS) beyan envanteri

Manifestte Android 14+ için FGS türleri beyan edilmektedir. Play Console'da uygulamanın gerçekten kullandığı her tür için ayrı işlev açıklaması, erteleme/kesilme etkisi ve video kanıtı hazırlanmalıdır.

| Servis / tür | Çeri'deki kullanım | İncelemede gösterilecek kanıt |
|---|---|---|
| `.DownloadProtectionService` — `specialUse` | Kullanıcının açtığı ortak klasör izleme; yeni/değişen desteklenen dosya adayları cihazda incelenir; görünür bildirim verir. | Dosya izleme kutusu, gizlilik/onay ekranı, Android bildirimi, dosya bulgusu bildirimi ve kullanıcının özelliği kapatması. |
| `.LocalDnsFilterVpnService` — `specialUse` | Kullanıcının başlattığı yerel DNS filtresi; VPN izniyle çalışır ve görünür bildirim gösterir. | DNS gizlilik açıklaması, Android VPN izni, hizmetin etkin olduğunu gösteren bildirim, test alan adının engellenmesi/çözülmesi ve hizmeti kapatma. |
| `androidx.work.impl.foreground.SystemForegroundService` — `dataSync` | WorkManager tarafından foreground yürütmeye taşınan işler. | Hangi Worker'ın bu hizmeti kullandığı kaynak koddan doğrulanmalı; sadece gerçekten gereken görevler için beyan edilmeli. Çalışan görevin bildirimi ve durdurma/sonlanma davranışı gösterilmeli. |

FGS beyanında hizmetin kullanıcı tarafından başlatıldığını, kullanıcıya görünür kaldığını, uygulama içinden durdurulabildiğini ve yalnızca gerekli süre çalıştığını kanıtlayın. `specialUse` türü otomatik kabul değildir; Google Play her kullanım gerekçesini inceler.

## Veri güvenliği formu için mevcut teknik veri akışları

- Yerel dosya taraması, SHA-256 karşılaştırması ve yerel YARA-X incelemesi cihazda yapılır. Bu yerel taramalar dosya içeriğini veya dosya listesini sunucuya yüklemez.
- Yüklü uygulama denetiminin uygulama envanteri cihazda değerlendirilir; mevcut açıklama ekranı bunun sunucuya gönderilmediğini bildirir.
- DNS koruması açıkken DNS sorguları Cloudflare'a DNS-over-TLS üzerinden iletilir. Alan adları ve bağlantı kaynak IP'si DNS sağlayıcısı tarafından görülebilir.
- Kullanıcı isteğe bağlı URL itibar kontrolünü onaylarsa tam URL, yapılandırılmış itibar hizmetine gönderilebilir.
- Kullanıcı isteğe bağlı Bilge bulut bilgi tabanını kullanırsa arama sorgusu yapılandırılmış Çeri RAG API'sine gönderilir; bu hizmet kaynak parçalarını getirir, sohbet veya zararlı yazılım kararı üretmez.
- Tehdit listesi yenileme özelliği internetten hash/alan adı listesi indirir.

Play Console Veri güvenliği yanıtları, son AAB'deki tüm ağ istekleri, SDK'lar, URL itibar sağlayıcısı ve yapılandırılan Bilge sunucusu yeniden kontrol edilerek doldurulmalıdır. Bu liste, uygulamanın tüm olası ağ trafiğinin yerine geçen otomatik bir tarama değildir.

## İsteğe bağlı Google Play Internal testing taslak yüklemesi

Android derleme/test adımlarından geçen AAB'yi Play Console'a otomatik olarak göndermek için ayrı bir hizmet hesabı anahtarı gerekir. Bu anahtar, APK/AAB imzalayan JKS dosyasından farklıdır ve uygulama paketine eklenmez.

### Bir kere yapılacak hesap kurulumu

1. Google Cloud Console'da bir proje seçin veya oluşturun.
2. Google Play Android Developer API hizmetini etkinleştirin.
3. Bir hizmet hesabı oluşturup JSON özel anahtarını indirin.
4. Google Play Console'da Users and permissions bölümüne hizmet hesabının e-posta adresini ekleyin.
5. Yalnızca Çeri uygulamasına erişim verin ve Release apps to testing tracks iznini etkinleştirin. Bu izin test kanallarına taslak yükleme ve test sürümü yönetimi içindir; üretime yayınlama izni vermez.
6. İndirilen JSON dosyasının tamamını GitHub deposunda Settings → Secrets and variables → Actions → New repository secret bölümüne GOOGLE_PLAY_SERVICE_ACCOUNT_JSON adıyla ekleyin. JSON anahtarını sohbetlere, kaynak koda, GitHub değişkenlerine veya uygulama dosyalarına koymayın.

### Taslak yüklemeyi başlatma

1. GitHub deposunda Actions → Çeri Android Test and Google Play Bundle → Run workflow yolunu açın.
2. Branch olarak main seçin.
3. Upload the verified AAB to the Play Internal testing track as a draft seçeneğini yalnızca yüklemeyi özellikle istediğinizde etkinleştirin.
4. İş akışı birim testlerini, imza kontrollerini ve Android 8/17 emülatör testlerini geçtikten sonra AAB'yi internal kanalına draft statüsünde gönderir.
5. Google Play Console'da Çeri uygulamasının Internal testing sürümünü açıp taslak AAB'yi ve sürüm notlarını inceleyin. Play Console'da ayrıca onaylamadan/ilerletmeden test kullanıcılara dağıtılmaz.

Bu otomasyon varsayılan olarak kapalıdır. Normal PR ve main push derlemeleri Play Console'a dosya göndermez. Internal testing taslak yüklemesi ve GitHub Release yayımlaması ayrı manuel seçeneklerdir. GitHub Release ayrıca Issue #18 ve Issue #20 kapanmadan çalışmaz. İmzalama için kullanılan ANDROID_KEYSTORE_BASE64 ve ilgili parolalar bu hizmet hesabı yerine geçmez.

Not: Google Play'de bu paket henüz uygulama olarak oluşturulmadıysa veya Developer API ilk kez paketi tanımıyorsa, otomasyon "Package not found" hatası verebilir. Böyle bir durumda ilk AAB'yi Play Console'daki uygulama kaydına bir kez elle taslak olarak yükleyip uygulama kaydını oluşturun; sonraki iç test taslakları otomatik gönderilebilir.

## İnceleme videosu kontrol listesi

1. Uygulamayı gerçek Android cihazda açın.
2. Dosya izleme özelliğini başlatırken tam gizlilik açıklamasını gösterin; onay ve vazgeçme yollarını kaydedin.
3. İzleme açıkken sürekli bildirim ve örnek inceleme uyarısını gösterin; ardından hizmeti uygulama içinden durdurun.
4. DNS korumasında tam ağ gizliliği açıklamasını gösterin; kabul etmeme yolunu ve yeniden açma yolunu da kaydedin.
5. Kabulden sonra Android VPN izin ekranını, etkin hizmet bildirimini, DNS engelleme/çözümleme örneğini ve kapatma işlemini gösterin.
6. `MANAGE_EXTERNAL_STORAGE` ve `QUERY_ALL_PACKAGES` beyanları için ilgili işlevleri ve açıklama/onay akışlarını videoda gösterin.
7. Videolarda hassas dosya, gerçek kişi verisi, API anahtarı veya özel URL kullanmayın.

VPN beyanı için Google'ın istediği video 90 saniyeyi aşmamalıdır. FGS ve diğer izin beyanlarının video gereksinimleri ilgili Play Console formunda ayrı ayrı kontrol edilmelidir.

## Resmî Google Play kaynakları

- [All files access / MANAGE_EXTERNAL_STORAGE](https://support.google.com/googleplay/android-developer/answer/10467955)
- [QUERY_ALL_PACKAGES](https://support.google.com/googleplay/android-developer/answer/10158779)
- [VpnService policy and video guidance](https://support.google.com/googleplay/android-developer/answer/12564964)
- [Foreground service requirements](https://support.google.com/googleplay/android-developer/answer/16559646)
- [Foreground service declaration guide](https://support.google.com/googleplay/android-developer/answer/13392821)
- [Prominent disclosure and consent best practices](https://support.google.com/googleplay/android-developer/answer/11150561)

**Durum:** Kod ve beyan hazırlığı yapılmıştır. Play Console form gönderimi, video yükleme, uygulama incelemesi ve mağazada yayımlama henüz yapılmamıştır.
