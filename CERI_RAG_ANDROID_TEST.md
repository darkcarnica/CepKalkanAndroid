# Çeri Bilge Cloud API – Android bağlantısı

Bu sürüm, Çeri'nin Bilgi Tabanı ekranını Hugging Face üzerinde çalışan Bilge retrieval API'sine bağlar.

## Uç noktalar

- Base URL: https://darkcarnica-cepkalkanceri.hf.space
- Health: GET /health
- Search: POST /search
- Search kimlik doğrulaması: X-Ceri-Api-Key HTTP başlığı.
- Gövde: JSON { "query": "...", "top_k": 3 }

## API anahtarı biçimi ve eşitleme

- İstemci anahtarı 20-512 karakterlik URL-safe ASCII metni olmalıdır: yalnızca harf, rakam, kısa çizgi (-) ve alt çizgi (_).
- Hugging Face Space Secret `CERI_API_KEY` ile GitHub Repository Secret `CERI_CLOUD_TEST_API_KEY` aynı değeri taşımalıdır.
- Anahtarı PowerShell'de oluştururken Base64URL biçimine dönüştürün; baştaki/sondaki boşlukları veya komut satırı metnini değere kopyalamayın.
- Türkçe karakter veya görünmeyen boşluk içeren değerler HTTP başlığında gönderilemez; uygulama bunları kaydetmeyi reddeder.

## Android güvenliği

- API URL'si HTTPS kullanır; release manifestindeki usesCleartextTraffic=false korunur.
- API anahtarı kaynak koda, BuildConfig, kaynak dosyalarına veya APK varlıklarına eklenmez.
- Kullanıcı anahtarı uygulamadaki "Bulut API Anahtarını Ayarla" düğmesinden bir kez girer.
- Anahtar, AES-GCM ile şifrelenir; AES anahtarı Android Keystore içinde tutulur.
- Uygulama yedeği kapalıdır; API anahtarı yedek dosyalarına aktarılmaz.
- Anahtar uygulama günlüklerine veya istek gövdesine yazılmaz; yalnızca X-Ceri-Api-Key başlığında gönderilir.
- Kullanıcı anahtarı uygulama ekranından silebilir veya değiştirebilir.

## Kurulum ve ilk kullanım

1. Android uygulamasını yükleyin.
2. Çeri > Gelişmiş araçlar > Bilgi tabanı araması ekranını açın.
3. "Bulut API Anahtarını Ayarla" düğmesine basın.
4. Windows bilgisayarındaki %USERPROFILE%\CeriRAG\hf_space_client_key.txt dosyasındaki anahtar değerini girin. Bu dosya HF_TOKEN / Hugging Face Read tokenı değildir.
5. "Bulut Durumunu Kontrol Et" ile /health yanıtını doğrulayın.
6. Bir güvenlik sorusu gönderin. İlk arama bulut modelini soğuk başlatabilir; bu nedenle arama zaman aşımı 10 dakikadır.

USB, adb reverse, yerel 127.0.0.1:8765 sunucusu veya kullanıcının bilgisayarında çalışan Python API'si gerekmez.

## API anahtarı ve dağıtım sınırı

Bu kurulum, mevcut Space'te oluşturulmuş tek bir istemci API anahtarını bu kullanıcının test cihazına güvenli yerel depolamayla tanımlar. Android Keystore, anahtarın cihazdaki dinlenme hâlindeki kopyasını şifreler; uygulama çalışırken anahtarın kullanımını tamamen gizlemez. Root edilmiş/ele geçirilmiş cihazlarda veya çalışma zamanı enstrümantasyonuyla anahtar elde edilebilir.

Bu nedenle aynı CERI_API_KEY değerini herkese açık Google Play APK'sına gömmeyin veya tüm kullanıcılara dağıtmayın. Genel dağıtım öncesinde kullanıcı başına kimlik doğrulama, kısa ömürlü erişim belirteçleri, kota/sınırlandırma ve anahtar iptal/yenileme mekanizması olan bir arka uç eklenmelidir.

## Sunucu davranışı

- Bilge modeli ilk POST /search isteğinde CPU üzerinde yüklenir.
- GET /health model yükleme durumunu gösterir; health çağrısı modeli başlatmaz.
- API yalnızca bilgi parçalarını bulur ve sıralar. Sohbet metni üretmez, dosya silmez ve tek başına zararlı yazılım hükmü vermez.
- Benzerlik puanı bir zararlılık olasılığı değildir.
- Space deposunun herkese açık olduğu ve bilgi tabanı dosyalarının herkese indirilebilir olduğu ayrıca dikkate alınmalıdır.

## Yerel geliştirici testi

Bulut API'si kullanılırken adb reverse gerekmez. Eski yerel RAG API'si geliştirici testi için ayrı tutulabilir; release Bilgi Tabanı ekranı artık yerel loopback adresine bağlanmaz.

## GitHub Actions canlı bulut testi

- PR doğrulamasında `bilge-cloud-smoke` işi `GET /health` çağrısını çalıştırır.
- Repository Actions secret `CERI_CLOUD_TEST_API_KEY` tanımlıysa ayrıca üç kimlik doğrulamalı `POST /search` sorgusu gönderir: SMS izinleri, APK imzası ve YARA-X bulgularının ele alınması.
- Secret yoksa sağlık kontrolü yine yapılır; kimlik doğrulamalı arama testi açıkça atlanır.
- İstemci anahtarı loglara, dosyaya veya Android APK'sına yazılmaz.
- Çevrimiçi anlamsal kalite için bulunan içerikler raporlanır; anahtar kelime göstergesi tek başına kalite geçer notu sayılmaz.


## İzole staging Android testi (yalnızca debug APK)

- Debug APK ayrı `com.example.cepkalkan.staging` uygulama kimliği ve `Çeri Staging` etiketiyle kurulur; normal Çeri uygulamasının verisini veya imzasını değiştirmez.
- Debug APK yalnızca `https://darkcarnica-cepkalkanceri-staging.hf.space` özel staging Space'ine bağlanır.
- Release APK'sı mevcut `https://darkcarnica-cepkalkanceri.hf.space` üretim adresini kullanır; staging erişim tokenı istemez.
- Staging'de iki ayrı bilgi gerekir: Space Secret `CERI_API_KEY` ile aynı olan staging istemci anahtarı ve staging Space'e yalnızca read erişimi bulunan Fine-grained Hugging Face tokenı.
- Hugging Face tokenı `X-HF-Authorization: Bearer <token>` başlığında, istemci anahtarı `X-Ceri-Api-Key` başlığında gönderilir. İki değer Android Keystore ile ayrı AES-GCM kayıtlarında şifrelenir.
- Android'e yalnızca `DarkCarnica/cepkalkanceri-staging` için repo access read ve gerekliyse contents read izni olan Fine-grained token girilmelidir. `repo.write` yetkili Git tokenı, gated model tokenı, OAuth tokenı veya üretim API anahtarı kullanılmamalıdır.
- HF model tokenı (`HF_TOKEN`) sunucunun Space Secret'ıdır; Android uygulamasına girilmez.
- Debug paketi yalnızca test içindir. Bu yapılandırma genel Play dağıtımı için kullanılmamalıdır.
