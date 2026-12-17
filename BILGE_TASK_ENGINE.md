# Bilge destekli görev yönlendirme — teknik not

## Amaç

- Bilge-Embedding-1B bir metin gömme modelidir; sohbet veya metin üretimi yapmaz.
- Çeri modeli yalnızca Türkçe komutu, önceden tanımlanmış ve izin listesinde bulunan güvenlik görevlerinden biriyle anlamsal olarak eşleştirmek için kullanır.
- Bilge'nin sonucu bir görev önerisidir. Kullanıcı onayı olmadan model tarafından önerilen görev çalıştırılmaz.

## Yerel çalışma

- Native motor CPU üzerinde çalışır; GPU, Ollama, yerel HTTP sunucusu veya bulut API'si kullanmaz.
- GGUF dosyası APK'ya dahil edilmez. Kullanıcı açıkça onay verirse özel uygulama alanına indirilir.
- Model indirildikten sonra ilk yükleme RAM ve boş alan kontrolüyle yapılır. Bellek yetersiz veya yerel ABI desteklenmiyorsa sabit komut yönlendiricisi kullanılmaya devam eder.
- Bilge tokenizer desteği içeren sabit llama.cpp commit'i kullanılır: `5303dd9c7bf2ce61248dff810d091d7b5a5b9f89`. Bu commit'in altına inilmemelidir.
- Embedding boyutu 2048, bağlam sınırı uygulamada 512 token, pooling MEAN ve attention NON_CAUSAL olarak ayarlanır.
- Görev örnekleri vektörleri uygulamanın özel alanında önbelleğe alınır.
- Model resolution is pinned to the immutable Hugging Face repository commit returned by the Hub; the returned LFS SHA-256 and exact byte length are checked before activation.
- Model metadata is requested with an HTTPS HEAD request before download; only Hub-provided LFS SHA-256, exact size and 40-character commit ID are accepted.
- An interrupted download resumes only when its partial-file metadata matches the same model commit, SHA-256 and expected size.
- The completed model is SHA-256 checked again immediately before native memory mapping. If verification fails, the verification marker is invalidated and the model is not loaded.
- A model with an invalid or missing verification marker is treated as not installed and must be downloaded and verified again.

## Güvenlik sınırları

- Bilge yalnızca `CeriTaskIntent` allow-list'indeki görevleri önerebilir.
- Eşik ve en yakın ikinci eşleşme farkı düşükse komut reddedilir ve hiçbir işlem başlatılmaz.
- Bilge tarafından önerilen her görev için kullanıcıdan ayrıca onay alınır.
- Dosya silme veya otomatik karantina gibi yıkıcı işlemler Bilge allow-list'inde bulunmaz.
- İndirilenler klasörüne özel tarama mevcut değil. Bu kapsam isteği hiçbir koşulda tüm depolamayı tarama görevine yükseltilmez.
- Benzerlik eşikleri ilk uygulama değerleridir; gerçek Android telefonlarında test edilip ayarlanmadan üretim doğruluğu iddia edilmemelidir.

- İndirme/Downloads klasörüne sınırlı tarama isteği açıkça reddedilir; bu güvenlik kuralı indirme korumasını açma veya kapatma komutlarını engellemez.


## Tarama ve görev güvenliği
- Google Play Store ve Samsung Galaxy Store tarafından yüklenmiş uygulamalar hem kurulu APK kaynak taramasında hem de kurulu uygulama izin denetiminde atlanır. Diğer veya kaynağı bilinmeyen yüklemeler tarama dışında bırakılmaz.
- Akıllı tarama sırasında kullanıcı durdurma isterse uygulama denetimi de paketler arasında iptal kontrolü yapar; iptal edilmiş rapor “bulgu yok” sonucunu vermez.
- Tarama sırasında içeriği veya dosya kimliği değişen dosya için hash/YARA/APK hükmü üretilmez ve tarama eksik olarak raporlanır.
- İndirme/Downloads klasörüyle sınırlı tarama isteği tüm depolama taramasına çevrilmez. Bu kapsam, indirme korumasını açıp kapatma görevlerinden ayrıdır.
- Bilge görev örnekleri değiştiğinde önbellek sürümü artırılır; geçersiz veya eski vektörler kullanılmaz. Uygulama kapanırken örnek vektörü oluşturma işlemi iptal edilir.

## Model kaynağı ve lisans

- Kullanılan dosya: `risorc-Bilge-embedding-1B-Q4_K_M.gguf`.
- Kaynak: https://huggingface.co/risorc/risorc-Bilge-embedding-1B-GGUF
- Bu, TÜBİTAK BİLGEM'in resmî dosyası değildir; topluluk tarafından dönüştürülmüş/nicemlenmiş sürümdür. TÜBİTAK tarafından üretilmemiş, test edilmemiş ve onaylanmamıştır.
- Uygulamada görünür atıf: “Built with Bilge — Bilge ile geliştirilmiştir” ve https://bilge.gov.tr/license bağlantısı.
- Lisans tanımlayıcısı `bilge-community-1.0`; Apache-2.0 temel hükümlerine ek koşullar içerir. Kabul edilebilir kullanım, garanti reddi ve marka/adlandırma kuralları geçerlidir.
- Kullanıcıya model indirmeden önce resmî lisans ve kullanım şartları ile topluluk model kaynağı gösterilir.
