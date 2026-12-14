# Çeri yerel RAG bağlantısı (geliştirici testi)

Bu bağlantı, Windows bilgisayarda çalışan Bilge RAG API'sini USB üzerinden Android test APK'sına bağlar.

## Güvenlik sınırı

- RAG API bilgisayarda `127.0.0.1:8765` adresine bağlı kalmalıdır.
- API'yi `0.0.0.0` adresinde veya yerel ağa açık şekilde başlatmayın.
- Android'de düz HTTP izni yalnızca `debug` manifestinde açılır. Release manifestindeki `usesCleartextTraffic=false` değişmeden kalır.
- Android ekranı yalnızca geliştirici/test derlemesinde görünür.
- Bu ilk bağlantı sadece arama sonuçlarını gösterir; cevap üreten bir dil modeli içermez.

## Bağlantı adımları

1. Windows bilgisayarda Çeri RAG API sunucusunu çalışır durumda tutun.
2. Android telefonda Geliştirici seçenekleri ve USB hata ayıklamayı açın.
3. Telefonu USB ile bilgisayara bağlayın ve Windows PowerShell'de `adb devices` komutuyla cihazın listelendiğini doğrulayın.
4. Şu tüneli açın:

   ```powershell
   adb reverse tcp:8765 tcp:8765
   ```

5. Debug/test APK'sını telefona yükleyin.
6. Çeri > Gelişmiş araçlar > Bilgi tabanı araması ekranını açın.
7. Örneğin `SMS izni uygulamanın amacıyla ilgisizse ne yapılmalı?` sorusunu gönderin.

Tüneli kapatmak için:

```powershell
adb reverse --remove tcp:8765
```

## Sorun giderme

- `adb devices` cihazı göstermiyorsa USB hata ayıklama yetkisini telefondan onaylayın.
- API'ye bağlanılamıyorsa Windows'ta `Invoke-RestMethod http://127.0.0.1:8765/health` ile sunucuyu kontrol edin.
- Bu test yöntemi USB tüneli içindir; Wi-Fi veya internet üzerinden sunucu erişimi açmaz.
