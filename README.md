# SecureChat Local

Windows ve Linux bilgisayarlar için iki kişilik **parolasız tek-tık davetli** ve gerçek **ECDH (P-256) + yönlü AES-256-GCM** uçtan uca şifreli sohbet uygulaması. Docker gerektirmez, diske mesaj yazmaz ve pencere kapandığında hem sunucuyu hem aktif HTTPS tünelini tamamen sonlandırır.

## Öne Çıkanlar

- **Yalnızca Bilgisayardan Tek Tıkla Başlat**: Sunucu yalnızca sizin Windows veya Linux bilgisayarınızda açılır; son tarayıcı sekmesi kapandığında veya üst bardaki **⏻** kapatma düğmesine basıldığında RAM temizlenir ve arkada hiçbir süreç kalmaz.
- **Arkadaşın Telefondan / Başka Lokasyondan Katılımı**: Arayüzdeki **Uzak Link Aç** düğmesi (veya `--tunnel`) hesapsız, geçici bir HTTPS tüneli (`cloudflared` Quick Tunnel + izole `ssh` yedeği) açar; arkadaşınız herhangi bir kurulum yapmadan telefon tarayıcısından bağlanabilir.
- **Parolasız Davet Linki + Gerçek ECDH (P-256)**: Davet bağlantısında (`?invite=<token>`) hiçbir şifre veya gizli anahtar yer almaz. İki taraf bağlandığında tarayıcılar geçici P-256 anahtar çifti üretip yönlü `AES-256-GCM` anahtarları ve 64-bit `XXXX · YYYY · ZZZZ · WWWW` güvenlik kodu (SAS) türetir.
- **4 Tema Seçeneği**: *Warm Paper*, *Warm Charcoal*, *Uranyumlu Fıstık Yeşili* ve saf OLED *Zifiri Karanlık* — sıfır harici font/CDN, WCAG AA kontrast.

## Hızlı Başlangıç (Windows & Linux)

Gereksinim: **Node.js 18.18+** (önerilen 20+).

- **Windows**: `start.bat` dosyasına çift tıklayın (açılan ekranda **Uzak Link Aç** düğmesine basın veya `npm run app:tunnel`).
- **Linux**: `./start.sh --tunnel` (veya yalnızca yerel için `./start.sh`).

### Kullanım Akışı
1. Bilgisayarınızda açılan ekrana sadece **Görünen Ad**ınızı yazıp **Şifreli Oda Oluştur**'a tıklayın.
2. Başka lokasyondaki veya telefondaki arkadaşınız için **Uzak Link Aç**'a, ardından **Davet Bağlantısını Kopyala**'ya basın.
3. Arkadaşınız linki telefon tarayıcısında açıp yalnızca adını yazar ➔ **Odaya Katıl** ➔ canlı **ECDH** şifreleme kurulur; üst bardaki 4 parçalı güvenlik kodunu eşleştirip güvenle yazışabilirsiniz.

## Komutlar & İşlemler

Mesaj kutusunun solundaki **⋯** menüsünden veya doğrudan yazarak kullanabilirsiniz:

| Komut | İşlev |
| :--- | :--- |
| `/deletelast` | Gönderdiğiniz son mesajı her iki taraftan siler |
| `/delete` | Gönderdiğiniz tüm mesajları her iki taraftan siler |
| `/deleteall` | Karşı tarafın onayıyla tüm sohbet geçmişini temizler |
| `/quit` | Odadan ayrılır ve geçici ECDH anahtarını bellekten siler |

## Test ve Doğrulama

```sh
npm install
npm run lint:syntax
npm test
```

## Lisans

ISC
