# SecureChat Local

Windows, Linux ve Android (Termux) uyumlu, iki kişilik **parolasız tek-tık davetli** ve gerçek **ECDH (P-256) + AES-256-GCM** uçtan uca şifreli sohbet uygulaması. Docker gerektirmez, diske mesaj yazmaz ve pencere kapandığında hem sunucuyu hem aktif HTTPS tünelini tamamen sonlandırır.

## Öne Çıkanlar

- **Telefon ve Başka Lokasyonlardan HTTPS Erişimi**: Yerleşik geçici HTTPS tünel yöneticisi (`cloudflared` Quick Tunnel + yerleşik `ssh` yedeği) tek tıkla gerçek `https://...` adresi açar; telefon tarayıcılarında Web Crypto API sorunsuz çalışır ve uygulama kapandığında tünel süreci de ölür.
- **USB Sunucu Telefon + PC Köprüsü**: Sunucuyu ve HTTPS bağlantısını USB ile bağlı Android (Termux) telefonunuzda çalıştırıp, PC'nizden `start-phone.sh` / `start-phone.bat` (`adb forward`) ile doğrudan masaüstü tarayıcınızdan yönetebilirsiniz.
- **Parolasız Davet Linki + Gerçek ECDH (P-256) İleri Gizlilik**: Davet bağlantısında (`?invite=<token>`) hiçbir şifre veya gizli anahtar yer almaz. İki taraf bağlandığında tarayıcılar geçici P-256 anahtar çifti üretip doğrudan ortak `AES-256-GCM` anahtarı ve MITM tespitli `XXXX · YYYY` güvenlik kodu (SAS) türetir.
- **4 Tema Seçeneği**: *Warm Paper*, *Warm Charcoal*, *Uranyumlu Fıstık Yeşili* ve saf OLED *Zifiri Karanlık* — sıfır harici font/CDN, WCAG AA kontrast.
- **Sıfır-Docker & Otomatik Kapanma**: Native C++ derleme olmadan saniyeler içinde kurulur; tüm pencereler kapandığında RAM temizlenir ve süreç biter.

## Hızlı Başlangıç

Gereksinim: **Node.js 18.18+** (önerilen 20+).

### 1. Doğrudan PC'den (Windows / Linux)
- **Windows**: `start.bat` (uzak HTTPS tüneli için arayüzdeki **Uzak Link Aç** düğmesine tıklayın veya `npm run app:tunnel`).
- **Linux**: `./start.sh` (veya doğrudan uzak linkle `npm run app:tunnel`).

### 2. Termux Sunucu Telefon + Başka Telefondan Kurulumsuz Tarayıcı Erişimi
1. **Sunucu telefonda (Termux)**:
   ```sh
   ./scripts/termux-setup.sh
   ```
   Termux ekranında 3 bilgi görünür: **Uzak HTTPS Adresi**, **6 haneli Sahip Kodu (PIN)** ve **Tek-Tık Sahip Linki (`?host=...`)**.
2. **Sizin ana telefonunuzda (sıfır kurulum — sadece tarayıcı)**:
   - Uzak HTTPS adresini açıp adınızı + 6 haneli Sahip Kodunu girin (veya `?host=...` linkini açıp yalnızca adınızı yazın) ➔ **Şifreli Oda Oluştur**.
   - **Davet Bağlantısını Kopyala**'ya basın (`https://.../?invite=...` — linkte şifre veya sahip kodu yer almaz).
3. **Arkadaşınızın telefonunda (sıfır kurulum — sadece tarayıcı)**:
   - Davet linkine tıklayıp yalnızca adını yazar ➔ **Odaya Katıl** ➔ canlı **ECDH (P-256)** sohbet başlar.

### 3. USB Sunucu Telefon (Termux) + PC'den Kullanım
1. **Android telefonda (Termux)**:
   ```sh
   ./scripts/termux-setup.sh
   ```
   *(Sunucuyu + uzak HTTPS tünelini telefon üzerinden başlatır.)*
2. **PC'de (USB kablosu bağlı + USB Hata Ayıklama açık)**:
   - **Linux**: `./start-phone.sh` (veya `npm run app:phone`)
   - **Windows**: `start-phone.bat`
   - PC tarayıcınız `http://127.0.0.1:3000` üzerinden telefona bağlanır; **Davet Kopyala** dediğinizde arkadaşınız için telefonun uzak `https://.../?invite=...` linkini kopyalar.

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
