# SecureChat Local

Windows ve Linux uyumlu, iki kişilik **sıfır-bilgi (zero-knowledge)** uçtan uca şifreli yerel sohbet uygulaması. Docker gerektirmez, diske mesaj yazmaz ve son pencere kapandığında arka planda hiçbir süreç bırakmadan otomatik sonlanır.

## Öne Çıkanlar

- **Sıfır-Docker & Otomatik Kapanma**: Doğrudan yerel Node.js üzerinde çalışır; son tarayıcı sekmesi kapandığında veya üst bardaki kapatma düğmesine basıldığında bellek temizlenir ve süreç sonlanır.
- **Gerçek Sıfır-Bilgi E2EE**: Oda parolası sunucuya asla gönderilmez. İstemcide oda bazlı `roomSalt` + `PBKDF2-SHA-256` (210.000 tur) + `HKDF-SHA-256` ile birbirinden ayrık kimlik doğrulama özeti ve `AES-256-GCM` şifreleme anahtarı türetilir.
- **SAS Anahtar Doğrulaması**: İki uç da üst bardaki 4 baytlık parmak izi kodunu (`XXXX · YYYY`) karşılaştırarak aynı oturum anahtarına sahip olduğunu doğrulayabilir.
- **Sıfır-Bilgi Davet Bağlantısı**: Tek kullanımlık 5 dakikalık davet kodu sunucuda doğrulanırken parola yalnızca HTTP sunucusuna hiç ulaşmayan `#k=...` URL parçasında taşınır.
- **Warm Paper & Ink Niş Arayüz**: Harici CDN/font çağrısı olmayan, açık/koyu mod geçişli, yüksek kontrastlı ve tek tık işlem menülü sade tasarım.
- **Sıfır Native Derleme**: `better-sqlite3` gibi C++ derleme bağımlılıkları olmadan Windows ve Linux'ta saniyeler içinde kurulur.

## Hızlı Başlangıç (Windows & Linux)

Gereksinim: **Node.js 18.18+** (önerilen 20+).

- **Windows**: `start.bat` dosyasına çift tıklayın (veya `npm run app`).
- **Linux**: `./start.sh` çalıştırın (veya `npm run app`).
- **LAN Modu** (aynı ağdaki ikinci cihaz için): `npm run app:lan` *(not: `localhost` dışındaki IP'lerde tarayıcı Web Crypto API için HTTPS proxy gerekir).*

## Komutlar & İşlemler

Mesaj kutusunun solundaki **⋯** menüsünden tıklayarak veya doğrudan yazarak kullanabilirsiniz:

| Komut | İşlev |
| :--- | :--- |
| `/deletelast` | Gönderdiğiniz son mesajı her iki taraftan siler |
| `/delete` | Gönderdiğiniz tüm mesajları her iki taraftan siler |
| `/deleteall` | Karşı tarafın onayıyla tüm sohbet geçmişini temizler |
| `/quit` | Odadan ayrılır ve istemci anahtarını bellekten siler |

## Test ve Doğrulama

```sh
npm install
npm run lint:syntax
npm test
```

## Lisans

ISC
