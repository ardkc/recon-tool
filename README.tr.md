[English](README.md) | [Türkçe](README.tr.md)

# recon-tool

Yerel bir Flask izleme paneliyle birlikte çalışan, hafif ve çapraz platform (Windows/Linux/macOS) HTTP hassas dosya/dizin tarayıcısı.

## Yasal Uyarı / Sadece Etik Kullanım

> **Önemli:** Bu araç yalnızca **eğitim amaçlı ve açık yazılı izniniz bulunan sistemlerde yetkili güvenlik testleri** için sunulmaktadır. İzniniz olmayan üçüncü taraf sistemleri taramak yasa dışı olabilir. Bu yazılımın kötüye kullanımından veya yol açabileceği zararlardan geliştirici sorumlu tutulamaz.

## Özellikler

- **Paralel Path Tarayıcısı (`hunter.py`):** Yaygın 14 hassas dosya ve uç noktayı kontrol eder (örn. `/.env`, `/.git/config`, `/robots.txt`, `/phpinfo.php`, `/actuator/env`, `/backup.sql`).
- **Thread-Safe JSON Çıktısı:** `threading.Lock` ve atomik dosya yazımı ile `results.json` dosyasını canlı okumalara karşı tutarlı tutar.
- **Yapılandırılabilir CLI:** `argparse` üzerinden `--targets`, `--threads`, `--timeout`, `--output` ve `--verify-ssl` argümanlarını destekler.
- **Yerel Canlı Dashboard (`dashboard.py`):** `debug=False` ile `127.0.0.1:5000` adresinde çalışan Flask uygulaması; `templates/index.html` arayüzünü sunar ve `/api/findings` JSON uç noktasını her 5 saniyede bir `fetch()` ile sorgular.
- **Önem Derecesi Filtreleme:** Bulguları arayüzden `ALL`, `CRITICAL`, `MEDIUM`, `INFO` ve `LOW` olarak filtreleyebilirsiniz.

## Proje Yapısı

```text
recon-tool/
├── hunter.py             # Paralel HTTP path tarayıcısı (CLI)
├── dashboard.py          # Yerel Flask paneli ve /api/findings uç noktası
├── templates/
│   └── index.html        # fetch polling ve filtreli ön yüz şablonu
├── targets.example.txt   # Güvenli lab hedef örnekleri
├── requirements.txt      # Python bağımlılıkları
├── .gitignore
├── README.md
└── README.tr.md
```

## Kurulum

```bash
python -m venv .venv
# Windows (PowerShell)
.venv\Scripts\Activate.ps1
# Linux / macOS
source .venv/bin/activate

pip install -r requirements.txt
```

## Kullanım

1. Örnek hedef dosyasını kopyalayın ve yalnızca yetkili olduğunuz hedefleri ekleyin:

```bash
# Windows (PowerShell)
Copy-Item targets.example.txt targets.txt
# Linux / macOS
cp targets.example.txt targets.txt
```

2. Tarayıcıyı çalıştırın:

```bash
python hunter.py --targets targets.txt --threads 20 --timeout 5 --output results.json
```

Kullanılabilir CLI seçenekleri:

| Parametre | Varsayılan | Açıklama |
|-----------|------------|----------|
| `-t`, `--targets` | `targets.txt` | Hedef listesi dosyasının yolu |
| `-w`, `--threads` | `20` | Maksimum eşzamanlı worker thread sayısı |
| `--timeout` | `5.0` | HTTP istek zaman aşımı (saniye) |
| `-o`, `--output` | `results.json` | JSON çıktı dosyasının yolu |
| `--verify-ssl` | `False` | TLS/SSL sertifika doğrulamasını açar |

3. Ayrı bir terminalde yerel paneli başlatın:

```bash
python dashboard.py
```

Tarayıcıda `http://127.0.0.1:5000` adresini açın. Panel, tüm sayfayı yenilemeden `/api/findings` uç noktasını her 5 saniyede bir günceller.

## Sınırlamalar (Limitations)

- **Sabit Path Listesi:** Yerleşik 14 path'lik küçük bir liste kullanır; CLI üzerinden özel wordlist henüz desteklenmiyor.
- **Basit Soft-404 Tespiti:** `"404"`, `"not found"`, `"error page"`, `"page not found"` kelimelerine dayalı kontrol yapar; özel hata sayfalarında yanlış pozitif (false positive) veya bu kelimeleri içeren geçerli dosyalarda yanlış negatif (false negative) üretebilir.
- **İçerik Doğrulaması Yok:** `HTTP 200` yanıtının gerçekten hassas bir dosya mı (örn. gerçek `.env`) yoksa SPA fallback sayfası mı olduğunu doğrulamaz.
- **Rate Limiting Yok:** Yüksek `--threads` değerleri WAF engeline veya küçük sunucularda aşırı yüke neden olabilir.
- **Yönlendirmeler Takip Edilmez:** `allow_redirects=False` kullanıldığı için `301`/`302` arkasındaki kaynaklar atlanır.
- **SSL Doğrulaması Varsayılan Olarak Kapalıdır:** Geçerli sertifikalı ortamlarda `--verify-ssl` kullanılması önerilir.
