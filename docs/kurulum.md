# kurulum

MalRes'i kendi makinesinde çalıştırmak için gereken adımlar burada. Web arayüzü ve CLI aynı analiz motorunu kullanıyor, ikisi için de kurulum aynı. Bu dokümandaki komutlar Windows'ta Python 3.11.0 ile denendi.

## gereksinimler

- Python 3.11 veya üstü
- git
- İsteğe bağlı: VirusTotal API anahtarı. Anahtar olmadan da her şey çalışır, sadece VT sorgusu atlanır.

## 1. projeyi indir ve sanal ortam kur

```bash
git clone https://github.com/ExploitBey/MalRes.git
cd MalRes

python -m venv venv

# Windows
venv\Scripts\activate
# Linux / macOS
source venv/bin/activate

pip install -r backend/requirements.txt
```

`requirements.txt` içindeki `python-magic-bin` sadece Windows için yayınlanan bir paket ve kodda hiç import edilmiyor (dosya türü tespiti `file_identifier.py` içinde magic byte karşılaştırmasıyla yapılıyor). Linux'ta kurulum bu satırda hata verirse atlayabilirsin.

## 2. .env dosyası

```bash
cp .env.example .env
```

Ayarlar `pydantic-settings` ile ortam değişkenlerinden ve bulunduğun dizindeki `.env` dosyasından okunuyor. Bu yüzden komutları repo kökünde çalıştır.

| değişken | varsayılan | ne yapar |
|---|---|---|
| `VT_API_KEY` | boş | VirusTotal API v3 anahtarı. Boşsa hash sorgusu yapılmaz, `vt_enabled` false görünür. |
| `MAX_FILE_SIZE_MB` | `100` | Yükleme boyutu sınırı. Hem route içinde hem middleware'de kontrol edilir. |
| `UPLOAD_DIR` | `./uploads` | Yüklenen örneklerin geçici olarak yazıldığı klasör. |
| `DB_PATH` | `./data/malres.db` | SQLite veritabanı dosyası (`sqlite+aiosqlite` ile açılır). |
| `YARA_RULES_DIR` | `./yara_rules` | `.yar` ve `.yara` dosyalarının arandığı kök klasör. |
| `LOG_LEVEL` | `INFO` | `DEBUG`, `INFO`, `WARNING`, `ERROR`, `CRITICAL` dışındaki bir değer açılışta `ValueError` verir. |
| `LOG_DIR` | `./logs` | Log dosyalarının klasörü. |
| `AUTO_DELETE_FILES` | `true` | Analiz bitince çalışılan dosyayı sıfırla üzerine yazıp siler. CLI için aşağıya bak. |
| `HOST` / `PORT` | `0.0.0.0` / `8000` | Sadece açılış loglarında kullanılır. Gerçek dinleme adresi uvicorn parametrelerine bağlı. |
| `MAX_CONCURRENT_ANALYSES` | `5` | Config'te tanımlı, şu an eşzamanlı analiz limiti olarak kullanılmıyor. |

## 3. sunucuyu başlat

```bash
python -m uvicorn backend.app.main:app --host 0.0.0.0 --port 8000
```

Aynı işi CLI üzerinden yapmak istersen:

```bash
python backend/cli.py server --port 8000 --reload
```

Açılan adresler:

- `http://127.0.0.1:8000` web arayüzü
- `http://127.0.0.1:8000/docs` Swagger
- `http://127.0.0.1:8000/redoc` ReDoc
- `http://127.0.0.1:8000/api/health` sağlık kontrolü

İlk açılışta `uploads/`, `data/` ve `logs/` klasörleri ile `data/malres.db` oluşturulur. Yine açılışta `uploads/` içinde 24 saatten eski dosyalar silinir.

Loglar iki yere yazılır: `logs/malres_YYYYMMDD.log` (10 MB, 5 yedek) ve `WARNING` ve üstü olaylar için `logs/security.log` (5 MB, 3 yedek).

## 4. CLI kullanımı

```bash
python backend/cli.py info
python backend/cli.py analyze supheli_dosya.exe
python backend/cli.py analyze supheli_dosya.exe -o rapor.json --pdf rapor.pdf
python backend/cli.py analyze supheli_dosya.exe --no-vt -q
```

- `--output`, `-o`: JSON raporunu dosyaya yazar.
- `--pdf`: PDF raporunu dosyaya yazar.
- `--no-vt`: VirusTotal sorgusunu atlar.
- `--quiet`, `-q`: ASCII banner'ı gizler.

Dikkat: `AUTO_DELETE_FILES=true` iken motor `finally` bloğunda çalıştığı dosyayı sıfır yazıp siliyor. Web tarafında bu, `uploads/` altına UUID ile kaydedilen kopya olduğu için sorun yok. Ama CLI'ya orijinal dosyanın yolunu verirsen analiz sonunda o dosya da silinir. Orijinali korumak için önce kopya al ya da `.env` içinde `AUTO_DELETE_FILES=false` yap.

## docker durumu

Repoda `docker-compose.yml` ve `backend/Dockerfile` duruyor fakat repo kökünden `docker compose up --build` şu an çalışmıyor. Compose build context olarak kökü veriyor, Dockerfile ise `COPY requirements.txt .` ve `COPY ../frontend /app/frontend` satırlarıyla `backend/` dizinini context kabul ediyor. Build ya `requirements.txt` bulunamadı ya da build context dışına çıkma hatası verir. Docker ile kaldırmak isteyen önce bu iki dosyayı düzeltmeli, o zamana kadar yerel kurulumu kullan.

## sorun giderme

- Hangi kütüphane eksik görmek için `python backend/cli.py info` çalıştır. Tablo `pefile`, `yara`, `lief`, `reportlab` ve `httpx` durumunu listeler.
- `yara-python` kurulu değilse sunucu yine açılır. `yara_scanner` sonucu `scan_completed: false` ve bir `error` mesajı döner, diğer analyzer'lar çalışmaya devam eder.
- Port kullanımdaysa uvicorn'a `--port 8001` gibi başka bir değer ver.
- Yeni YARA kuralı ekledikten sonra derlenmiş kurallar süreç belleğinde cache'lendiği için sunucuyu yeniden başlat. CLI her çalıştırmada kuralları baştan derler.
- `pip install` sırasında `yara-python` derleme hatası verirse Python sürümün için hazır wheel bulunamıyor demektir; bu durumda Windows'ta Visual Studio Build Tools, Linux'ta `gcc` ve libyara geliştirme başlıkları gerekir.
- Yükleme 413 dönerse dosya `MAX_FILE_SIZE_MB` sınırını aşıyor ya da tamamen boş. Boş dosya da `validate_file_size` içinde 0 bayt olduğu için aynı 413 mesajını alır.
