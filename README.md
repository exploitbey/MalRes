<div align="center">
  <h1>🛡️ MalRes — Malware Research System</h1>
  <h3>TurkHackTeam Ar-Ge & Siber Güvenlik Kulübü / Kodlayan: ExploitBey</h3>

  <p>
    <a href="https://github.com/ExploitBey/MalRes"><img src="https://img.shields.io/badge/TurkHackTeam-Ar--Ge-red?style=for-the-badge&logo=hackthebox" alt="THT Ar-Ge"></a>
    <a href="https://python.org"><img src="https://img.shields.io/badge/Python-3.11+-blue.svg?style=for-the-badge&logo=python" alt="Python 3.11+"></a>
    <a href="https://fastapi.tiangolo.com"><img src="https://img.shields.io/badge/FastAPI-0.115-009688.svg?style=for-the-badge&logo=fastapi" alt="FastAPI"></a>
  </p>
</div>

---

## 📌 Proje Hakkında
**MalRes (Malware Research System)**, siber güvenlik araştırmacıları, SOC (Security Operations Center) ekipleri ve zararlı yazılım analistleri için geliştirilmiş **otomatize edilmiş bir statik malware analiz platformudur**. 

Dosyaları çalıştırmadan (statik olarak) derinlemesine inceler, şüpheli aktiviteleri tespit eder, YARA kurallarıyla tarar ve sonuçları "Kırmızı Aura" temalı siberpunk bir web arayüzünde (veya komut satırında) profesyonelce sunar.

> ⚠️ **UYARI:** Bu proje **TurkHackTeam Ar-Ge** kapsamında eğitim ve güvenlik araştırmaları amacıyla geliştirilmiştir. Zararlı dosyaları izole edilmiş sanal makineler (Sandbox) dışında kesinlikle çalıştırmayın.

---

## ✨ Özellikler

| Özellik | Açıklama |
|---------|-------------|
| 🔑 **Hash Analizi** | MD5, SHA1, SHA256 özetlerinin çıkartılması. |
| 📄 **Magic Bytes Tespiti** | Dosya uzantısından bağımsız gerçek dosya türü (PE, ELF, PDF, Script) tespiti. |
| 🔧 **Derin PE/ELF Analizi** | Windows (.exe) ve Linux (.elf) dosyalarındaki Import/Export'lar, Section'lar ve bellek yapıları. |
| 📝 **String (IOC) Çıkarımı** | Dosya içindeki gizli URL, IP, Domain ve şüpheli metinlerin (ASCII/Unicode) ayıklanması. |
| 📊 **Shannon Entropi** | Dosyanın şifrelenmiş (packed/obfuscated) olup olmadığını matematiksel olarak tespit etme. |
| 🎯 **YARA Motoru** | Önceden tanımlı YARA kuralları ve sisteme eklenebilen özel kurallarla imza taraması. |
| 🗺️ **MITRE ATT&CK** | Bulunan şüpheli fonksiyonların MITRE Taktik ve Tekniklerine otomatik eşleştirilmesi. |
| 🦠 **VirusTotal Entegrasyonu** | Sadece dosya hash'i üzerinden VT'ye bağlanıp dünya çapındaki antivirüs (Kaspersky, ESET vb.) sonuçlarını ve etiketlerini çekme. |
| ⚡ **Canlı WebSocket** | Analiz aşamalarının web arayüzünden saniye saniye canlı izlenmesi. |
| 📕 **PDF / JSON Rapor** | Tüm analiz bittikten sonra sonuçların profesyonel bir rapora dönüştürülmesi. |

---

## 🚀 Kurulum (Kendi Bilgisayarında Çalıştırma)

Projeyi sisteminde çalıştırmak çok basittir. Python 3.11 veya üstü bir sürümün yüklü olduğundan emin ol.

### 1. Projeyi İndir
```bash
git clone https://github.com/ExploitBey/MalRes.git
cd MalRes
```

### 2. Gerekli Kütüphaneleri Yükle
Bunun için bir sanal ortam (Virtual Environment) kurman tavsiye edilir:
```bash
python -m venv venv

# Windows için:
venv\Scripts\activate

# Linux/Mac için:
source venv/bin/activate
```

Ardından kütüphaneleri yükle:
```bash
pip install -r backend/requirements.txt
```

### 3. Ayarları Yapılandır (.env Dosyası)
Ana dizinde bulunan `.env.example` dosyasının adını `.env` olarak değiştir.
Eğer **VirusTotal** sonuçlarını görmek istiyorsan, VirusTotal'dan alacağın ücretsiz API anahtarını bu dosyanın içine yaz:
```ini
VT_API_KEY=senin_api_anahtarin_buraya
MAX_FILE_SIZE_MB=100
AUTO_DELETE_FILES=true
```

### 4. Sistemi Başlat
FastAPI web sunucusunu başlatmak için terminale şu komutu gir:
```bash
python -m uvicorn backend.app.main:app --host 0.0.0.0 --port 8000
```
Tarayıcını aç ve **`http://127.0.0.1:8000`** adresine git. Pırıltılı dark teman ve analiz platformun hazır!

---

## 💻 CLI (Terminal) Kullanımı

Eğer web arayüzü yerine direkt hacker gibi terminalden analiz yapmak istersen CLI aracı da mevcut:

```bash
# Sadece terminalde analiz etmek için
python backend/cli.py analyze supheli_dosya.exe

# Analiz edip PDF raporu olarak masaüstüne kaydetmek için
python backend/cli.py analyze supheli_dosya.exe --pdf rapor.pdf
```

---

## 🤝 Katkıda Bulunma (THT Ar-Ge)
Bu proje açık kaynaklıdır ve **TurkHackTeam** felsefesine uygun olarak geliştirilmeye açıktır. 
Yeni YARA kuralları eklemek veya kodda iyileştirme yapmak istersen Pull Request (PR) gönderebilirsin.

---

<div align="center">
  <b>Geliştirici:</b> ExploitBey <br>
  <b>Destekleyen:</b> TurkHackTeam Ar-Ge <br>
  <i>Siber Güvenlik, vatan savunmasının en büyük cephesidir.</i>
</div>
