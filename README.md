## Cara Menjalankan

### 1. Clone Repository dan masuk ke direktori

Buka PowerShell, lalu arahkan ke direktori tempat `proxy.py` disimpan:

```powershell
git clone https://github.com/Naikod/proxy-interceptor proxy-intercept
cd proxy-intercept
```

### 2. Jalankan `mitmdump` dengan Addon `proxy.py`

#### Opsi A: Jika `mitmdump` sudah terdaftar di `PATH`

```powershell
mitmdump -s .\proxy.py
```

#### Opsi B: Jika `mitmdump` belum ada di `PATH` (Path Lengkap `mitmdump.exe`)

Jika `mitmproxy` terpasang di *user site-packages* Python 3.13, jalankan dengan path lengkap:

```powershell
& "$env:LOCALAPPDATA\Packages\PythonSoftwareFoundation.Python.3.13_qbz5n2kfra8p0\LocalCache\local-packages\Python313\Scripts\mitmdump.exe" -s .\proxy.py
```

#### Opsi C: Jika belum menginstall `mitmdump` lakukan penginstallan berikut

```powershell
python -m pip install mitmproxy
```

### 3. Catat Alamat Web Viewer & Buka di HP

1. Setelah proses berjalan, perhatikan baris log web viewer di terminal:
   ```text
   [WEB VIEWER] Buka di HP: http://<IP-LAPTOP>:8081
   ```
   Jika perlu mengecek IP laptop secara manual, jalankan `ipconfig` di PowerShell dan lihat bagian **IPv4 Address**.
2. Pastikan laptop dan HP berada di jaringan yang sama (Wi-Fi / LAN / hotspot yang sama).
3. Buka browser di HP (Chrome/Safari), lalu akses `http://<IP-LAPTOP>:8081` (contoh: `http://192.168.1.25:8081`).

### 4. Arahkan Trafik ke Proxy (Port `8080`)

* Secara bawaan, `mitmproxy` mendengarkan koneksi proxy di port **`8080`**.
* Atur pengaturan proxy perangkat/browser yang ingin dipantau ke `<IP-LAPTOP>` dengan port `8080`.
* Untuk membaca isi *payload* dan *response* pada situs `https://`, pastikan sertifikat CA `mitmproxy` sudah terpasang dan dipercaya pada perangkat tersebut.

### 5. Menghentikan Proses

Untuk menghentikan proxy dan web viewer, klik jendela PowerShell yang sedang berjalan lalu tekan **`Ctrl + C`**.

---

## Cara Menggunakan di HP

1. **Buka URL Viewer:** Di browser HP, buka `http://<IP-LAPTOP>:8081`.
2. **Atur `/watch`:** Tekan tombol **`/watch: DISALLOW (403)`** untuk memblokir request ke `/student/exams/<id>/watch` dengan status `403`, atau ubah ke **`/watch: ALLOW (PASS)`** untuk melewatkannya.
3. **Pantau & Filter Request:**
   * Gunakan *dropdown* **ALL / POST / GET** atau kotak pencarian untuk menyaring log.
   * Request dengan `{"component": "Student/ExamTake"}` otomatis muncul di bagian **PINNED (Student/ExamTake)**; tekan **Filter: Student/ExamTake** untuk menampilkan hanya item tersebut.
4. **Salin Data:** Tekan **Copy Payload** untuk menyalin request payload atau **Copy Response** untuk menyalin body response.
5. **Buka Gemini:** Tekan **Buka Gemini (Tab Baru)** untuk membuka `https://gemini.google.com` di tab baru.
6. **Bersihkan Log:** Tekan **Clear** untuk mengosongkan daftar log di memori.

---

## Mengizinkan Port di Windows Firewall (Opsional via PowerShell Admin)

Buka **PowerShell sebagai Administrator** lalu jalankan:

```powershell
New-NetFirewallRule -DisplayName "Proxy Web Viewer 8081" -Direction Inbound -Protocol TCP -LocalPort 8081 -Action Allow
New-NetFirewallRule -DisplayName "Mitmproxy 8080" -Direction Inbound -Protocol TCP -LocalPort 8080 -Action Allow
```