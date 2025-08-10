

# Ağ Tarayıcı - IP & MAC Adres Keşif Aracı

## Genel Bakış

Bu proje, yerel ağdaki cihazları keşfetmek için geliştirilmiş kapsamlı bir ağ tarayıcı aracıdır. Belirtilen IP aralığında aktif hostları IP ve MAC adresleri ile tespit eder, cihaz üreticilerini, host isimlerini ve işletim sistemi bilgilerini belirler. Tarayıcı, JSON, CSV ve HTML formatlarında çıktı üretebilir ve modern, renkli konsol arayüzü sunar. ARP taraması, ICMP ping sweep ve Nmap entegrasyonu gibi çeşitli ağ tarama tekniklerini kullanır.

---

## Özellikler

- **IP ve MAC Adres Keşfi:** Belirtilen IP aralığında aktif cihazları tespit eder.
- **Üretici Bilgisi:** MAC adresi OUI bilgisi kullanarak cihaz üreticisini belirler.
- **Host Adı ve DNS Ters Çeviri:** Host isimlerini çözümler ve DNS ters çeviri yapar.
- **İşletim Sistemi Tespiti:** Nmap OS fingerprinting ile işletim sistemi tahmini yapar.
- **SNMP & NetBIOS Entegrasyonu:** SNMP ve NetBIOS protokolleri üzerinden ek cihaz bilgileri toplar.
- **Çoklu İş Parçacıklı ICMP Ping Sweep:** Paralel ping istekleri ile tarama hızını artırır.
- **Çoklu Ağ Arayüzü Desteği:** (Opsiyonel) Makinedeki tüm ağ arayüzlerini tarar.
- **Çoklu Çıktı Formatları:** JSON, CSV ve şık HTML raporları oluşturur.
- **Kullanıcı Dostu Konsol Çıktısı:** Renkli ve düzenli konsol çıktılarını destekler.
- **Konfigüre Edilebilir IP Aralığı:** Özel IP aralıkları veya tüm subnet taraması yapılabilir.

---

## Kurulum

1. Projeyi klonlayın:

   ```bash
   git clone https://github.com/yourusername/network-scanner.git
   cd networkScanner
   ```

2. Gerekli kütüphaneleri yükleyin:

   ```bash
   pip install -r requirements.txt
   ```

   Ana bağımlılıklar şunlardır:

   - `scapy` — ağ paketleri oluşturma ve tarama için  
   - `colorama` — renkli konsol çıktısı için  
   - `pandas` — veri işleme ve rapor oluşturma için  
   - `mac-vendor-lookup` — MAC adresi üretici tanımlama için  
   - `ping3` — ICMP ping işlemleri için  
   - `python-nmap` — Nmap entegrasyonu için  
   - `pysnmp` — SNMP sorguları için  
   - `netifaces` — ağ arayüzü işlemleri için (opsiyonel)  
   - `concurrent.futures` — çoklu iş parçacığı için (Python standart kütüphanesi)

---

## Kullanım

Tarayıcı scriptini çalıştırın:

```bash
python scan.py
```

- IP aralığı girmeniz istenecek (örneğin `192.168.1.1/24`). Varsayılan aralık için Enter’a basabilirsiniz.  
- Hangi formatlarda çıktı kaydedileceği sorulacak (JSON, CSV, HTML).  
- ICMP ping süpürme işlemi sırasında ilerleme ve tahmini kalan süre gösterilecek.  
- Sonuçlar konsolda gösterilecek ve masaüstüne (veya yapılandırılmış klasöre) kaydedilecektir.

---

## Çalışma Prensibi

1. **ARP Taraması:** Subnet içindeki ARP yanıtlarıyla hızlı cihaz keşfi yapar.  
2. **ICMP Ping Sweep:** ARP cevap vermeyen cihazları ICMP ping ile tespit eder.  
3. **Nmap Entegrasyonu:** Nmap kullanarak host keşfi ve OS tespiti yapar.  
4. **Veri Zenginleştirme:** Üretici, hostname, SNMP, NetBIOS ve DNS ters çeviri bilgilerini toplar.  
5. **Çoklu İş Parçacığı:** Ping işlemlerini paralel yaparak hız kazandırır.  
6. **Raporlama:** Çoklu formatlarda detaylı raporlar oluşturur.

---

## Katkıda Bulunma

Katkılarınızı bekliyoruz! Yeni özellikler, hata düzeltmeleri veya geliştirmeler için issue açabilir veya pull request gönderebilirsiniz.

---

## Lisans

Bu proje MIT Lisansı altında lisanslanmıştır.



