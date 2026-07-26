# p2p-chat — Bulunan Sorunlar / Kritik Geliştirmeler

1. **Kriptografi eğitim amaçlı, gerçek güvenlik sağlamıyor.** `dh.py` içindeki `PRIME = 19` çok küçük bir asal sayı — gerçek Diffie-Hellman'da en az 2048 bit uzunluğunda asal kullanılır. Şu anki haliyle "secure chat" gerçek güvenlik sağlamıyor, sadece DH mantığını gösteriyor. README'de bunu açıkça belirttim; sen de birine gösterirken bu şekilde çerçevelemen iyi olur.
2. **Sabit broadcast IP.** `serviceAnnouncer.py` içinde `BROADCAST_IP = '192.168.1.255'` sabit kodlanmış. Farklı bir alt ağda (örn. 192.168.0.x) çalışmaz. Yerel IP'den otomatik hesaplanması veya bir config dosyasından okunması daha sağlam olurdu.
3. **3DES kullanımı.** Triple DES artık modern kabul edilmeyen, kırılabilir bir şifreleme algoritması. Gerçek bir kullanım senaryosu için AES tercih edilir — eğitim projesi olarak sorun değil ama bilerek kullanılmış olması iyi olur.
4. **Test/otomasyon yok.** Hiç unit test yok, elle test edilmesi gerekiyor.
5. **`requirements.txt` yok.** `pyDes` bağımlılığı var ama repoda hangi paketlerin gerektiği yazmıyor. `pip freeze > requirements.txt` ile eklenmeli.

## Öncelik
CV'de göstermeden önce en azından 1 ve 5 numaralı maddeleri ele almanı öneririm — "bu şifreleme demo amaçlı" notu ve bir requirements.txt, izlenimi ciddi şekilde iyileştirir.
