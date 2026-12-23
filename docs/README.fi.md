# apkdock (suomeksi)

**Pieni itse ylläpidettävä päivityspalvelin omille Android-sovelluksille.** Aja se Dockerissa esimerkiksi NAS:lla,
osoita laitteet siihen ja jaa päivitykset ilman USB-johtoa tai sovelluskauppaa.

- **Yksi kontti, monta sovellusta:** APK:t tarjotaan paketinimen mukaan.
- **Kaksi tapaa tuoda APK:** GitHub Releases -julkaisujen seuraaminen tai APK:n raahaaminen hallintasivulle.
- **Avaimen lukitus:** paketin ensimmäinen APK lukitsee allekirjoitusvarmenteensa. Eri avaimella allekirjoitetut
  hylätään, joten väärin allekirjoitettu julkaisu ei jää jumittamaan laitteita.
- **Laitelista:** laitteet kertovat nimensä ja versionsa tarkistaessaan.
- **Muutosloki:** GitHub-julkaisun kuvaus tai latauksen yhteydessä kirjoitettu teksti välitetään laitteille.
- Vain Pythonin vakiokirjasto, ei tietokantaa. Käyttöliittymä englanniksi ja suomeksi.

## Asennus Synologyyn

1. Luo File Stationissa kansio `docker/apkdock`.
2. Container Manager → **Projekti** → **Luo**: nimi `apkdock`, polku `docker/apkdock`,
   lähde *Luo docker-compose.yml*, liitä [`compose.yaml`](../compose.yaml).
3. Vaihda `ADMIN_PASSWORD`, vasemmanpuoleinen portti ja tarvittaessa datakansion polku. Käynnistä.
4. Avaa `http://NAS-IP:PORTTI`. Kieli valitaan selaimen mukaan, ja sen voi vaihtaa oikean yläkulman EN/FI-valinnasta.

Asetukset, laiterajapinta ja tietoturvahuomiot: ks. [README.md](../README.md).
