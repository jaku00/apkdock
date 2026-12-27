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

## Tietoturva

Pidä apkdock kotiverkossa, älä avaa porttia internetiin. Allekirjoitusavain lukitaan sovelluskohtaisesti,
ylläpitosivu vaatii `ADMIN_PASSWORD`-salasanan (vähintään 10 merkkiä; esimerkkiarvo `change-me` pitää sivun pois
päältä), istunto vanhenee 30 päivässä, toistuvat väärät salasanat hidastetaan, toiselta sivustolta lähetetyt
pyynnöt hylätään ja laitelista vaatii kirjautumisen. Lisätiedot: [SECURITY.md](../SECURITY.md).

## Vianetsintä

Ylläpitosivun GitHub-rivi kertoo, miksi tarkistus epäonnistui:

| Ilmoitus | Mitä tehdä |
|---|---|
| *nimipalvelu ei vastaa* | Kontilla ei ole toimivaa DNS:ää (yleistä Synologyssa). Lisää `compose.yaml`-tiedostoon `dns:` (reitittimen IP ja/tai `1.1.1.1`) ja käynnistä projekti uudelleen. |
| *GitHub ei vastannut ajoissa* | Tarkista NAS:n internetyhteys. apkdock yrittää uudelleen seuraavalla kierroksella. |
| *repoa ei löydy* | Tarkista nimi `omistaja/repo`. Yksityiset repot tarvitsevat `GITHUB_TOKEN`in. |
| *GitHub hylkäsi pyynnön (HTTP 403/429)* | API-raja (60/tunti ilman tokenia) tai virheellinen token. Odota tai aseta `GITHUB_TOKEN`. |
| *Docker varoittaa "The X variable is not set"* | Compose-arvossa oleva `$` tulkitaan muuttujaksi. Kirjoita `$`:n tilalle `$$`, esim. `ADMIN_PASSWORD`-salasanassa. |

Asetukset, laiterajapinta ja tietoturvahuomiot: ks. [README.md](../README.md).
