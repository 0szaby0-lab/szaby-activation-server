# SZABY aktiváló szerver

Aktiváló kulcsos rendszer a Morphe YouTube reklámblokkoláshoz: akinek adsz egy
kulcsot, az beírja az appba, a szerver eszközhöz köti, és aláírt tokent ad
vissza. Aktiválás nélkül minden reklám megjelenik, mint az alap YouTube-ban.

- **Admin panel:** `/admin` — kulcs létrehozása, visszavonás, eszközök kezelése
- **App API:** `/api/activate`, `/api/validate`, `/api/deactivate`, `/api/public-key`
- **Adatbázis:** Turso (libSQL) élesben, helyi fájl fejlesztéshez
- **Token:** EC P-256 (ES256) aláírás, 30 nap érvényesség + 7 nap offline türelmi idő

---

## 1. Turso adatbázis létrehozása (ingyenes)

1. Regisztrálj / lépj be: https://turso.tech
2. Hozz létre egy adatbázist, pl. `szaby-activation` néven (régió: Frankfurt / `fra`).
3. Másold ki az adatbázis URL-jét — ilyen alakú: `libsql://szaby-activation-....turso.io`
4. Generálj hozzá auth tokent (Database → Tokens → Create token), és másold ki.

## 2. Render szolgáltatás létrehozása (ingyenes)

1. Lépj be: https://render.com
2. **New → Web Service**, és kösd össze ezzel a repóval (vagy töltsd fel a kódot
   egy GitHub repóba, és azt válaszd ki).
3. Beállítások:
   - **Name:** `szaby-activation`
   - **Region:** Frankfurt
   - **Branch:** `main`
   - **Runtime:** Node
   - **Build Command:** `npm install`
   - **Start Command:** `npm start`
   - **Instance Type:** Free
   - **Health Check Path:** `/health`
4. Az **Environment** résznél add meg a környezeti változókat **ebben a sorrendben**:

   | # | Név | Érték |
   |---|------|-------|
   | 1 | `ADMIN_PASSWORD` | Erős, egyedi jelszó az admin panelhez (csak te tudd!) |
   | 2 | `TURSO_DATABASE_URL` | A Turso adatbázis URL-je (`libsql://...`) |
   | 3 | `TURSO_AUTH_TOKEN` | A Turso auth token |
   | 4 | `NODE_ENV` | `production` |

   Opcionális (üresen hagyhatod, a szerver egyszer generálja és az
   adatbázisban őrzi őket, újraindítás után is megmaradnak):
   `SESSION_SECRET`, `KEY_PEPPER`, `SIGNING_PRIVATE_KEY_PEM_B64`.

5. **Create Web Service** — a Render megépíti és elindítja.
6. Ellenőrzés: nyisd meg a `https://<a-szolgaltatasod>.onrender.com/health`
   címet — ezt kell látnod: `{"ok":true}`.
7. Admin panel: `https://<a-szolgaltatasod>.onrender.com/admin` —
   jelentkezz be az `ADMIN_PASSWORD` jelszóval.

> **Fontos a Render ingyenes csomagról:** inaktivitás után a szolgáltatás
> elalszik, az első kérés ~30–60 másodpercig tarthat. Az app tokenje 30 napig
> érvényes + 7 nap türelmi idővel, ezért ez a felhasználóknak nem okoz gondot:
> a reklámblokkolás offline is működik a token lejártáig.

## 3. Kulcs adása valakinek

1. Nyisd meg az admin panelt, jelentkezz be.
2. **Új aktiváló kulcs:** add meg a címkét (kinek adod), az érvényességet
   (pl. 365 nap vagy korlátlan) és a maximális eszközszámot (alap: 1).
3. A létrehozott kulcs (`SZABY-XXXX-XXXX-XXXX-XXXX`) **csak egyszer jelenik
   meg** — másold ki a gombbal, és küldd el annak, akinek szánod.
4. Ha vissza akarod vonni: a kulcsnál **Visszavonás** — a reklámblokkolás a
   következő ellenőrzéskor (legkésőbb a token + türelmi idő lejártakor)
   kikapcsol nála, és minden reklám újra megjelenik.
5. Ha új telefont vett: **Eszközök törlése**, utána ugyanazzal a kulccsal
   aktiválhat az új eszközön.

## 4. Helyi futtatás és teszt

```bash
npm install
npm start          # http://localhost:3000/admin  (jelszó helyben: admin)
npm test           # automata tesztek ideiglenes adatbázissal
```

Helyben nem kell Turso: a szerver fájl-adatbázist használ
(`data/activation.db`). Ha nincs `ADMIN_PASSWORD` beállítva és nem
`production` a környezet, az admin jelszó `admin` (a konzol figyelmeztet).
Élesben (`NODE_ENV=production`) jelszó nélkül az admin bejelentkezés le van tiltva.

Erősebb védelemhez az `ADMIN_PASSWORD` helyett hash-t is megadhatsz:

```bash
npm run hash-password -- "a-jelszavad"   # a kapott értéket tedd ADMIN_PASSWORD_HASH-be
```

## API (az app ezt használja)

| Végpont | Leírás |
|---|---|
| `GET /health` | `{ok:true}` |
| `GET /api/public-key` | `{ok:true, publicKey, algorithm:"ES256"}` — base64 X.509 DER EC P-256 nyilvános kulcs |
| `POST /api/activate` | `{key, installationId, appVersion?, deviceModel?}` → token |
| `POST /api/validate` | `{token, installationId, appVersion?, deviceModel?}` → friss token |
| `POST /api/deactivate` | `{token, installationId}` → eszköz leválasztása |

Sikeres aktiválás/ellenőrzés válasza:

```json
{
  "ok": true,
  "token": "<base64url(payload)>.<base64url(ECDSA DER aláírás)>",
  "publicKey": "<base64 X.509 DER>",
  "expiresAt": "2027-01-13T00:00:00.000Z",
  "graceUntil": "2027-01-20T00:00:00.000Z",
  "key": { "label": "Pisti", "expiresAt": null, "maxDevices": 1 }
}
```

Token payload: `{iss:"szaby-activation", aud:"morphe-youtube-ads", sub:keyId,
installationId, features:["ads"], iat, exp, graceUntil, jti}` (unix másodperc).

Hibák: `{ok:false, error, message}` — `invalid_key`, `key_revoked`,
`key_expired`, `device_limit`, `rate_limited`, `invalid_token`,
`device_not_found`. A `message` magyar, közvetlenül megjeleníthető az appban.

## Biztonsági megjegyzések

- Az aktiváló kulcsok **csak hash-elve** (HMAC-SHA256 + pepper) tárolódnak;
  a nyers kulcsot a szerver sem tudja visszaadni.
- A token-aláíró privát kulcs csak a szerveren van (env vagy adatbázis);
  az appban csak a nyilvános kulcs szerepel.
- Rate limit: aktiválás 10/perc/IP, admin bejelentkezés 5/5 perc/IP.
- Admin munkamenet: aláírt, HttpOnly cookie, 12 óra; a módosító kérésekhez
  `X-Admin-Request: 1` fejléc kell (CSRF védelem).
- Ha megváltoztatod a `KEY_PEPPER` értéket, a meglévő kulcsok érvénytelenné
  válnak. Ha megváltoztatod a `SIGNING_PRIVATE_KEY_PEM_B64` értéket, a kiadott
  tokenek és az appba épített nyilvános kulcs is érvénytelenné válik.
