# monECC — Correction complète (TP MonECC)


## 1) Rappel du sujet (résumé)

- Courbe elliptique sur \(\mathbb{F}_{101}\) :
  \[
  y^2 = x^3 + 35x + 3 \pmod{101}
  \]
- Point de base : **P = (2, 9)**
- À implémenter (sans lib ECC) :
  - addition de points (P+Q)
  - doublement (2P)
  - multiplication scalaire (kP) avec double-and-add
- Génération de clés :
  - clé privée : `base64(k)`
  - clé publique : `base64("Qx;Qy")`
  - headers exacts :
    - `---begin monECC private key---`
    - `---begin monECC public key---`
    - `---end monECC key---`

## 2) Schéma de chiffrement utilisé (fonctionnel)

Le PDF décrit une idée de secret partagé type Diffie-Hellman.  
Pour qu’un destinataire puisse déchiffrer, il faut que le cryptogramme transporte le **point éphémère**.

On applique donc un **ECIES-like minimal** :

1. L’expéditeur tire un aléa éphémère `r`.
2. `R = rP` (point transmis dans le cryptogramme)
3. `S = rQb` (secret partagé)
4. KDF : `SHA-256("Sx;Sy")`
   - `iv = digest[0:16]`
   - `key = digest[16:32]` (AES-128)
5. Chiffrement : **AES-CBC + PKCS7**
6. Format du cryptogramme :
   ```
   base64("Rx;Ry") : base64(ciphertext)
   ```

Déchiffrement (côté destinataire) :
- `S = kR` (car `kR = k(rP) = r(kP) = rQb`)

## 3) Contenu de l’archive

- `monecc.py` : le programme principal
- `requirements.txt` : dépendances Python
- `README.md` : ce fichier

## 4) Prérequis

- Python 3.10+ recommandé
- Installer la dépendance `cryptography`

### Installation
Dans le dossier de l’archive :

```bash
python -m venv .venv
# Linux/Mac
source .venv/bin/activate
# Windows (PowerShell)
# .venv\Scripts\Activate.ps1

pip install -r requirements.txt
```

## 5) Comment tester (pas à pas)

### A) Générer une paire de clés

```bash
python monecc.py keygen
```

Cela crée :
- `monECC.priv`
- `monECC.pub`

Options utiles :
- Préfixe de fichiers :
  ```bash
  python monecc.py keygen -f alice
  # -> alice.priv / alice.pub
  ```
- Plage aléatoire :
  ```bash
  python monecc.py keygen -s 5000
  ```

### B) Chiffrer un message (pour la clé publique)

```bash
python monecc.py crypt monECC.pub "Bonjour ECC"
```

Le programme affiche une ligne (cryptogramme) du type :
```
AAAA...:BBBB...
```

### C) Déchiffrer (avec la clé privée)

Copiez-collez **exactement** la ligne sortie à l’étape B :

```bash
python monecc.py decrypt monECC.priv "AAAA...:BBBB..."
```

Résultat attendu :
```
Bonjour ECC
```

Bon test !
