# Projet DIYPG

Projet de l'UE « Projet Avancé » . Le but : recréer, en version simplifiée, un outil de chiffrement comme GPG, basé sur l'algorithme **RSA**.

**Équipe 7 :** Dorian Bousseksou (22108340), Clément Boillat (22103053), Ethan Napoletano (22204019), Tahar Mokhtari (22209563)

---

##  Phase 1

### Sommaire

1. [Petit résumé](#en-bref)
2. [Petit lexique](#lexique)
3. [Démarrer](#demarrer)
4. [Utiliser le programme](#utiliser)
5. [Partie 1.0 – Les clefs RSA](#partie-10)
6. [Partie 1.1 – Chiffrer des octets](#partie-11)
7. [Partie 1.2 – Chiffrer un fichier](#partie-12)
8. [Partie 1.3 – La conversion base64](#partie-13)
9. [Les tests](#tests)
10. [Problèmes trouvés dans le code fourni](#notes)
11. [Organisation des dossiers](#structure)
12. [Exemples d'affichage](#exemples)

---

<a id="en-bref"></a>
### Petit résumé

La phase 1 permet de :

- **fabriquer** une paire de clefs RSA (une publique, une privée) ;
- **chiffrer** un message ou un fichier avec la clef publique ;
- **déchiffrer** avec la clef privée pour retrouver le message d'origine ;
- **convertir** un fichier chiffré en texte lisible (base64) pour pouvoir l'envoyer par mail.

---

<a id="lexique"></a>
### Petit lexique

| Mot | Ce que ça veut dire |
|---|---|
| **Clair** | Le message avant chiffrement, lisible par tout le monde. |
| **Chiffré** | Le message après chiffrement, illisible sans la clef. |
| **Clef publique** | Sert à chiffrer. On peut la donner à n'importe qui. |
| **Clef privée** | Sert à déchiffrer. Elle reste secrète. |
| **N** | Un grand nombre qui est le produit de p et q ( premiers les deux). Il fait partie des deux clefs. |
| **Octet** | Une petite case mémoire qui contient un nombre de 0 à 255. Une lettre = un octet/plusieurs si ya des accents. |
| **Base64** | Une maniere d'écrire des données avec des lettres et des chiffres , pour les copier ou les envoyer par mail. |

**Principe de RSA en une ligne :** chaque nombre `m` du message devient `c = m^E mod N` (chiffrement), et on retrouve `m = c^U mod N` (déchiffrement).

---

<a id="demarrer"></a>
### Démarrer

**Vérifier que tout marche :**

```bash
make clean && make
make test
```

La dernière ligne affichée doit être :
`TOUT EST OK (0 test(s) en echec)`  
De notre coté en ayant tester sur windows(avec ubuntu) et mac, tout les tests passent et fonctionnent sur les deux

À partir de la phase 2, il faut aussi la bibliothèque GMP (voir « Installation (phases 2 à 5) »).

---

<a id="utiliser"></a>
### Utiliser le programme

Commandes disponibles (`max` est la valeur maximale des nombres premiers, 10000 par défaut) :

```bash
./bin/phase1 demo [max]                      # crée et affiche une paire de clefs
./bin/phase1 genkey cles.bin [max]           # crée une paire de clefs et la sauvegarde
./bin/phase1 enc cles.bin clair.txt msg.rsa  # chiffre un fichier
./bin/phase1 dec cles.bin msg.rsa clair.txt  # déchiffre un fichier
./bin/phase1 b64enc msg.rsa msg.b64          # fichier chiffré -> texte base64
./bin/phase1 b64dec msg.b64 msg.rsa          # texte base64 -> fichier chiffré
./bin/phase1 overflow [nb_paires]            # teste les limites de taille des clefs
./bin/phase1 tests [max]                     # lance les tests
```

**Commandes avec `make` :**

| Commande | Effet |
|---|---|
| `make` | compile `bin/phase1`, et aussi `bin/diypg` et `bin/bc` (phases 2 à 5) |
| `make test` | compile et lance les tests |
| `make overflow` | teste les limites de taille des clefs (30 paires par valeur) |
| `make sha_test` | lance le test SHA-256 fourni |
| `make ctrl_c` | compile la démo Ctrl-C fournie (pour la phase 3) |
| `make clean` | supprime les fichiers générés |
| `make help` | affiche toutes les commandes (y compris `run`, `run_bc` et `test_all` des phases suivantes) |

---

<a id="partie-10"></a>
### Partie 1.0 – Les clefs RSA

### Ce qu'on a fait

- **Créer les clefs** (`genKeysSures`) : on choisit deux nombres premiers p et q différents, puis on calcule N = p × q et les deux exposants (E pour chiffrer, U pour déchiffrer).
- **Afficher les clefs** (`printKey`, `printKeyPair`) : E et N s'affichent en hexadécimal.
- **Sauvegarder / recharger** (`saveKeytoFile`, `loadKeytoprog`) : les clefs sont enregistrées dans un fichier. Au rechargement, on obtient une erreur si le fichier est absent ou incomplet.
- **Mesurer la limite de taille** (`testChiffrementOverflow`, `bilanOverflow`) : voir ci-dessous.

### Jusqu'à quelle taille de nombres premiers ça marche ? (MAX_PRIME)

`MAX_PRIME` est la valeur maximale des nombres premiers p et q. Dans le projet, elle vaut **10 000**.

**problème :** l'ordinateur calcule avec des nombres de 64 bits. Quand N est trop grand, une multiplication intermédiaire dépasse ce que 64 bits peuvent contenir, et le déchiffrement donne un mauvais résultat.

**Comment on a fait pour mesuré :** pour chaque valeur de `MAX_PRIME`, on crée 200 paires de clefs. Pour chaque paire, on chiffre puis on déchiffre les 256 valeurs d'octet possibles. Si un seul octet n'est pas retrouvé, la paire est « en échec ».

```bash
./bin/phase1 overflow 200
```

| MAX_PRIME | Paires testées | Paires en échec |
|---:|---:|---:|
| 1 000 | 200 | 0 |
| 10 000 | 200 | 0 |
| 60 000 | 200 | 0 |
| 65 536 | 200 | 0 |
| 70 000 | 200 | 2 |
| 100 000 | 200 | 47 |
| 1 000 000 | 200 | 195 |
| 100 000 000 | 200 | 200 |

**observation :**

- Aucun échec jusqu'à 65 536, les premiers échecs apparaissent vers 70 000.
- Le premier N en échec est 4 309 398 593

**Explication :** le calcul multiplie deux nombres plus petits que N. Le résultat tient dans 64 bits seulement si N ≤ 2^32. Comme N = p × q, c'est garanti tant que p et q sont inférieurs à 65 536 (= 2^16). Un peu au-dessus, ça marche encore parfois, car il faut que p **et** q soient tous les deux proches du maximum pour dépasser 2^32.

**Valeur choisie : 10 000.** Elle est très en dessous de la limite. De plus, p et q sont au moins 17, donc N est toujours supérieur à 255 : un octet est toujours plus petit que N. Pour des clefs plus grandes, il faudra utiliser GMP (phase 2).

### Limites

- Les clefs sont limitées à N ≤ 2^32 à cause des calculs sur 64 bits.
- Le fichier de clefs est une copie brute de la mémoire : il peut ne pas s'ouvrir correctement sur une autre machine.

### Démonstration

1. `make`
2. `./bin/phase1 demo` : crée et affiche une paire de clefs
3. `./bin/phase1 genkey cles.bin` : sauvegarde une paire
4. `./bin/phase1 overflow 200` : lance le bilan

---

<a id="partie-11"></a>
### Partie 1.1 – Chiffrer des octets

### Ce qu'on a fait

- **Chiffrer** (`chiffrer_octets`) : chaque octet `m` du message devient `c = m^E mod N`.
- **Stocker le résultat :** `c` peut dépasser 255, donc il ne tient pas dans un octet. On l'écrit sur **8 octets** (avec `u64_to_bytes`). Le chiffré est donc 8 fois plus long que le message.
- **Déchiffrer** (`dechiffrer_octets`) : on relit les octets par groupes de 8 (avec `bytes_to_u64`), puis on calcule `m = c^U mod N`. La fonction renvoie 0 si la longueur n'est pas un multiple de 8.

### Limites

- Ce n'est pas très sûr : un même octet donne toujours le même chiffré, ce qui permet de deviner le contenu en étudiant les répétitions (c'est annoncé dans le sujet, la phase 2 corrige ça).
- On utilise 8 octets par octet clair alors que 4 suffiraient pour N ≤ 2³². On a préféré ne pas dépendre de la taille de N.

### Démonstration

1. `make test`
2. Regarder la partie `--- chiffrement d'octets ---` : exemple du cours, `"Bonjour"`, caractères accentués, les 256 octets sur 20 paires de clefs.

---

<a id="partie-12"></a>
### Partie 1.2 – Chiffrer un fichier

### Ce qu'on a fait

- **Chiffrer** (`chiffrer_fichier`) : le fichier est lu octet par octet, et 8 octets chiffrés sont écrits pour chaque octet lu.
- **Déchiffrer** (`dechiffrer_fichier`) : le fichier chiffré est lu par blocs de 8 octets, et un octet est écrit pour chaque bloc.
- **Erreurs :** les deux fonctions renvoient 1 si tout s'est bien passé, 0 sinon (fichier introuvable, écriture impossible, fichier chiffré incomplet).

### Limites

- Le fichier chiffré est 8 fois plus gros que l'original.
- Même faiblesse que la partie 1.1 (un même octet donne toujours le même chiffré).

### Démonstration

1. Créer des clefs : `./bin/phase1 genkey cles.bin`
2. Créer un fichier : `echo "Bonjour !" > message.txt`
3. Chiffrer : `./bin/phase1 enc cles.bin message.txt message.rsa`
4. Déchiffrer : `./bin/phase1 dec cles.bin message.rsa message_dec.txt`
5. Comparer : `cmp message.txt message_dec.txt` (aucun message = les fichiers sont identiques)

---

<a id="partie-13"></a>
### Partie 1.3 – La conversion base64

Un fichier chiffré contient des octets quelconques, difficiles à copier ou à envoyer par mail. Le base64 les transforme en texte simple : 3 octets deviennent 4 caractères.

### Ce qu'on a fait

- **Fichier → base64** (`fichier_vers_base64`) : on lit tout le fichier, puis on l'encode.
- **Base64 → fichier** (`base64_vers_fichier`) : on enlève les retours à la ligne de fin de fichier (souvent ajoutés par un éditeur), puis on décode.
- **Vérification :** `echo -n 'Hi!' | base64` donne `SGkh`, comme notre programme.

### Limites

- Le décodage fourni ne repère pas les caractères invalides.
- Le fichier est chargé en entier en mémoire.

### Démonstration

1. Après la démonstration de la partie 1.2 : `./bin/phase1 b64enc message.rsa message.b64`
2. Afficher le résultat : `cat message.b64` (du texte lisible, prêt pour un mail)
3. Revenir au fichier chiffré : `./bin/phase1 b64dec message.b64 message2.rsa`
4. Déchiffrer : `./bin/phase1 dec cles.bin message2.rsa message_dec.txt`, puis comparer avec `message.txt`

---

<a id="tests"></a>
### Les tests

Les tests sont dans `test/tests.c`. On les lance avec `make test`. Chaque test affiche `[OK]` ou `[KO]`, puis un bilan.

### Notre façon de tester

- Vérifier des valeurs connues (exemple du cours : 4 → 31 → 4, et `"Hi!"` → `"SGkh"`).
- Chiffrer puis déchiffrer, et vérifier qu'on retrouve le message de départ.
- Tester les 256 valeurs d'octet et des caractères accentués.
- Répéter avec plusieurs paires de clefs, puisqu'elles sont tirées au hasard.
- Tester les cas d'erreur (fichier inexistant, fichier incomplet, longueur invalide).

### Ce qui est testé

| Partie | Tests |
|---|---|
| **Calculs** | nombres premiers (0, 2, 7, 8, 2047), pgcd, algorithme de Bézout, exemple du cours (4³ mod 33 = 31 et 31⁷ mod 33 = 4) |
| **Clefs** | même N pour les deux clefs, sauvegarde puis rechargement, fichier incomplet ou absent refusé, 50 paires avec p et q premiers et différents |
| **1.1** | exemple du cours, `'A'`, `"Bonjour"`, caractères accentués (2, 3 et 4 octets), les 256 octets sur 20 paires, taille du chiffré, longueur invalide refusée |
| **1.2** | fichier déchiffré identique à l'original, fichier incomplet refusé, fichier inexistant refusé |
| **1.3** | `"Hi!"`, `"f"`, décodage, nombres 32 et 64 bits, paire de clefs, fichier dans les deux sens |

### Ce qui n'est pas testé

- L'affichage des clefs (vérifié à l'œil avec `./bin/phase1 demo`)
- Le déchiffrement avec une mauvaise clef
- Le base64 avec des caractères invalides
- Les très gros fichiers et le disque plein

### Résultat

- **24 tests, 0 échec** avec `MAX_PRIME = 10 000` (chaque test affiche une ligne `[OK]`).
- Avec `./bin/phase1 tests 100000`, certains tests échouent : c'est normal, on dépasse la limite de 65 536.
- Vérification de la mémoire avec `valgrind` : aucune erreur, aucune fuite.
- Vérification avec `-fsanitize=address,undefined` : aucune erreur.

---

<a id="notes"></a>
### Problèmes trouvés dans le code fourni

En testant, on a eu des problemes dans le code fourni. On ne l'a pas modifié et on les contourne dans notre implémentation

| Problème | Notre solution |
|---|---|
| `genereUintRabin` laisse parfois passer des nombres qui ne sont pas premiers (2047, 3277, 4033…), ce qui donne des clefs fausses. | `genKeysSures` vérifie p et q avec `premier()`. |
| `genKeysRabin` arrête le programme si p = q. | `genKeysSures` tire un autre q dans ce cas. |
| Appeler `base64_cleanup` deux fois fait planter le programme. | On ne l'appelle qu'une fois, à la fin du `main`. |
| `base64_encode` ne marque pas la fin du texte. | On utilise toujours la longueur renvoyée. |
| `premier(1)` répond « premier ». | on appelle que sur des nombres ≥ 17. |

---

<a id="structure"></a>
### Organisation des dossiers

Fichiers fournis : `rsa_tools.c`, `bezout.c`, `int2char.c`, `other_base64.c`, `sha256.c`, `sha256_utils.c`, `ctrl_c.c`, `rsa_common_header.h`, `sha256.h`, `sha256_utils.h`, `bc_rsa.h`, `test_sha.c`. Tout le reste a été écrit par nous.

```
.
├── Makefile            # compilation (make, make test_all, make run, make run_bc)
├── README.md           # ce fichier
├── demo.sh             # démonstration de soutenance
├── include/            # fichiers d'en-tête (.h)
│   ├── phase1.h  phase2.h  conversions.h  interprete.h  phase4.h  blockchain.h
│   └── rsa_common_header.h  sha256.h  sha256_utils.h  bc_rsa.h   (fournis)
├── src/
│   ├── phase1.c            # phase 1 : RSA 64 bits, octets, fichiers, base64
│   ├── phase2.c            # phase 2 : GMP, blocs de 4 octets
│   ├── conversions.c       # base64 et clefs publiques
│   ├── interprete.c        # phases 3 et 4 : commandes
│   ├── phase4.c            # phase 4 : empreintes, signatures
│   ├── blockchain.c        # phase 5 : blocs, Merkle, minage, registre
│   ├── main_diypg.c        # programme bin/diypg
│   ├── main_bc.c           # programme bin/bc
│   └── rsa_tools.c bezout.c int2char.c other_base64.c sha256.c sha256_utils.c ctrl_c.c   (fournis)
├── test/               # main.c, tests*.c, tests_phase4.c, tests_phase5.c, test_sha.c
└── docs/               # sujets PDF et livrables
```

---

<a id="exemples"></a>
### Exemples d'affichage

Les clefs sont tirées au hasard : 

**1) Créer une paire de clefs** (`./bin/phase1 demo`)

```console
Cle publique : E = 0x0000000000000005  N = 0x0000000002f32357
Cle privee   : E = 0x00000000025bee0d  N = 0x0000000002f32357
Test chiffrement ( avec MAX_PRIME = 10000) :
...
Tout est OK
```

**2) Chiffrer un fichier, puis le convertir en base64**

```console
$ ./bin/phase1 genkey cles.bin
$ ./bin/phase1 enc cles.bin message.txt message.rsa
$ ls -l message.txt message.rsa
10 message.txt
80 message.rsa
$ ./bin/phase1 b64enc message.rsa message.b64
$ cat message.b64
oaDmAAAAAACjiHQBAAAAAG11RAEAAAAA3r41AQAAAACjiHQBAAAAANjdDgAAAAAA7T8uAAAAAAAAAAACAAAAAKEoVQIAAAAAoIYBAAAAAAA=
```

**3) Retrouver le message d'origine**

```console
$ ./bin/phase1 b64dec message.b64 message2.rsa
$ ./bin/phase1 dec cles.bin message2.rsa message_dec.txt
$ cat message_dec.txt
Bonjour !
```

**4) Limites de taille** (`./bin/phase1 overflow 200`)

```console
Bilan du depassement (octets 0..255, 200 paires par palier)
MAX_PRIME =        1000 :   0 / 200 paires de clefs en echec
MAX_PRIME =       65536 :   0 / 200 paires de clefs en echec
MAX_PRIME =       70000 :   2 / 200 paires de clefs en echec
MAX_PRIME =      100000 :  47 / 200 paires de clefs en echec
MAX_PRIME =   100000000 : 200 / 200 paires de clefs en echec
```

**5) Tests** (`make test`)

```console
===== TESTS PHASE 1 (max_prime = 10000) =====

--- maths ---
[OK] 7 est premier
[OK] 8 n'est pas premier
...
[OK] fichier base64 -> fichier ("Hi!")

===== TOUT EST OK (0 test(s) en echec) =====
```

---

## Installation (phases 2 à 5)

À partir de la phase 2, le projet utilise la bibliothèque **GMP**. Sans elle, la compilation s'arrête sur `gmp.h: No such file or directory`.

```bash
sudo apt install libgmp-dev      # Ubuntu
brew install gmp                 # macOS
make clean && make               # compile bin/diypg, bin/bc et bin/phase1
make test_all                    # lance toutes les suites de tests
```

Le `Makefile` trouve GMP tout seul (`pkg-config`, sinon `brew --prefix gmp`). Si `gmp.h` reste introuvable sur un Mac, ajouter dans `~/.zshrc` : `export CPATH=/opt/homebrew/include` et `export LIBRARY_PATH=/opt/homebrew/lib`.

| Programme | Rôle |
|---|---|
| `bin/diypg` | programme principal : l'interprète de commandes (phases 2, 3 et 4) |
| `bin/bc` | l'autorité de certification : la blockchain (phase 5) |
| `bin/phase1` | programme de la phase 1 (démonstrations et tests) |

**Démonstration complète pour la soutenance** : `./demo.sh` (environ 3 minutes, appuyer sur Entrée entre les étapes). Le script montre le chiffrement, la signature, la détection d'un document modifié, la certification et la blockchain, puis les tentatives de fraude détectées par les tests de la phase 5.

---

## Phase 2 – Chiffrement par blocs de 4 octets avec GMP

### Ce qu'on a fait

- **Calcul avec GMP** (`puissance_mod_n_gmp`, `phase2.c`) : `a^e mod n` est calculé par `mpz_powm`, donc plus aucun dépassement de capacité.
- **Clefs plus grandes** (`genKeysGMP`) : p et q sont choisis entre 70 000 et 2³²−1, donc 2³² < N < 2⁶⁴. Un bloc de 4 octets est donc toujours plus petit que N.
- **Chiffrement par blocs** (`chiffrer_bloc`, `chiffrer_fichier_blocs`) : 4 octets clairs (lus en little endian) deviennent un nombre de 8 octets. Le fichier chiffré commence par la taille du fichier clair, ce qui permet d'enlever le remplissage du dernier bloc.
- **Échange des clefs publiques** (`conversions.c`) : la clef est écrite en base64 avec une empreinte SHA-256, pour vérifier qu'elle n'a pas été modifiée pendant l'envoi par mail.
- **Chiffré ↔ base64** (`binaire_vers_base64`, `base64_vers_binaire`) : lignes de 76 caractères. À la lecture, les espaces sont ignorés et les caractères invalides sont refusés. Les fichiers restent lisibles par `./bin/phase1 b64dec`, qui ignore aussi les retours à la ligne.

### Tests

`make test_phase2` (36 tests) et `make test_conv` (52 tests).

---

## Phase 3 – Interprète de commandes et annuaire

Lancer : `make run` (ou `./bin/diypg`), puis taper `help`.

| Commande | Effet |
|---|---|
| `newkeys <id> <crypt\|sign>` | crée une paire de clefs |
| `listkeys [<id>]`, `show <id> [pub] [priv]`, `rmkeys <id>` | lister, afficher, supprimer |
| `crypt <in> <out> <id>` / `uncrypt <in> <out> <id>` | chiffrer (clef, contact ou `contact/clef`) / déchiffrer |
| `bin-2b64 <in> <out>` / `b64-2bin <in> <out>` | conversions base64 |
| `savepub <id> <fichier>` | exporte la clef publique (base64 + empreinte) |
| `addcontact`, `modifycontact`, `listcontacts`, `addkeys`, `rmcontact`, `rmkeys <contact>/<clef>` | annuaire (V2) |
| `save [<fichier>]` / `load [<fichier>]` | sauvegarde chiffrée par mot de passe, fichier en droits `rw-------` |

**Protection du trousseau :** le fichier est chiffré par un flux dérivé du mot de passe et d'un sel aléatoire (SHA-256). Un mot de passe faux est détecté au chargement.

### Tester l'interprète à la main
On a fait ces tests dans l'ordre pour vérifier que tout fonctionne : 

Dans un terminal, depuis le dossier du projet :

```bash
make
echo "Bonjour le monde" > msg.txt     # fichier d'essai
./bin/diypg
```

Puis, à l'invite `diypg>`, taper les commandes les unes apres les autres pour voir leur effet ! 

```console
diypg> newkeys alice crypt
diypg> newkeys sig sign
diypg> listkeys
diypg> crypt msg.txt msg.enc alice
diypg> uncrypt msg.enc msg.dec alice
diypg> signtext msg.txt sig msg.sig
diypg> verifysign msg.txt msg.sig sig
Signature VALIDE : msg.txt a bien ete signe par sig et n'a pas ete modifie
diypg> show alice pub
diypg> quit
```

Vérification : `cat msg.dec` affiche `Bonjour le monde`. Si on modifie `msg.txt` après la signature (`echo autre > msg.txt`), `verifysign` répond `Signature INVALIDE`. Une commande avec la mauvaise sorte de clef (`crypt` avec une clef `sign`, ou `signtext` avec une clef `crypt`) est refusée. Pour sauvegarder le trousseau : `save` puis `load` (mot de passe demandé a chaque fois ).

**Tests :** `make test_phase3` (60 tests).

---

## Phase 4 – Signatures et empreintes SHA-256

### Principe

- **Signer** : on calcule l'empreinte SHA-256 du fichier (32 octets). Chaque bloc de 4 octets de cette empreinte est transformé avec la **clef privée** de signature (`s = m^U mod N`). La signature (64 octets) est écrite en base64.
- **Vérifier** : avec la **clef publique** du signataire, on retrouve l'empreinte (`m = s^E mod N`), puis on la compare au SHA-256 recalculé du fichier.
- **Signer-chiffrer** : l'empreinte est d'abord chiffrée avec la clef publique de chiffrement du destinataire, puis cette empreinte chiffrée est signée. Seul le destinataire peut la déchiffrer et vérifier le document.
- On utilise toujours **des clefs différentes** pour chiffrer (`crypt`) et pour signer (`sign`), comme le demande le sujet.

### Nouvelles commandes de l'interprète (V1.2)

| Commande | Effet |
|---|---|
| `digest <fichier>` | affiche le SHA-256 d'un fichier (clair ou chiffré) |
| `signtext <in> <keyid> <out>` | signe avec une de mes clefs `sign` ; signature en base64 |
| `verifysign <in> <signature> <id>` | vérifie avec une clef `sign` (la mienne, un contact ou `contact/clef`) |
| `signcrypt <in> <keyid sign> <destinataire> <out>` | empreinte chiffrée pour le destinataire, puis signée |
| `verifyuncrypt <in> <signature> <signataire> <keyid crypt>` | vérifie la signature, déchiffre l'empreinte et la compare au fichier |
| `certify <keyid>` / `revoke <keyid>` | requête à l'autorité de certification, écrite dans `requetes_ac.txt` |

Les clefs de signature des contacts s'ajoutent avec `addkeys` (type `sign`).

### Démonstration

```console
diypg> newkeys signe sign
diypg> signtext rapport.txt signe rapport.sig
diypg> verifysign rapport.txt rapport.sig signe
Signature VALIDE : rapport.txt a bien ete signe par signe et n'a pas ete modifie
```

Si on modifie un seul caractère de `rapport.txt`, la commande affiche `Signature INVALIDE`.

### Tests

`make test_phase4` (51 tests) :
- vecteurs SHA-256 officiels (`"abc"`, fichier vide) ;
- signature et vérification sur 20 paires de clefs ;
- détection d'un document modifié, d'un mauvais signataire et d'une signature altérée ou tronquée ;
- signer-chiffrer ;
- toutes les commandes de l'interprète, contacts compris.

---

## Phase 5 – Registre des clefs publiques par blockchain

Lancer : `make run_bc` (ou `./bin/bc [difficulté]`, 4 par défaut).

### Ce qu'on a fait (`blockchain.c`, structures de `bc_rsa.h`)

- **Genesis** : pas de prédécesseur (hash à zéro), nonce 0, une seule transaction « Genesis », non miné.
- **Transactions** : un utilisateur envoie une requête à l'Institution. Les codes sont `NCK`/`RCK` (déclarer ou révoquer une clef de chiffrement) et `NSK`/`RSK` (clef de signature), avec la clef et l'email de l'émetteur. Chaque requête coûte **10 tokens**. Elle est refusée si le solde est insuffisant, si la clef est déjà déclarée, ou si quelqu'un d'autre que le propriétaire tente de la révoquer. Le `txid` vaut SHA-256(SHA-256(contenu)).
- **File d'attente** : les transactions attendent dans une file (FIFO).
- **Minage** : un mineur tiré au hasard prend jusqu'à `MAXTX−1` transactions et les vérifie. Il ajoute sa rétribution (**5 tokens** payés par l'Institution), calcule la racine de Merkle, puis cherche une nonce qui donne un hash commençant par `difficulté` zéros.
- **Comptes** : 100 tokens par utilisateur et 1000 pour l'Institution, qui encaisse les frais.
- **Arbre de Merkle** : les feuilles sont les txid recalculés ; si leur nombre est impair, on duplique la dernière.
- **Vérification d'intégrité** (`bc_verifier`) :
  - présence du genesis ;
  - hash de chaque bloc et chaînage ;
  - difficulté respectée ;
  - racine de Merkle ;
  - txid de chaque transaction.
- **Recherches** :
  - le propriétaire d'une clef, son email et sa date de création ;
  - si une clef est révoquée ;
  - toutes les clefs d'un utilisateur ;
  - l'affichage d'un bloc ou de toute la chaîne.
- **Lien avec l'interprète** : le menu 10 importe les requêtes `certify` / `revoke` écrites par `bin/diypg`.

### Démonstration

1. Dans `bin/diypg` : `newkeys perso crypt`, puis `certify perso` (donner son email).
2. Dans `bin/bc` :
   - menu 10 : importer les requêtes ;
   - menu 2 : miner ;
   - menu 7 : voir ses clefs ;
   - menu 5 : vérifier l'intégrité.

### Tests

`make test_phase5` (52 tests). Ils couvrent le genesis, Merkle (1, 3 et 4 transactions), le minage, les frais et rétributions, la limite `MAXTX`, le solde épuisé, la déclaration puis la révocation d'une clef, et l'import des requêtes.

Ils simulent aussi ces **attaques**, toutes détectées :
- transaction modifiée ;
- transaction modifiée avec txid recalculé ;
- bloc reminé ;
- bloc supprimé au milieu de la chaîne ;
- genesis altéré.

---

## Comprendre le code et sa structure 

Chaque phase est dans son propre fichier. Pour chaque module, on liste ici l'idée de chacun :

| Fichier | Idée principale | Fonctions à connaître |
|---|---|---|
| `src/phase1.c` | RSA « à la main » sur 64 bits : `c = m^E mod N`, `m = c^U mod N` | `genKeysSures`, `chiffrer_octets`, `bilanOverflow` |
| `src/phase2.c` | même calcul avec GMP, sur des blocs de 4 octets (un bloc < 2³² < N) | `puissance_mod_n_gmp`, `genKeysGMP`, `chiffrer_fichier_blocs` |
| `src/conversions.c` | binaire ↔ base64 et clef publique en texte, avec une empreinte | `binaire_vers_base64`, `sauver_cle_publique` |
| `src/interprete.c` | on lit une ligne, on la coupe en mots, puis on appelle la fonction de la commande | `executer_commande`, `trouver_cle_publique`, `sauver_trousseau` |
| `src/phase4.c` | signer = transformer l'empreinte SHA-256 avec la clef **privée** ; vérifier = la retrouver avec la clef **publique** et la comparer | `digest_fichier`, `signer_digest`, `verifier_digest` |
| `src/blockchain.c` | une liste chaînée de blocs ; chaque bloc contient le hash du précédent, et ses transactions sont scellées par la racine de Merkle | `tx_creer`, `merkle_racine`, `bloc_miner`, `reg_miner`, `bc_verifier` |

**Pourquoi une modification est-elle détectée dans la blockchain ?**
1. Modifier une transaction change son `txid`, donc la racine de Merkle du bloc.
2. La racine de Merkle fait partie du contenu haché : le hash du bloc change.
3. Le bloc suivant contient l'ancien hash : le chaînage est rompu.
4. Pour cacher la fraude, il faudrait reminer ce bloc et tous les suivants.

## Bilan des tests (toutes phases)

| Suite | Commande | Résultat |
|---|---|---|
| Phase 1 | `make test` | 24 tests, 0 échec |
| Conversions base64 / clefs | `make test_conv` | 52 tests, 0 échec |
| Phase 2 (GMP, blocs) | `make test_phase2` | 36 tests, 0 échec |
| Phase 3 (interprète, trousseau) | `make test_phase3` | 60 tests, 0 échec |
| Phase 4 (signatures) | `make test_phase4` | 51 tests, 0 échec |
| Phase 5 (blockchain) | `make test_phase5` | 52 tests, 0 échec |

**Mémoire :** compilation avec `-fsanitize=address,undefined`. Il n'y a aucune fuite ni aucune erreur dans notre code. La seule alerte vient de `sha256.c` (code fourni) : un décalage de bits sur un `int`.

### Organisation des fichiers

Voir la section [Organisation des dossiers](#structure), qui présente le projet complet.
