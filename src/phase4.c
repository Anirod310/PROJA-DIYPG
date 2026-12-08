/// \file phase4.c
/// \brief Phase 4 : empreinte SHA-256, signature et verification de fichiers
/// \author Bousseksou Dorian, Boillat Clement, Napoletano Ethan, Mokhtari Tahar
///
/// Principe (sujet, 3.4) :
///   - signer : digest = SHA-256(fichier), puis chaque bloc de 4 octets du digest est
///     "chiffre" avec la clef PRIVEE de signature : s = m^U mod N
///   - verifier : on retrouve le digest avec la clef PUBLIQUE du signataire (m = s^E mod N)
///     et on le compare au SHA-256 recalcule du fichier
///   - signer-chiffrer : le digest est d'abord chiffre avec la clef publique de chiffrement
///     du destinataire, puis ce digest chiffre est signe avec la clef privee de signature
///
/// Les blocs font 4 octets (comme en phase 2) : un bloc est < 2^32 < N, et le resultat
/// tient sur 8 octets (N < 2^64). Un digest de 32 octets donne donc 64 octets.

#include "phase4.h"

//Empreinte :

/// calcule le SHA-256 du contenu d'un fichier (clair ou chiffre)
/// \returns 1 si tout va bien, 0 si le fichier ne peut pas etre lu
int digest_fichier(const char *fichier, uint8_t digest[TAILLE_DIGEST]){
    FILE *f = fopen(fichier, "rb");
    if (f == NULL){
        perror(fichier);
        return 0;
    }
    SHA256_CTX ctx;
    sha256_init(&ctx);
    uint8_t tampon[4096];
    size_t nbLus = fread(tampon, 1, sizeof(tampon), f);
    while (nbLus > 0){
        sha256_update(&ctx, tampon, nbLus);
        nbLus = fread(tampon, 1, sizeof(tampon), f);
    }
    int erreur = ferror(f);
    fclose(f);
    if (erreur){
        fprintf(stderr, "%s : erreur de lecture\n", fichier);
        return 0;
    }
    sha256_final(&ctx, digest);
    return 1;
}

/// ecrit le digest en hexadecimal (64 caracteres + '\0')
void digest_vers_hex(const uint8_t digest[TAILLE_DIGEST], char hex[TAILLE_DIGEST_HEX]){
    for (int i = 0; i < TAILLE_DIGEST; i++){
        sprintf(hex + 2 * i, "%02x", digest[i]);
    }
    hex[2 * TAILLE_DIGEST] = '\0';
}

//Transformation RSA par blocs :

/// applique x -> x^E mod N a chaque bloc de 4 octets de in (len multiple de 4)
/// chaque resultat est ecrit sur 8 octets dans out (out doit faire 2*len octets)
/// \returns la taille ecrite (2*len), 0 en cas d'erreur
size_t transformer_blocs(const uint8_t *in, size_t len, rsaKey_t cle, uint8_t *out){
    if (len % BLOCK_SIZE != 0 || cle.N <= UINT32_MAX){
        return 0;            // il faut N > 2^32 pour qu'un bloc de 4 octets soit < N
    }
    mpz_t res;
    mpz_init(res);
    for (size_t i = 0; i < len / BLOCK_SIZE; i++){
        uint32_t bloc = convert_4byte2int((uint8_t *)in + BLOCK_SIZE * i);
        puissance_mod_n_gmp(res, bloc, cle.E, cle.N);
        u64_to_bytes(mpz_get_u64(res), out + TAILLE_BLOC_CHIFFRE * i);
    }
    mpz_clear(res);
    return 2 * len;
}

/// operation inverse : chaque groupe de 8 octets c donne c^E mod N, qui doit tenir sur 4 octets
/// \returns la taille ecrite (len/2), 0 si len est incorrect ou si un resultat depasse 32 bits
///          (cela arrive quand la clef ne correspond pas)
size_t retrouver_blocs(const uint8_t *in, size_t len, rsaKey_t cle, uint8_t *out){
    if (len % TAILLE_BLOC_CHIFFRE != 0 || cle.N == 0){
        return 0;
    }
    mpz_t res;
    mpz_init(res);
    size_t ok = len / 2;
    for (size_t i = 0; i < len / TAILLE_BLOC_CHIFFRE; i++){
        uint64_t c = bytes_to_u64(in + TAILLE_BLOC_CHIFFRE * i);
        if (c >= cle.N){
            ok = 0;          // valeur impossible avec cette clef
            break;
        }
        puissance_mod_n_gmp(res, c, cle.E, cle.N);
        uint64_t v = mpz_get_u64(res);
        if (v > UINT32_MAX){
            ok = 0;
            break;
        }
        convertInt2uchar((uint32_t)v, out + BLOCK_SIZE * i);
    }
    mpz_clear(res);
    return ok;
}

//Signature du digest :

/// signe un digest avec la clef privee de signature
/// \returns 1 si tout va bien, 0 sinon
int signer_digest(const uint8_t digest[TAILLE_DIGEST], rsaKey_t privSign, uint8_t sig[TAILLE_SIGNATURE]){
    return transformer_blocs(digest, TAILLE_DIGEST, privSign, sig) == TAILLE_SIGNATURE;
}

/// verifie qu'une signature correspond au digest avec la clef publique du signataire
/// \returns 1 si la signature est valide, 0 sinon
int verifier_digest(const uint8_t digest[TAILLE_DIGEST], const uint8_t sig[TAILLE_SIGNATURE], rsaKey_t pubSign){
    uint8_t retrouve[TAILLE_DIGEST];
    if (retrouver_blocs(sig, TAILLE_SIGNATURE, pubSign, retrouve) != TAILLE_DIGEST){
        return 0;
    }
    return memcmp(retrouve, digest, TAILLE_DIGEST) == 0;
}

//Chiffrement du digest :

/// chiffre un digest avec une clef publique de chiffrement
int chiffrer_digest(const uint8_t digest[TAILLE_DIGEST], rsaKey_t pubCrypt, uint8_t out[TAILLE_DIGEST_CHIFFRE]){
    return transformer_blocs(digest, TAILLE_DIGEST, pubCrypt, out) == TAILLE_DIGEST_CHIFFRE;
}

/// dechiffre un digest avec la clef privee de chiffrement correspondante
int dechiffrer_digest(const uint8_t in[TAILLE_DIGEST_CHIFFRE], rsaKey_t privCrypt, uint8_t digest[TAILLE_DIGEST]){
    return retrouver_blocs(in, TAILLE_DIGEST_CHIFFRE, privCrypt, digest) == TAILLE_DIGEST;
}

//Fichiers base64 :

/// ecrit des octets en base64 dans un fichier texte (lignes de 76 caracteres)
/// \returns 1 si tout va bien, 0 sinon
int ecrire_base64(const char *fichier, const uint8_t *donnees, size_t n){
    size_t lg;
    char *texte = base64_encode(donnees, n, &lg);
    if (texte == NULL){
        return 0;
    }
    FILE *f = fopen(fichier, "w");
    if (f == NULL){
        perror(fichier);
        free(texte);
        return 0;
    }
    size_t debut = 0;
    while (debut < lg){
        size_t lgLigne = LARGEUR_LIGNE_B64;
        if (lg - debut < lgLigne){
            lgLigne = lg - debut;            // derniere ligne, plus courte
        }
        fwrite(texte + debut, 1, lgLigne, f);
        fputc('\n', f);
        debut = debut + lgLigne;
    }
    free(texte);
    if (fclose(f) != 0){
        perror(fichier);
        return 0;
    }
    return 1;
}

/// lit un fichier base64 qui doit contenir exactement n_attendu octets
/// (les espaces et retours a la ligne sont ignores)
/// \returns 1 si tout va bien, 0 si le fichier est absent ou incorrect
int lire_base64(const char *fichier, uint8_t *donnees, size_t n_attendu){
    FILE *f = fopen(fichier, "rb");
    if (f == NULL){
        perror(fichier);
        return 0;
    }
    char texte[1024];
    size_t lg = fread(texte, 1, sizeof(texte) - 1, f);
    int trop_long = (fgetc(f) != EOF);
    fclose(f);
    if (trop_long){
        fprintf(stderr, "%s : fichier de signature trop long\n", fichier);
        return 0;
    }
    texte[lg] = '\0';
    lg = enlever_espaces(texte, lg);
    if (lg == 0 || base64_valide(texte, lg) == 0){
        fprintf(stderr, "%s : ce n'est pas du base64 valide\n", fichier);
        return 0;
    }
    size_t nbOctets;
    unsigned char *octets = base64_decode(texte, lg, &nbOctets);
    if (octets == NULL){
        return 0;
    }
    int ok = (nbOctets == n_attendu);
    if (ok){
        memcpy(donnees, octets, n_attendu);
    } else {
        fprintf(stderr, "%s : taille incorrecte (%zu octets au lieu de %zu)\n", fichier, nbOctets, n_attendu);
    }
    free(octets);
    return ok;
}

//Signature de fichiers :

/// signe un fichier : digest SHA-256 signe avec la clef privee, ecrit en base64 dans fichierSig
/// \returns 1 si tout va bien, 0 sinon
int signer_fichier(const char *fichier, rsaKey_t privSign, const char *fichierSig){
    uint8_t digest[TAILLE_DIGEST];
    uint8_t sig[TAILLE_SIGNATURE];
    if (digest_fichier(fichier, digest) == 0 || signer_digest(digest, privSign, sig) == 0){
        return 0;
    }
    return ecrire_base64(fichierSig, sig, TAILLE_SIGNATURE);
}

/// verifie la signature d'un fichier
/// \returns SIG_VALIDE, SIG_INVALIDE, ou SIG_ERREUR (fichier illisible)
int verifier_signature_fichier(const char *fichier, const char *fichierSig, rsaKey_t pubSign){
    uint8_t digest[TAILLE_DIGEST];
    uint8_t sig[TAILLE_SIGNATURE];
    if (digest_fichier(fichier, digest) == 0 || lire_base64(fichierSig, sig, TAILLE_SIGNATURE) == 0){
        return SIG_ERREUR;
    }
    if (verifier_digest(digest, sig, pubSign) == 1){
        return SIG_VALIDE;
    }
    return SIG_INVALIDE;
}

/// signer-chiffrer (points 3 et 4 du cahier des charges) :
///   1. digest du fichier
///   2. digest chiffre avec la clef publique de chiffrement du destinataire
///   3. digest chiffre signe avec la clef privee de signature de l'emetteur
/// le fichier produit contient (en base64) le digest chiffre suivi de sa signature
int signer_chiffrer_fichier(const char *fichier, rsaKey_t privSign, rsaKey_t pubCryptDest, const char *fichierSig){
    uint8_t digest[TAILLE_DIGEST];
    uint8_t paquet[TAILLE_SIGNCRYPT];
    if (digest_fichier(fichier, digest) == 0){
        return 0;
    }
    if (chiffrer_digest(digest, pubCryptDest, paquet) == 0){
        return 0;
    }
    if (transformer_blocs(paquet, TAILLE_DIGEST_CHIFFRE, privSign, paquet + TAILLE_DIGEST_CHIFFRE)
            != 2 * TAILLE_DIGEST_CHIFFRE){
        return 0;
    }
    return ecrire_base64(fichierSig, paquet, TAILLE_SIGNCRYPT);
}

/// verifier et dechiffrer (point 6) :
///   1. la signature du digest chiffre est verifiee avec la clef publique de l'emetteur
///   2. le digest est dechiffre avec ma clef privee de chiffrement
///   3. il est compare au SHA-256 du fichier recu
/// \returns SIG_VALIDE, SIG_INVALIDE (signature fausse ou pas pour moi),
///          SIG_DIGEST_DIFF (signature authentique mais fichier modifie), SIG_ERREUR
int verifier_dechiffrer_fichier(const char *fichier, const char *fichierSig, rsaKey_t pubSign, rsaKey_t privCrypt){
    uint8_t paquet[TAILLE_SIGNCRYPT];
    uint8_t digest[TAILLE_DIGEST];
    if (digest_fichier(fichier, digest) == 0 || lire_base64(fichierSig, paquet, TAILLE_SIGNCRYPT) == 0){
        return SIG_ERREUR;
    }
    // 1. la signature redonne-t-elle le digest chiffre ?
    uint8_t retrouve[TAILLE_DIGEST_CHIFFRE];
    if (retrouver_blocs(paquet + TAILLE_DIGEST_CHIFFRE, 2 * TAILLE_DIGEST_CHIFFRE, pubSign, retrouve)
            != TAILLE_DIGEST_CHIFFRE
        || memcmp(retrouve, paquet, TAILLE_DIGEST_CHIFFRE) != 0){
        return SIG_INVALIDE;
    }
    // 2. dechiffrer le digest
    uint8_t digest_recu[TAILLE_DIGEST];
    if (dechiffrer_digest(paquet, privCrypt, digest_recu) == 0){
        return SIG_INVALIDE;     // le digest n'a pas ete chiffre pour cette clef
    }
    // 3. comparer avec le fichier recu
    if (memcmp(digest_recu, digest, TAILLE_DIGEST) != 0){
        return SIG_DIGEST_DIFF;
    }
    return SIG_VALIDE;
}
