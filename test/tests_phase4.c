/// \file tests_phase4.c
/// \brief tests de la phase 4 : empreinte SHA-256, signatures, signer-chiffrer et commandes
///        de l'interprete (signtext, verifysign, signcrypt, verifyuncrypt, certify, revoke)
/// un test = une verification affichee ([OK] ou [KO])

#include "interprete.h"

FILE *logfp;   // utilise par les fonctions fournies

static int nb_tests = 0;
static int nb_ko = 0;

static void verifier(int condition, const char *nom){
    nb_tests++;
    if (condition){
        printf("[OK] %s\n", nom);
    } else {
        printf("[KO] %s\n", nom);
        nb_ko++;
    }
}

static void ecrire_texte(const char *fichier, const char *texte){
    FILE *f = fopen(fichier, "wb");
    fwrite(texte, 1, strlen(texte), f);
    fclose(f);
}

static int fichier_contient(const char *fichier, const char *texte){
    FILE *f = fopen(fichier, "rb");
    if (f == NULL){
        return 0;
    }
    char contenu[4096];
    size_t lus = fread(contenu, 1, sizeof(contenu) - 1, f);
    fclose(f);
    contenu[lus] = '\0';
    return strstr(contenu, texte) != NULL;
}

/// execute une commande de l'interprete ; reponses = ce que l'utilisateur taperait
static int cmd(trousseau_t *t, const char *commande, const char *reponses){
    char ligne[512];
    strncpy(ligne, commande, sizeof(ligne) - 1);
    ligne[sizeof(ligne) - 1] = '\0';
    FILE *entree = tmpfile();
    fputs(reponses, entree);
    rewind(entree);
    printf("> %s\n", commande);
    int code = executer_commande(t, ligne, entree);
    fclose(entree);
    return code;
}

/* ---------- empreinte ---------- */
static void test_digest(void){
    printf("\n--- empreinte SHA-256 ---\n");
    uint8_t d[TAILLE_DIGEST];
    char hex[TAILLE_DIGEST_HEX];

    ecrire_texte("t4_abc.txt", "abc");
    verifier(digest_fichier("t4_abc.txt", d) == 1, "digest d'un fichier");
    digest_vers_hex(d, hex);
    verifier(strcmp(hex, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad") == 0,
             "SHA-256(\"abc\") = vecteur de reference (FIPS 180-2)");

    ecrire_texte("t4_vide.txt", "");
    digest_fichier("t4_vide.txt", d);
    digest_vers_hex(d, hex);
    verifier(strcmp(hex, "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855") == 0,
             "SHA-256 d'un fichier vide = vecteur de reference");

    verifier(digest_fichier("t4_inexistant.txt", d) == 0, "digest d'un fichier inexistant refuse");
}

/* ---------- signature du digest ---------- */
static void test_signature_digest(void){
    printf("\n--- signature d'un digest ---\n");
    rsaKey_t pubS, privS, pubAutre, privAutre;
    genKeysGMP(&pubS, &privS, MAX_PRIME_GMP);
    genKeysGMP(&pubAutre, &privAutre, MAX_PRIME_GMP);

    uint8_t d[TAILLE_DIGEST], sig[TAILLE_SIGNATURE];
    for (int i = 0; i < TAILLE_DIGEST; i++){
        d[i] = (uint8_t)(rand() % 256);
    }
    verifier(signer_digest(d, privS, sig) == 1, "signer un digest");
    verifier(verifier_digest(d, sig, pubS) == 1, "signature verifiee avec la bonne clef publique");
    verifier(verifier_digest(d, sig, pubAutre) == 0, "signature refusee avec une autre clef publique");

    uint8_t d2[TAILLE_DIGEST];
    memcpy(d2, d, TAILLE_DIGEST);
    d2[5] ^= 1;
    verifier(verifier_digest(d2, sig, pubS) == 0, "signature refusee si le digest change d'un bit");

    sig[10] ^= 1;
    verifier(verifier_digest(d, sig, pubS) == 0, "signature alteree refusee");

    // plusieurs paires de clefs et digests au hasard
    int ok = 1;
    for (int k = 0; k < 20; k++){
        rsaKey_t pub, priv;
        genKeysGMP(&pub, &priv, MAX_PRIME_GMP);
        for (int i = 0; i < TAILLE_DIGEST; i++){
            d[i] = (uint8_t)(rand() % 256);
        }
        if (signer_digest(d, priv, sig) == 0 || verifier_digest(d, sig, pub) == 0){
            ok = 0;
        }
    }
    verifier(ok, "signer puis verifier : 20 paires de clefs, digests au hasard");

    rsaKey_t petite = {5, 1000};
    verifier(signer_digest(d, petite, sig) == 0, "clef trop petite (N <= 2^32) refusee");
}

/* ---------- chiffrement du digest ---------- */
static void test_chiffrement_digest(void){
    printf("\n--- chiffrement d'un digest ---\n");
    rsaKey_t pubC, privC, pubAutre, privAutre;
    genKeysGMP(&pubC, &privC, MAX_PRIME_GMP);
    genKeysGMP(&pubAutre, &privAutre, MAX_PRIME_GMP);
    uint8_t d[TAILLE_DIGEST], c[TAILLE_DIGEST_CHIFFRE], d2[TAILLE_DIGEST];
    for (int i = 0; i < TAILLE_DIGEST; i++){
        d[i] = (uint8_t)i;
    }
    verifier(chiffrer_digest(d, pubC, c) == 1, "chiffrer un digest");
    verifier(dechiffrer_digest(c, privC, d2) == 1 && memcmp(d, d2, TAILLE_DIGEST) == 0,
             "dechiffrer avec la bonne clef privee redonne le digest");
    int retrouve = dechiffrer_digest(c, privAutre, d2) == 1 && memcmp(d, d2, TAILLE_DIGEST) == 0;
    verifier(retrouve == 0, "une autre clef privee ne redonne pas le digest");
}

/* ---------- fichiers ---------- */
static void test_fichiers(void){
    printf("\n--- signature de fichiers ---\n");
    rsaKey_t pubS, privS, pubC, privC, pubX, privX;
    genKeysGMP(&pubS, &privS, MAX_PRIME_GMP);
    genKeysGMP(&pubC, &privC, MAX_PRIME_GMP);
    genKeysGMP(&pubX, &privX, MAX_PRIME_GMP);

    ecrire_texte("t4_doc.txt", "Contrat : Alice doit 10 euros a Bob.\n");
    verifier(signer_fichier("t4_doc.txt", privS, "t4_doc.sig") == 1, "signer un fichier");
    verifier(verifier_signature_fichier("t4_doc.txt", "t4_doc.sig", pubS) == SIG_VALIDE, "signature du fichier valide");
    verifier(verifier_signature_fichier("t4_doc.txt", "t4_doc.sig", pubX) == SIG_INVALIDE, "mauvais signataire detecte");

    ecrire_texte("t4_doc2.txt", "Contrat : Alice doit 99 euros a Bob.\n");
    verifier(verifier_signature_fichier("t4_doc2.txt", "t4_doc.sig", pubS) == SIG_INVALIDE, "document modifie detecte");

    ecrire_texte("t4_faux.sig", "ceci n'est pas du base64 !!!");
    verifier(verifier_signature_fichier("t4_doc.txt", "t4_faux.sig", pubS) == SIG_ERREUR, "fichier de signature invalide refuse");
    ecrire_texte("t4_court.sig", "SGkh");
    verifier(verifier_signature_fichier("t4_doc.txt", "t4_court.sig", pubS) == SIG_ERREUR, "signature de mauvaise taille refusee");
    verifier(verifier_signature_fichier("t4_doc.txt", "t4_absent.sig", pubS) == SIG_ERREUR, "fichier de signature absent refuse");

    // fichier chiffre (phase 2) puis signe
    verifier(chiffrer_fichier_blocs("t4_doc.txt", "t4_doc.rsa", pubC) == 1
             && signer_fichier("t4_doc.rsa", privS, "t4_rsa.sig") == 1
             && verifier_signature_fichier("t4_doc.rsa", "t4_rsa.sig", pubS) == SIG_VALIDE,
             "signature d'un fichier chiffre valide");

    printf("\n--- signer-chiffrer ---\n");
    verifier(signer_chiffrer_fichier("t4_doc.txt", privS, pubC, "t4_sc.sig") == 1, "signcrypt : digest chiffre puis signe");
    verifier(verifier_dechiffrer_fichier("t4_doc.txt", "t4_sc.sig", pubS, privC) == SIG_VALIDE, "verifier puis dechiffrer : valide");
    verifier(verifier_dechiffrer_fichier("t4_doc2.txt", "t4_sc.sig", pubS, privC) == SIG_DIGEST_DIFF, "document modifie detecte apres dechiffrement");
    verifier(verifier_dechiffrer_fichier("t4_doc.txt", "t4_sc.sig", pubX, privC) == SIG_INVALIDE, "mauvais signataire detecte");
    verifier(verifier_dechiffrer_fichier("t4_doc.txt", "t4_sc.sig", pubS, privX) != SIG_VALIDE, "digest non dechiffrable avec une autre clef");
}

/* ---------- interprete ---------- */
static void test_interprete(trousseau_t *t){
    printf("\n--- commandes de l'interprete ---\n");
    remove(FICHIER_REQUETES);
    verifier(cmd(t, "newkeys masign sign", "") == COMMANDE_OK, "newkeys masign sign");
    verifier(cmd(t, "newkeys macrypt crypt", "") == COMMANDE_OK, "newkeys macrypt crypt");
    ecrire_texte("t4_lettre.txt", "Bonjour, ceci est une lettre signee.\n");

    verifier(cmd(t, "digest t4_lettre.txt", "") == COMMANDE_OK, "digest");
    verifier(cmd(t, "digest t4_inexistant.txt", "") == COMMANDE_ERREUR, "digest d'un fichier inexistant");
    verifier(cmd(t, "signtext t4_lettre.txt masign t4_lettre.sig", "") == COMMANDE_OK, "signtext avec une clef sign");
    verifier(cmd(t, "signtext t4_lettre.txt macrypt t4_x.sig", "") == COMMANDE_ERREUR, "signtext avec une clef crypt refuse");
    verifier(cmd(t, "verifysign t4_lettre.txt t4_lettre.sig masign", "") == COMMANDE_OK, "verifysign valide");
    verifier(cmd(t, "verifysign t4_lettre.txt t4_lettre.sig macrypt", "") == COMMANDE_ERREUR, "verifysign avec une clef crypt refuse");
    ecrire_texte("t4_lettre_modif.txt", "Bonjour, ceci est une lettre MODIFIEE.\n");
    verifier(cmd(t, "verifysign t4_lettre_modif.txt t4_lettre.sig masign", "") == COMMANDE_ERREUR, "verifysign detecte une modification");

    // la clef publique de signature d'un contact (gestion des clefs sign dans l'annuaire)
    verifier(cmd(t, "savepub masign t4_pubsign.txt", "") == COMMANDE_OK, "savepub de la clef de signature");
    verifier(cmd(t, "addcontact alice", "Durand\nAlice\ncollegue\n") == COMMANDE_OK, "addcontact alice");
    verifier(cmd(t, "addkeys alice", "asign\nsign\nt4_pubsign.txt\n") == COMMANDE_OK, "addkeys : clef sign pour alice");
    verifier(cmd(t, "verifysign t4_lettre.txt t4_lettre.sig alice", "") == COMMANDE_OK, "verifysign avec la clef sign d'un contact");
    verifier(cmd(t, "verifysign t4_lettre.txt t4_lettre.sig alice/asign", "") == COMMANDE_OK, "verifysign avec contact/clef");

    verifier(cmd(t, "signcrypt t4_lettre.txt masign macrypt t4_lettre.sc", "") == COMMANDE_OK, "signcrypt");
    verifier(cmd(t, "verifyuncrypt t4_lettre.txt t4_lettre.sc masign macrypt", "") == COMMANDE_OK, "verifyuncrypt valide");
    verifier(cmd(t, "verifyuncrypt t4_lettre_modif.txt t4_lettre.sc masign macrypt", "") == COMMANDE_ERREUR, "verifyuncrypt detecte une modification");
    verifier(cmd(t, "signcrypt t4_lettre.txt macrypt macrypt t4_y.sc", "") == COMMANDE_ERREUR, "signcrypt avec une clef crypt pour signer refuse");

    verifier(cmd(t, "certify masign", "alice@exemple.fr\n") == COMMANDE_OK, "certify (requete NSK)");
    verifier(cmd(t, "certify macrypt", "alice@exemple.fr\n") == COMMANDE_OK, "certify (requete NCK)");
    verifier(cmd(t, "revoke masign", "alice@exemple.fr\n") == COMMANDE_OK, "revoke (requete RSK)");
    verifier(fichier_contient(FICHIER_REQUETES, "NSK;alice@exemple.fr;masign;")
             && fichier_contient(FICHIER_REQUETES, "NCK;alice@exemple.fr;macrypt;")
             && fichier_contient(FICHIER_REQUETES, "RSK;alice@exemple.fr;masign;"),
             "requetes ecrites pour l'autorite de certification");
    verifier(cmd(t, "certify inconnue", "x@y.fr\n") == COMMANDE_ERREUR, "certify d'une clef inconnue refuse");
    verifier(cmd(t, "certify masign", "\n") == COMMANDE_ERREUR, "identite vide refusee");
}

int main(void){
    srand((unsigned)time(NULL));
    logfp = stderr;
    static trousseau_t t;
    init_trousseau(&t);

    printf("===== TESTS PHASE 4 =====\n");
    test_digest();
    test_signature_digest();
    test_chiffrement_digest();
    test_fichiers();
    test_interprete(&t);

    if (nb_ko == 0){
        printf("\n===== TOUT EST OK (%d tests) =====\n", nb_tests);
    } else {
        printf("\n===== ECHEC : %d test(s) sur %d en echec =====\n", nb_ko, nb_tests);
    }
    const char *temporaires[] = {"t4_abc.txt", "t4_vide.txt", "t4_doc.txt", "t4_doc2.txt", "t4_doc.sig",
        "t4_faux.sig", "t4_court.sig", "t4_doc.rsa", "t4_rsa.sig", "t4_sc.sig", "t4_lettre.txt",
        "t4_lettre.sig", "t4_lettre_modif.txt", "t4_pubsign.txt", "t4_lettre.sc", "t4_x.sig", "t4_y.sc",
        FICHIER_REQUETES};
    for (size_t i = 0; i < sizeof(temporaires) / sizeof(temporaires[0]); i++){
        remove(temporaires[i]);
    }
    base64_cleanup();
    return nb_ko != 0;
}
