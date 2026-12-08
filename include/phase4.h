/// \file phase4.h
/// \brief Phase 4 : empreinte SHA-256, signature et verification des fichiers
#ifndef PHASE4_H
#define PHASE4_H

#include "phase2.h"
#include "sha256.h"

#define TAILLE_DIGEST         SHA256_BLOCK_SIZE                 // 32 octets
#define TAILLE_DIGEST_HEX     (2 * SHA256_BLOCK_SIZE + 1)       // 64 caracteres + '\0'
// le digest est traite par blocs de 4 octets, chaque bloc transforme fait 8 octets
#define TAILLE_SIGNATURE      (2 * TAILLE_DIGEST)               // 64 octets
#define TAILLE_DIGEST_CHIFFRE (2 * TAILLE_DIGEST)               // 64 octets
// signer-chiffrer : digest chiffre (64) + signature du digest chiffre (128)
#define TAILLE_SIGNCRYPT      (TAILLE_DIGEST_CHIFFRE + 2 * TAILLE_DIGEST_CHIFFRE)

// requetes envoyees a l'autorite de certification (lues par bin/bc, cf. blockchain.h)
#ifndef FICHIER_REQUETES
#define FICHIER_REQUETES "requetes_ac.txt"
#endif

/* ---------- empreinte ---------- */
int  digest_fichier(const char *fichier, uint8_t digest[TAILLE_DIGEST]);
void digest_vers_hex(const uint8_t digest[TAILLE_DIGEST], char hex[TAILLE_DIGEST_HEX]);

/* ---------- transformation RSA d'un tableau d'octets, par blocs de 4 octets ---------- */
size_t transformer_blocs(const uint8_t *in, size_t len, rsaKey_t cle, uint8_t *out);
size_t retrouver_blocs(const uint8_t *in, size_t len, rsaKey_t cle, uint8_t *out);

/* ---------- signature du digest ---------- */
int signer_digest(const uint8_t digest[TAILLE_DIGEST], rsaKey_t privSign, uint8_t sig[TAILLE_SIGNATURE]);
int verifier_digest(const uint8_t digest[TAILLE_DIGEST], const uint8_t sig[TAILLE_SIGNATURE], rsaKey_t pubSign);

/* ---------- chiffrement du digest ---------- */
int chiffrer_digest(const uint8_t digest[TAILLE_DIGEST], rsaKey_t pubCrypt, uint8_t out[TAILLE_DIGEST_CHIFFRE]);
int dechiffrer_digest(const uint8_t in[TAILLE_DIGEST_CHIFFRE], rsaKey_t privCrypt, uint8_t digest[TAILLE_DIGEST]);

/* ---------- fichiers de signature (base64) ---------- */
int ecrire_base64(const char *fichier, const uint8_t *donnees, size_t n);
int lire_base64(const char *fichier, uint8_t *donnees, size_t n_attendu);

int signer_fichier(const char *fichier, rsaKey_t privSign, const char *fichierSig);
int verifier_signature_fichier(const char *fichier, const char *fichierSig, rsaKey_t pubSign);
int signer_chiffrer_fichier(const char *fichier, rsaKey_t privSign, rsaKey_t pubCryptDest, const char *fichierSig);
int verifier_dechiffrer_fichier(const char *fichier, const char *fichierSig, rsaKey_t pubSign, rsaKey_t privCrypt);

// codes de retour des verifications
#define SIG_VALIDE         1
#define SIG_INVALIDE       0
#define SIG_ERREUR        (-1)
#define SIG_DIGEST_DIFF    2    // signature authentique mais le document a ete modifie

#endif
