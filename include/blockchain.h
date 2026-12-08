/// \file blockchain.h
/// \brief Phase 5 : registre d'authentification des clefs publiques par blockchain
/// Les structures Block, Blockchain, Transaction, Account et Slist viennent de bc_rsa.h (fourni).
#ifndef BLOCKCHAIN_H
#define BLOCKCHAIN_H

#include "bc_rsa.h"

#define NOM_INSTITUTION    "Institution"
#define SOLDE_UTILISATEUR  100       // tokens au depart pour chaque utilisateur
#define SOLDE_INSTITUTION  1000      // tokens au depart pour l'institution
#define FRAIS_TX           10        // N : prix d'une declaration ou d'une revocation
#define RECOMPENSE_MINEUR  5         // n < N : retribution du mineur par l'institution
#define NB_COMPTES         (MAX_USERS + 1)   // MAX_USERS utilisateurs + l'institution
#define INDICE_INSTITUTION MAX_USERS

// types de transactions (evenements du sujet, 3.5.2)
#define TX_NCK     "NCK"      // nouvelle clef de chiffrement
#define TX_RCK     "RCK"      // revocation d'une clef de chiffrement
#define TX_NSK     "NSK"      // nouvelle clef de verification de signature
#define TX_RSK     "RSK"      // revocation d'une clef de verification de signature
#define TX_REWARD  "REWARD"   // retribution du mineur
#define TX_GENESIS "GENESIS"  // unique transaction du bloc genesis

// fichier ou l'interprete (commandes certify et revoke) ecrit ses requetes :
// meme nom et meme valeur que dans phase4.h
#ifndef FICHIER_REQUETES
#define FICHIER_REQUETES "requetes_ac.txt"
#endif

// etat d'une clef dans le registre
#define CLE_INCONNUE  (-1)
#define CLE_VALIDE      0
#define CLE_REVOQUEE    1

// file des transactions en attente de minage
typedef struct {
    Slist *tete;
    Slist *queue;
    int nb;
} FileTx;

// le registre complet : blockchain + comptes + file d'attente
typedef struct {
    Blockchain bc;
    Account comptes[NB_COMPTES];
    FileTx file;
} Registre;

// informations sur une clef retrouvees dans la blockchain
typedef struct {
    int etat;                        // CLE_INCONNUE, CLE_VALIDE ou CLE_REVOQUEE
    char proprietaire[MAX_STRING];   // compte qui l'a declaree
    char identite[MAX_STRING];       // email de l'emetteur
    char type[8];                    // "crypt" ou "sign"
    time_t creation;                 // date de la declaration
    time_t revocation;               // date de la revocation (0 si valide)
    int bloc;                        // numero du bloc de la declaration
} InfoCle;

/* ---------- hash ---------- */
void hash_chaine(const char *texte, char hash[HASHLENGTH]);
int  hash_respecte_difficulte(const char *hash, int difficulte);

/* ---------- listes ---------- */
void slist_ajouter_fin(Slist **liste, void *info);
int  slist_taille(const Slist *liste);

/* ---------- transactions ---------- */
Transaction *tx_creer(const char *emetteur, const char *destinataire, long montant,
                      const char *type, const char *cle, const char *commentaire);
void tx_calculer_id(const Transaction *tx, char txid[HASHLENGTH]);
void tx_liberer(Transaction *tx);
void tx_afficher(const Transaction *tx);

/* ---------- blocs ---------- */
void merkle_racine(const Slist *transactions, char racine[HASHLENGTH]);
void bloc_calculer_hash(const Block *b, char hash[HASHLENGTH]);
void bloc_miner(Block *b, int difficulte);
void bloc_afficher(const Block *b);
Block *bc_bloc(const Blockchain *bc, int index);
Block *bc_dernier_bloc(const Blockchain *bc);

/* ---------- registre ---------- */
void reg_init(Registre *r, int difficulte);
void reg_liberer(Registre *r);
int  reg_indice_compte(const Registre *r, const char *nom);
int  reg_nouvelle_requete(Registre *r, int utilisateur, const char *code,
                          const char *cle, const char *identite);
int  reg_miner(Registre *r, int mineur);
int  reg_importer_requetes(Registre *r, const char *fichier, int utilisateur);
void reg_afficher_comptes(const Registre *r);
void reg_afficher_file(const Registre *r);
void bc_afficher(const Blockchain *bc);

/* ---------- verification d'integrite ---------- */
int  bc_verifier(const Blockchain *bc, int bavard);

/* ---------- recherches ---------- */
InfoCle bc_info_cle(const Blockchain *bc, const char *cle);
int     bc_cles_de(const Blockchain *bc, const char *utilisateur, int afficher);

#endif
