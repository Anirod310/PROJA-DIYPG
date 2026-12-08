/// \file tests_phase5.c
/// \brief tests de la phase 5 : blockchain (genesis, Merkle, minage, file, comptes, registre
///        des clefs, verification d'integrite et detection des attaques)
/// un test = une verification affichee ([OK] ou [KO])

#include "blockchain.h"

FILE *logfp;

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

#define DIFF_TEST 3     // difficulte reduite pour que les tests soient rapides

static void test_outils(void){
    printf("\n--- hash et Merkle ---\n");
    char h[HASHLENGTH];
    hash_chaine("abc", h);
    verifier(strcmp(h, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad") == 0, "SHA-256(\"abc\")");
    verifier(hash_respecte_difficulte("000abc", 3) == 1 && hash_respecte_difficulte("00abc", 3) == 0, "critere de difficulte");

    // Merkle : 1, 3 et 4 transactions
    Slist *l = NULL;
    Transaction *t1 = tx_creer("a", "b", 1, TX_NCK, "k1", "");
    Transaction *t2 = tx_creer("a", "b", 2, TX_NCK, "k2", "");
    Transaction *t3 = tx_creer("a", "b", 3, TX_NCK, "k3", "");
    Transaction *t4 = tx_creer("a", "b", 4, TX_NCK, "k4", "");
    char racine[HASHLENGTH], h12[HASHLENGTH], h34[HASHLENGTH], h33[HASHLENGTH], attendu[HASHLENGTH], buf[2 * HASHLENGTH];

    slist_ajouter_fin(&l, t1);
    merkle_racine(l, racine);
    verifier(strcmp(racine, (char *)t1->txid) == 0, "Merkle d'une seule transaction = son txid");

    slist_ajouter_fin(&l, t2);
    slist_ajouter_fin(&l, t3);
    merkle_racine(l, racine);
    snprintf(buf, sizeof(buf), "%s%s", t1->txid, t2->txid); hash_chaine(buf, h12);
    snprintf(buf, sizeof(buf), "%s%s", t3->txid, t3->txid); hash_chaine(buf, h33);
    snprintf(buf, sizeof(buf), "%s%s", h12, h33); hash_chaine(buf, attendu);
    verifier(strcmp(racine, attendu) == 0, "Merkle de 3 transactions (la derniere est dupliquee)");

    slist_ajouter_fin(&l, t4);
    merkle_racine(l, racine);
    snprintf(buf, sizeof(buf), "%s%s", t3->txid, t4->txid); hash_chaine(buf, h34);
    snprintf(buf, sizeof(buf), "%s%s", h12, h34); hash_chaine(buf, attendu);
    verifier(strcmp(racine, attendu) == 0, "Merkle de 4 transactions = H(H(h1.h2).H(h3.h4))");

    t2->txAmount = 999;            // alteration d'une transaction
    merkle_racine(l, h);
    verifier(strcmp(h, racine) != 0, "une transaction modifiee change la racine de Merkle");

    while (l != NULL){
        Slist *s = l->next;
        tx_liberer((Transaction *)l->info);
        free(l);
        l = s;
    }
}

static void test_registre(Registre *r){
    printf("\n--- initialisation ---\n");
    reg_init(r, DIFF_TEST);
    Block *g = bc_bloc(&r->bc, 0);
    verifier(r->bc.nbBlocks == 1 && g != NULL, "la blockchain contient le genesis");
    char zeros[HASHLENGTH];
    memset(zeros, '0', HASHLENGTH - 1);
    zeros[HASHLENGTH - 1] = '\0';
    verifier(g->nonce == 0 && g->nbTx == 1 && strcmp((char *)g->previousHash, zeros) == 0,
             "genesis : hash precedent nul, nonce 0, une transaction");
    verifier(strcmp(((Transaction *)g->transactions->info)->comment, "Genesis") == 0, "transaction \"Genesis\"");
    verifier(r->comptes[0].solde == SOLDE_UTILISATEUR && r->comptes[INDICE_INSTITUTION].solde == SOLDE_INSTITUTION,
             "comptes : 100 tokens par utilisateur, 1000 pour l'institution");
    verifier(bc_verifier(&r->bc, 1) == 1, "blockchain initiale integre");

    printf("\n--- transactions et file ---\n");
    verifier(reg_nouvelle_requete(r, 0, TX_NCK, "CLEcryptUser1", "user1@ex.fr") == 1, "user1 declare une clef de chiffrement (NCK)");
    verifier(r->comptes[0].solde == SOLDE_UTILISATEUR - FRAIS_TX, "user1 est debite de N tokens");
    verifier(r->file.nb == 1, "la transaction est en file");
    verifier(reg_nouvelle_requete(r, 1, TX_NCK, "CLEcryptUser1", "x@ex.fr") == 0, "clef deja declaree refusee");
    verifier(reg_nouvelle_requete(r, 0, TX_NSK, "CLEsignUser1", "user1@ex.fr") == 1, "user1 declare une clef de signature (NSK)");
    verifier(reg_nouvelle_requete(r, 1, TX_RCK, "CLEcryptUser1", "x@ex.fr") == 0, "revocation par un autre utilisateur refusee");
    verifier(reg_nouvelle_requete(r, 0, TX_RCK, "CLEsignUser1", "user1@ex.fr") == 0, "RCK sur une clef de signature refusee");
    verifier(reg_nouvelle_requete(r, 0, "XYZ", "k", "") == 0, "code inconnu refuse");
    verifier(reg_nouvelle_requete(r, 0, TX_RCK, "inconnue", "") == 0, "revocation d'une clef inconnue refusee");

    printf("\n--- minage ---\n");
    uint32_t avant_inst = r->comptes[INDICE_INSTITUTION].solde;
    uint32_t avant_mineur = r->comptes[2].solde;
    int n = reg_miner(r, 2);
    Block *b1 = bc_bloc(&r->bc, 1);
    verifier(n == 1 && r->bc.nbBlocks == 2 && b1 != NULL, "bloc 1 mine et ajoute");
    verifier(hash_respecte_difficulte((char *)b1->blockHash, DIFF_TEST), "le hash du bloc respecte la difficulte");
    verifier(strcmp((char *)b1->previousHash, (char *)g->blockHash) == 0, "chainage avec le genesis");
    verifier(b1->nbTx == 3 && r->file.nb == 0, "2 transactions + la retribution du mineur, file videe");
    verifier(r->comptes[2].solde == avant_mineur + RECOMPENSE_MINEUR, "le mineur recoit n tokens");
    verifier(r->comptes[INDICE_INSTITUTION].solde == avant_inst + 2 * FRAIS_TX - RECOMPENSE_MINEUR,
             "l'institution encaisse les frais et paie le mineur");
    verifier(reg_miner(r, 2) == -1, "rien a miner si la file est vide");

    // plus de transactions que MAXTX : le reste attend le bloc suivant
    char cle[32];
    for (int i = 0; i < 6; i++){
        snprintf(cle, sizeof(cle), "CLE_u4_%d", i);
        reg_nouvelle_requete(r, 3, TX_NCK, cle, "user4@ex.fr");
    }
    reg_miner(r, 0);
    verifier(bc_dernier_bloc(&r->bc)->nbTx == MAXTX && r->file.nb == 6 - (MAXTX - 1),
             "un bloc contient au plus MAXTX transactions");
    reg_miner(r, 1);
    verifier(r->file.nb == 0 && r->bc.nbBlocks == 4, "les transactions restantes vont dans le bloc suivant");

    // solde insuffisant : user4 a paye 6 x 10 tokens
    int acceptees = 0;
    for (int i = 0; i < 10; i++){
        snprintf(cle, sizeof(cle), "CLE_u4_bis_%d", i);
        acceptees += reg_nouvelle_requete(r, 3, TX_NSK, cle, "user4@ex.fr");
    }
    verifier(acceptees == 4 && r->comptes[3].solde == 0, "plus de requete quand le solde est epuise");
    reg_miner(r, 4);

    printf("\n--- registre des clefs ---\n");
    InfoCle info = bc_info_cle(&r->bc, "CLEcryptUser1");
    verifier(info.etat == CLE_VALIDE && strcmp(info.proprietaire, "user1") == 0
             && strcmp(info.identite, "user1@ex.fr") == 0 && strcmp(info.type, "crypt") == 0 && info.bloc == 1,
             "proprietaire, identite, type et bloc d'une clef");
    verifier(info.creation > 0, "date de creation de la clef");
    verifier(bc_info_cle(&r->bc, "pas_dans_le_registre").etat == CLE_INCONNUE, "clef inconnue");
    verifier(bc_cles_de(&r->bc, "user1", 0) == 2 && bc_cles_de(&r->bc, "user4@ex.fr", 0) == 10,
             "toutes les clefs d'un utilisateur (compte ou email)");
    verifier(reg_nouvelle_requete(r, 0, TX_RCK, "CLEcryptUser1", "user1@ex.fr") == 1, "user1 revoque sa clef");
    verifier(bc_info_cle(&r->bc, "CLEcryptUser1").etat == CLE_VALIDE, "toujours valide tant que la revocation n'est pas minee");
    reg_miner(r, 0);
    info = bc_info_cle(&r->bc, "CLEcryptUser1");
    verifier(info.etat == CLE_REVOQUEE && info.revocation >= info.creation, "clef revoquee apres minage");
    verifier(reg_nouvelle_requete(r, 0, TX_NCK, "CLEcryptUser1", "user1@ex.fr") == 0, "une clef revoquee ne peut pas etre redeclaree");
    verifier(bc_verifier(&r->bc, 1) == 1, "blockchain integre apres plusieurs blocs");
}

static void test_attaques(Registre *r){
    printf("\n--- detection des attaques ---\n");
    Block *b1 = bc_bloc(&r->bc, 1);
    Transaction *tx = (Transaction *)b1->transactions->info;

    long montant = tx->txAmount;
    tx->txAmount = 0;
    verifier(bc_verifier(&r->bc, 1) == 0, "transaction modifiee detectee");
    tx->txAmount = montant;
    verifier(bc_verifier(&r->bc, 0) == 1, "integre apres restauration");

    char sauve[HASHLENGTH];
    strcpy(sauve, (char *)tx->Key);
    tx->Key[0] = 'X';
    tx_calculer_id(tx, (char *)tx->txid);           // l'attaquant recalcule aussi le txid
    verifier(bc_verifier(&r->bc, 1) == 0, "transaction modifiee avec txid recalcule : Merkle detecte");
    strcpy(tx->Key, sauve);
    tx_calculer_id(tx, (char *)tx->txid);

    // l'attaquant recalcule aussi Merkle et remine le bloc : le chainage le trahit
    tx->txAmount = 1;
    tx_calculer_id(tx, (char *)tx->txid);
    merkle_racine(b1->transactions, (char *)b1->merkleTree);
    bloc_miner(b1, r->bc.difficulty);
    verifier(bc_verifier(&r->bc, 1) == 0, "bloc remine : chainage rompu avec le bloc suivant");
    tx->txAmount = montant;
    tx_calculer_id(tx, (char *)tx->txid);
    merkle_racine(b1->transactions, (char *)b1->merkleTree);
    // remettre le bloc d'origine : meme contenu, donc le minage retrouve la meme nonce et le meme hash
    bloc_miner(b1, r->bc.difficulty);
    verifier(bc_verifier(&r->bc, 0) == 1, "integre apres restauration");

    // supprimer un bloc au milieu
    Slist *avant = r->bc.blocklist->next;            // maillon du bloc 1
    Slist *supprime = avant->next;                   // maillon du bloc 2
    avant->next = supprime->next;
    r->bc.nbBlocks--;
    verifier(bc_verifier(&r->bc, 1) == 0, "bloc supprime au milieu de la chaine detecte");
    avant->next = supprime;
    r->bc.nbBlocks++;
    verifier(bc_verifier(&r->bc, 0) == 1, "integre apres remise du bloc");

    // genesis remplace
    Block *g = bc_bloc(&r->bc, 0);
    g->nonce = 1;
    verifier(bc_verifier(&r->bc, 1) == 0, "genesis altere detecte");
    g->nonce = 0;
    verifier(bc_verifier(&r->bc, 0) == 1, "integre apres restauration du genesis");
}

static void test_import(Registre *r){
    printf("\n--- requetes de l'interprete ---\n");
    FILE *f = fopen("t5_requetes.txt", "w");
    fprintf(f, "NCK;bob@ex.fr;boulot;AQABAAAAAABBkb4qjh68Cg==;1764547200\n");
    fprintf(f, "NSK;bob@ex.fr;signe;AQABAAAAAAA7d1Xh9tWxBg==;1764547200\n");
    fprintf(f, "ligne incomplete\n");
    fprintf(f, "RSK;bob@ex.fr;signe;AQABAAAAAAA7d1Xh9tWxBg==;1764547300\n");
    fclose(f);
    verifier(reg_importer_requetes(r, "t5_requetes.txt", 4) == 3, "3 requetes importees (ligne incomplete ignoree)");
    reg_miner(r, 1);
    verifier(bc_info_cle(&r->bc, "AQABAAAAAABBkb4qjh68Cg==").etat == CLE_VALIDE
             && bc_info_cle(&r->bc, "AQABAAAAAAA7d1Xh9tWxBg==").etat == CLE_REVOQUEE,
             "declaration et revocation importees puis minees");
    verifier(reg_importer_requetes(r, "t5_absent.txt", 4) == -1, "fichier de requetes absent");
    verifier(bc_verifier(&r->bc, 1) == 1, "bilan final : blockchain integre depuis le genesis");
    remove("t5_requetes.txt");
}


int main(void){
    srand((unsigned)time(NULL));
    logfp = stderr;
    static Registre r;

    printf("===== TESTS PHASE 5 =====\n");
    test_outils();
    test_registre(&r);
    test_attaques(&r);
    test_import(&r);
    reg_liberer(&r);

    if (nb_ko == 0){
        printf("\n===== TOUT EST OK (%d tests) =====\n", nb_tests);
    } else {
        printf("\n===== ECHEC : %d test(s) sur %d en echec =====\n", nb_ko, nb_tests);
    }
    return nb_ko != 0;
}
