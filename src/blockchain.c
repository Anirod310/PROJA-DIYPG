/// \file blockchain.c
/// \brief Phase 5 : registre d'authentification des clefs publiques par blockchain
/// \author Bousseksou Dorian, Boillat Clement, Napoletano Ethan, Mokhtari Tahar
///
/// Une autorite de certification (l'Institution) tient un registre des clefs publiques.
/// Chaque declaration ou revocation de clef est une transaction facturee FRAIS_TX tokens
/// a l'utilisateur. Les transactions attendent dans une file ; un mineur tire au hasard les
/// regroupe dans un bloc, le mine (proof of work) et recoit RECOMPENSE_MINEUR tokens.
///
/// Securite (document "Blockchain et autorite de certification") :
///   - txid = SHA-256(SHA-256(contenu de la transaction))
///   - la racine de Merkle des txid scelle les transactions du bloc
///   - le hash du bloc couvre son contenu (dont la racine de Merkle et le hash du bloc
///     precedent) et doit commencer par "difficulte" zeros hexadecimaux

#include "blockchain.h"

// hash "precedent" du genesis : 64 zeros
static const char ZEROS[HASHLENGTH] =
    "0000000000000000000000000000000000000000000000000000000000000000";

//Outils :

static void copier_chaine(char *dst, const char *src, size_t taille){
    strncpy(dst, src, taille - 1);
    dst[taille - 1] = '\0';
}

static char *dupliquer(const char *s){
    if (s == NULL){
        return NULL;
    }
    char *copie = malloc(strlen(s) + 1);
    if (copie != NULL){
        strcpy(copie, s);
    }
    return copie;
}

/// SHA-256 d'une chaine, en hexadecimal (64 caracteres + '\0')
void hash_chaine(const char *texte, char hash[HASHLENGTH]){
    sha256ofString((BYTE *)texte, hash);
    hash[HASHLENGTH - 1] = '\0';
}

/// 1 si le hash commence par "difficulte" zeros
int hash_respecte_difficulte(const char *hash, int difficulte){
    for (int i = 0; i < difficulte; i++){
        if (hash[i] != '0'){
            return 0;
        }
    }
    return 1;
}

static void afficher_date(time_t t){
    char texte[32];
    struct tm *tm = localtime(&t);
    strftime(texte, sizeof(texte), "%d/%m/%Y %H:%M:%S", tm);
    printf("%s", texte);
}

//Listes :

/// ajoute un element en fin de liste
void slist_ajouter_fin(Slist **liste, void *info){
    Slist *nouveau = malloc(sizeof(*nouveau));
    assert(nouveau != NULL);
    nouveau->info = info;
    nouveau->next = NULL;
    if (*liste == NULL){
        *liste = nouveau;
        return;
    }
    Slist *p = *liste;
    while (p->next != NULL){
        p = p->next;
    }
    p->next = nouveau;
}

int slist_taille(const Slist *liste){
    int n = 0;
    for (const Slist *p = liste; p != NULL; p = p->next){
        n++;
    }
    return n;
}

//Transactions :

/// renvoie la chaine s, ou "" si s vaut NULL (pour pouvoir l'afficher sans erreur)
static const char *texte_ou_vide(const char *s){
    if (s == NULL){
        return "";
    }
    return s;
}

/// txid = SHA-256(SHA-256(contenu)) : toute modification du contenu change le txid
void tx_calculer_id(const Transaction *tx, char txid[HASHLENGTH]){
    // 1. ecrire tout le contenu de la transaction dans une seule chaine
    char contenu[MAX_BUF];
    snprintf(contenu, sizeof(contenu), "%s|%s|%ld|%ld|%s|%s|%s",
             (const char *)tx->adSender, (const char *)tx->adReceiver, (long)tx->timestamp,
             tx->txAmount, texte_ou_vide(tx->typeTx), texte_ou_vide(tx->Key), tx->comment);
    // 2. hacher deux fois (comme dans Bitcoin)
    char h1[HASHLENGTH];
    hash_chaine(contenu, h1);
    hash_chaine(h1, txid);
}

/// cree une transaction datee de maintenant et calcule son txid
Transaction *tx_creer(const char *emetteur, const char *destinataire, long montant,
                      const char *type, const char *cle, const char *commentaire){
    Transaction *tx = calloc(1, sizeof(*tx));
    assert(tx != NULL);
    copier_chaine((char *)tx->adSender, emetteur, sizeof(tx->adSender));
    copier_chaine((char *)tx->adReceiver, destinataire, sizeof(tx->adReceiver));
    tx->timestamp = time(NULL);
    tx->txAmount = montant;
    tx->typeTx = dupliquer(type);
    tx->Key = dupliquer(cle);
    tx->Signature = NULL;               // verification d'identite hors sujet (document BC 1.1.5)
    copier_chaine(tx->comment, texte_ou_vide(commentaire), sizeof(tx->comment));
    tx_calculer_id(tx, (char *)tx->txid);
    return tx;
}

void tx_liberer(Transaction *tx){
    if (tx == NULL){
        return;
    }
    free(tx->typeTx);
    free(tx->Key);
    free(tx->Signature);
    free(tx);
}

void tx_afficher(const Transaction *tx){
    printf("    [%s] %s -> %s : %ld token(s)", tx->typeTx, tx->adSender, tx->adReceiver, tx->txAmount);
    if (tx->Key != NULL && strlen(tx->Key) > 0){
        printf(", clef %s", tx->Key);
    }
    if (strlen(tx->comment) > 0){
        printf(" (%s)", tx->comment);
    }
    printf("\n      txid %.16s...  ", tx->txid);
    afficher_date(tx->timestamp);
    printf("\n");
}

static void liberer_liste_tx(Slist *liste){
    while (liste != NULL){
        Slist *suivant = liste->next;
        tx_liberer((Transaction *)liste->info);
        free(liste);
        liste = suivant;
    }
}

//Blocs :

/// racine de l'arbre de Merkle des transactions
/// les feuilles sont les txid RECALCULES (une transaction modifiee change donc la racine)
/// si le nombre de hash est impair, le dernier est duplique
void merkle_racine(const Slist *transactions, char racine[HASHLENGTH]){
    int n = slist_taille(transactions);
    if (n == 0){
        hash_chaine("", racine);
        return;
    }
    // 1. les feuilles : un hash (chaine de 64 caracteres) par transaction
    char **niveau = malloc(n * sizeof(char *));
    assert(niveau != NULL);
    int i = 0;
    for (const Slist *p = transactions; p != NULL; p = p->next){
        niveau[i] = malloc(HASHLENGTH);
        assert(niveau[i] != NULL);
        tx_calculer_id((const Transaction *)p->info, niveau[i]);
        i++;
    }
    int nbFeuilles = n;

    // 2. on remonte l'arbre : chaque paire de hash (gauche, droite) donne H(gauche.droite)
    //    les resultats sont ranges au debut du tableau ; a la fin, la racine est dans niveau[0]
    while (n > 1){
        for (i = 0; i < n; i = i + 2){
            char *gauche = niveau[i];
            char *droite = niveau[i];          // nombre impair : le dernier est duplique
            if (i + 1 < n){
                droite = niveau[i + 1];
            }
            char concat[2 * HASHLENGTH];
            snprintf(concat, sizeof(concat), "%s%s", gauche, droite);
            hash_chaine(concat, niveau[i / 2]);
        }
        n = (n + 1) / 2;                       // nombre de hash au niveau suivant
    }
    copier_chaine(racine, niveau[0], HASHLENGTH);

    // 3. liberer la memoire
    for (i = 0; i < nbFeuilles; i++){
        free(niveau[i]);
    }
    free(niveau);
}

/// hash du bloc : couvre l'index, le hash precedent, la date, les transactions (racine de
/// Merkle), le mineur, le commentaire et la nonce
void bloc_calculer_hash(const Block *b, char hash[HASHLENGTH]){
    char contenu[MAX_BUF];
    snprintf(contenu, sizeof(contenu), "%d|%s|%ld|%d|%s|%s|%s|%ld",
             b->index, (const char *)b->previousHash, (long)b->timestamp, b->nbTx,
             (const char *)b->merkleTree, b->minerName, b->comment, b->nonce);
    hash_chaine(contenu, hash);
}

/// minage : on incremente la nonce jusqu'a ce que le hash commence par "difficulte" zeros
void bloc_miner(Block *b, int difficulte){
    b->nonce = 0;
    bloc_calculer_hash(b, (char *)b->blockHash);
    while (hash_respecte_difficulte((char *)b->blockHash, difficulte) == 0){
        b->nonce++;
        bloc_calculer_hash(b, (char *)b->blockHash);
    }
}

void bloc_afficher(const Block *b){
    printf("--- Bloc %d (%s) ---\n", b->index, b->comment);
    printf("  date       : ");
    afficher_date(b->timestamp);
    printf("\n  precedent  : %s\n", b->previousHash);
    printf("  merkle     : %s\n", b->merkleTree);
    printf("  hash       : %s\n", b->blockHash);
    if (strlen(b->minerName) > 0){
        printf("  nonce      : %ld   mineur : %s\n", b->nonce, b->minerName);
    } else {
        printf("  nonce      : %ld   (genesis : pas de mineur)\n", b->nonce);
    }
    printf("  %d transaction(s) :\n", b->nbTx);
    for (const Slist *p = b->transactions; p != NULL; p = p->next){
        tx_afficher((const Transaction *)p->info);
    }
}

/// le bloc numero index, NULL s'il n'existe pas
Block *bc_bloc(const Blockchain *bc, int index){
    for (Slist *p = bc->blocklist; p != NULL; p = p->next){
        Block *b = (Block *)p->info;
        if (b->index == index){
            return b;
        }
    }
    return NULL;
}

Block *bc_dernier_bloc(const Blockchain *bc){
    Slist *p = bc->blocklist;
    if (p == NULL){
        return NULL;
    }
    while (p->next != NULL){
        p = p->next;
    }
    return (Block *)p->info;
}

void bc_afficher(const Blockchain *bc){
    printf("===== Blockchain : %d bloc(s), difficulte %d =====\n", bc->nbBlocks, bc->difficulty);
    for (Slist *p = bc->blocklist; p != NULL; p = p->next){
        bloc_afficher((Block *)p->info);
    }
}

//Registre :

/// genesis : pas de predecesseur (hash a zero), nonce 0, une seule transaction "Genesis",
/// non mine
static Block *creer_genesis(void){
    Block *b = calloc(1, sizeof(*b));
    assert(b != NULL);
    b->index = 0;
    copier_chaine((char *)b->previousHash, ZEROS, HASHLENGTH);
    b->timestamp = time(NULL);
    slist_ajouter_fin(&b->transactions, tx_creer("", "", 0, TX_GENESIS, "", "Genesis"));
    b->nbTx = 1;
    merkle_racine(b->transactions, (char *)b->merkleTree);
    copier_chaine(b->comment, "Genesis", MAX_STRING);
    b->nonce = 0;
    bloc_calculer_hash(b, (char *)b->blockHash);
    return b;
}

/// initialise la blockchain (genesis), les comptes et la file d'attente
void reg_init(Registre *r, int difficulte){
    memset(r, 0, sizeof(*r));
    r->bc.difficulty = difficulte;
    slist_ajouter_fin(&r->bc.blocklist, creer_genesis());
    r->bc.nbBlocks = 1;
    for (int i = 0; i < MAX_USERS; i++){
        snprintf(r->comptes[i].user, MAX_STRING, "user%d", i + 1);
        r->comptes[i].solde = SOLDE_UTILISATEUR;
    }
    copier_chaine(r->comptes[INDICE_INSTITUTION].user, NOM_INSTITUTION, MAX_STRING);
    r->comptes[INDICE_INSTITUTION].solde = SOLDE_INSTITUTION;
}

void reg_liberer(Registre *r){
    Slist *p = r->bc.blocklist;
    while (p != NULL){
        Slist *suivant = p->next;
        Block *b = (Block *)p->info;
        liberer_liste_tx(b->transactions);
        free(b);
        free(p);
        p = suivant;
    }
    r->bc.blocklist = NULL;
    r->bc.nbBlocks = 0;
    liberer_liste_tx(r->file.tete);
    r->file.tete = NULL;
    r->file.queue = NULL;
    r->file.nb = 0;
}

int reg_indice_compte(const Registre *r, const char *nom){
    for (int i = 0; i < NB_COMPTES; i++){
        if (strcmp(r->comptes[i].user, nom) == 0){
            return i;
        }
    }
    return -1;
}

static void file_ajouter(FileTx *f, Transaction *tx){
    Slist *m = malloc(sizeof(*m));
    assert(m != NULL);
    m->info = tx;
    m->next = NULL;
    if (f->queue == NULL){
        f->tete = m;
    } else {
        f->queue->next = m;
    }
    f->queue = m;
    f->nb++;
}

static Transaction *file_retirer(FileTx *f){
    if (f->tete == NULL){
        return NULL;
    }
    Slist *m = f->tete;
    Transaction *tx = (Transaction *)m->info;
    f->tete = m->next;
    if (f->tete == NULL){
        f->queue = NULL;
    }
    free(m);
    f->nb--;
    return tx;
}

//Etat des clefs :

static int est_declaration(const char *type){
    return strcmp(type, TX_NCK) == 0 || strcmp(type, TX_NSK) == 0;
}

static int est_revocation(const char *type){
    return strcmp(type, TX_RCK) == 0 || strcmp(type, TX_RSK) == 0;
}

static const char *type_de_cle(const char *code){
    if (strcmp(code, TX_NCK) == 0 || strcmp(code, TX_RCK) == 0){
        return "crypt";
    }
    return "sign";
}

/// met a jour info avec une transaction (dans l'ordre chronologique)
static void appliquer_tx(InfoCle *info, const Transaction *tx, const char *cle, int bloc){
    if (tx->Key == NULL || strcmp(tx->Key, cle) != 0){
        return;
    }
    if (est_declaration(tx->typeTx) && info->etat == CLE_INCONNUE){
        info->etat = CLE_VALIDE;
        copier_chaine(info->proprietaire, (const char *)tx->adSender, MAX_STRING);
        copier_chaine(info->identite, tx->comment, MAX_STRING);
        copier_chaine(info->type, type_de_cle(tx->typeTx), sizeof(info->type));
        info->creation = tx->timestamp;
        info->bloc = bloc;
    } else if (est_revocation(tx->typeTx) && info->etat == CLE_VALIDE){
        info->etat = CLE_REVOQUEE;
        info->revocation = tx->timestamp;
    }
}

/// recherche une clef dans la blockchain : proprietaire, identite, date, revoquee ou non
InfoCle bc_info_cle(const Blockchain *bc, const char *cle){
    InfoCle info;
    memset(&info, 0, sizeof(info));
    info.etat = CLE_INCONNUE;
    info.bloc = -1;
    for (Slist *p = bc->blocklist; p != NULL; p = p->next){
        Block *b = (Block *)p->info;
        for (Slist *q = b->transactions; q != NULL; q = q->next){
            appliquer_tx(&info, (Transaction *)q->info, cle, b->index);
        }
    }
    return info;
}

/// etat d'une clef en tenant compte aussi des transactions en attente
static InfoCle info_cle_avec_file(const Registre *r, const char *cle){
    InfoCle info = bc_info_cle(&r->bc, cle);
    for (Slist *q = r->file.tete; q != NULL; q = q->next){
        appliquer_tx(&info, (Transaction *)q->info, cle, -1);
    }
    return info;
}

/// liste les clefs declarees par un utilisateur (nom de compte ou email)
/// \returns le nombre de clefs trouvees
int bc_cles_de(const Blockchain *bc, const char *utilisateur, int afficher){
    int nb = 0;
    for (Slist *p = bc->blocklist; p != NULL; p = p->next){
        Block *b = (Block *)p->info;
        for (Slist *q = b->transactions; q != NULL; q = q->next){
            Transaction *tx = (Transaction *)q->info;
            if (est_declaration(tx->typeTx)
                && (strcmp((char *)tx->adSender, utilisateur) == 0 || strcmp(tx->comment, utilisateur) == 0)){
                nb++;
                if (afficher){
                    InfoCle info = bc_info_cle(bc, tx->Key);
                    printf("  %s (%s) declaree le ", tx->Key, info.type);
                    afficher_date(info.creation);
                    if (info.etat == CLE_REVOQUEE){
                        printf(" bloc %d : REVOQUEE\n", info.bloc);
                    } else {
                        printf(" bloc %d : valide\n", info.bloc);
                    }
                }
            }
        }
    }
    return nb;
}

//Requetes et minage :

/// nouvelle transaction d'un utilisateur vers l'Institution (declaration ou revocation)
/// l'operation coute FRAIS_TX tokens, debites tout de suite ; la transaction est mise en file
/// \returns 1 si la requete est acceptee, 0 sinon (message affiche)
int reg_nouvelle_requete(Registre *r, int utilisateur, const char *code,
                         const char *cle, const char *identite){
    if (utilisateur < 0 || utilisateur >= MAX_USERS){
        printf("Utilisateur inconnu\n");
        return 0;
    }
    if (est_declaration(code) == 0 && est_revocation(code) == 0){
        printf("Code inconnu : %s (NCK, RCK, NSK ou RSK)\n", code);
        return 0;
    }
    if (cle == NULL || strlen(cle) == 0 || strlen(cle) >= MAX_STRING || strchr(cle, '|') != NULL){
        printf("Clef invalide\n");
        return 0;
    }
    Account *compte = &r->comptes[utilisateur];
    if (compte->solde < FRAIS_TX){
        printf("%s n'a pas assez de tokens (%u, il en faut %d)\n", compte->user, compte->solde, FRAIS_TX);
        return 0;
    }

    InfoCle info = info_cle_avec_file(r, cle);
    if (est_declaration(code)){
        if (info.etat != CLE_INCONNUE){
            if (info.etat == CLE_VALIDE){
                printf("Clef deja enregistree (valide)\n");
            } else {
                printf("Clef deja enregistree puis revoquee : elle ne peut pas etre reutilisee\n");
            }
            return 0;
        }
    } else {
        if (info.etat != CLE_VALIDE){
            if (info.etat == CLE_INCONNUE){
                printf("Revocation impossible : clef inconnue\n");
            } else {
                printf("Revocation impossible : clef deja revoquee\n");
            }
            return 0;
        }
        if (strcmp(info.proprietaire, compte->user) != 0){
            printf("Revocation refusee : la clef appartient a %s\n", info.proprietaire);
            return 0;
        }
        if (strcmp(info.type, type_de_cle(code)) != 0){
            printf("Revocation refusee : c'est une clef de type %s\n", info.type);
            return 0;
        }
    }

    compte->solde -= FRAIS_TX;
    Transaction *tx = tx_creer(compte->user, NOM_INSTITUTION, FRAIS_TX, code, cle, texte_ou_vide(identite));
    file_ajouter(&r->file, tx);
    printf("Transaction %s de %s mise en file (%d en attente)\n", code, compte->user, r->file.nb);
    return 1;
}

/// le mineur prend au plus MAXTX-1 transactions dans la file, les verifie, ajoute sa
/// retribution, mine le bloc et l'ajoute a la blockchain
/// \returns le numero du nouveau bloc, -1 si rien a miner
int reg_miner(Registre *r, int mineur){
    if (mineur < 0 || mineur >= MAX_USERS){
        return -1;
    }
    if (r->file.nb == 0){
        printf("Aucune transaction en attente\n");
        return -1;
    }
    Block *b = calloc(1, sizeof(*b));
    assert(b != NULL);
    int nbPayees = 0;

    // 1. verifier et prendre les transactions
    while (nbPayees < MAXTX - 1 && r->file.nb > 0){
        Transaction *tx = file_retirer(&r->file);
        char txid[HASHLENGTH];
        tx_calculer_id(tx, txid);
        if (strcmp(txid, (char *)tx->txid) != 0){
            // transaction alteree pendant l'attente : rejetee et remboursee
            printf("Transaction alteree rejetee (%.16s...)\n", tx->txid);
            int i = reg_indice_compte(r, (char *)tx->adSender);
            if (i >= 0){
                r->comptes[i].solde += FRAIS_TX;
            }
            tx_liberer(tx);
            continue;
        }
        slist_ajouter_fin(&b->transactions, tx);
        nbPayees++;
    }
    if (nbPayees == 0){
        free(b);
        return -1;
    }

    // 2. retribution du mineur par l'institution
    Account *inst = &r->comptes[INDICE_INSTITUTION];
    Account *min = &r->comptes[mineur];
    // le numero du bloc est dans le commentaire : deux retributions ne sont jamais identiques
    char motif[MAX_STRING];
    snprintf(motif, sizeof(motif), "retribution du mineur, bloc %d", r->bc.nbBlocks);
    slist_ajouter_fin(&b->transactions,
        tx_creer(NOM_INSTITUTION, min->user, RECOMPENSE_MINEUR, TX_REWARD, "", motif));
    inst->solde += (uint32_t)(nbPayees * FRAIS_TX);   // les frais arrivent a l'institution
    inst->solde -= RECOMPENSE_MINEUR;
    min->solde += RECOMPENSE_MINEUR;

    // 3. construire et miner le bloc
    Block *dernier = bc_dernier_bloc(&r->bc);
    b->index = r->bc.nbBlocks;
    copier_chaine((char *)b->previousHash, (char *)dernier->blockHash, HASHLENGTH);
    b->timestamp = time(NULL);
    b->nbTx = nbPayees + 1;
    merkle_racine(b->transactions, (char *)b->merkleTree);
    copier_chaine(b->minerName, min->user, MAX_STRING);
    snprintf(b->comment, MAX_STRING, "Bloc %d", b->index);
    bloc_miner(b, r->bc.difficulty);

    slist_ajouter_fin(&r->bc.blocklist, b);
    r->bc.nbBlocks++;
    printf("Bloc %d mine par %s (nonce %ld, %d transaction(s))\n", b->index, min->user, b->nonce, b->nbTx);
    return b->index;
}

/// importe les requetes ecrites par l'interprete (commandes certify et revoke)
/// une ligne : CODE;identite;keyid;clef;date. Les frais sont payes par "utilisateur".
/// \returns le nombre de requetes acceptees, -1 si le fichier est illisible
int reg_importer_requetes(Registre *r, const char *fichier, int utilisateur){
    FILE *f = fopen(fichier, "r");
    if (f == NULL){
        perror(fichier);
        return -1;
    }
    char ligne[MAX_BUF];
    int nb = 0;
    while (fgets(ligne, sizeof(ligne), f) != NULL){
        ligne[strcspn(ligne, "\r\n")] = '\0';
        char *code = strtok(ligne, ";");
        char *identite = strtok(NULL, ";");
        char *keyid = strtok(NULL, ";");
        char *cle = strtok(NULL, ";");
        if (code == NULL || identite == NULL || keyid == NULL || cle == NULL){
            continue;                       // ligne incomplete : ignoree
        }
        printf("Requete %s %s (%s) : ", code, keyid, identite);
        nb += reg_nouvelle_requete(r, utilisateur, code, cle, identite);
    }
    fclose(f);
    return nb;
}

void reg_afficher_comptes(const Registre *r){
    printf("Comptes :\n");
    for (int i = 0; i < NB_COMPTES; i++){
        printf("  %-12s %5u token(s)\n", r->comptes[i].user, r->comptes[i].solde);
    }
}

void reg_afficher_file(const Registre *r){
    printf("%d transaction(s) en attente :\n", r->file.nb);
    for (Slist *p = r->file.tete; p != NULL; p = p->next){
        tx_afficher((Transaction *)p->info);
    }
}

//Verification d'integrite :

/// 1 si b est un genesis valide : hash precedent nul, nonce 0, une seule transaction GENESIS
static int genesis_valide(const Block *b){
    if (strcmp((const char *)b->previousHash, ZEROS) != 0){
        return 0;
    }
    if (b->nonce != 0 || b->nbTx != 1 || b->transactions == NULL){
        return 0;
    }
    const Transaction *tx = (const Transaction *)b->transactions->info;
    if (strcmp(tx->typeTx, TX_GENESIS) != 0){
        return 0;
    }
    return 1;
}

static int probleme(int bavard, int bloc, const char *message){
    if (bavard){
        printf("  [ALERTE] bloc %d : %s\n", bloc, message);
    }
    return 0;
}

/// verifie toute la blockchain (document BC, 1.1.6) :
///   verification 1 : le genesis est present, chaque hash est bien celui du contenu, le
///                    chainage est continu et les blocs mines respectent la difficulte
///   verification 2 : la racine de Merkle de chaque bloc correspond a ses transactions
/// \returns 1 si la blockchain est integre, 0 sinon
int bc_verifier(const Blockchain *bc, int bavard){
    int ok = 1;
    const Block *precedent = NULL;
    int index = 0;
    char hash[HASHLENGTH];

    if (bc->blocklist == NULL){
        return probleme(bavard, 0, "blockchain vide (pas de genesis)");
    }
    for (Slist *p = bc->blocklist; p != NULL; p = p->next){
        const Block *b = (const Block *)p->info;

        if (b->index != index){
            ok = probleme(bavard, index, "numero de bloc incorrect (bloc supprime ou insere ?)");
        }
        if (index == 0){
            if (genesis_valide(b) == 0){
                ok = probleme(bavard, 0, "le premier bloc n'est pas un genesis valide");
            }
        } else {
            if (strcmp((const char *)b->previousHash, (const char *)precedent->blockHash) != 0){
                ok = probleme(bavard, index, "chainage rompu (hash precedent incorrect)");
            }
            if (hash_respecte_difficulte((const char *)b->blockHash, bc->difficulty) == 0){
                ok = probleme(bavard, index, "bloc non mine (difficulte non respectee)");
            }
        }
        if (slist_taille(b->transactions) != b->nbTx || b->nbTx > MAXTX){
            ok = probleme(bavard, index, "nombre de transactions incorrect");
        }
        // chaque txid doit correspondre au contenu de sa transaction
        for (Slist *q = b->transactions; q != NULL; q = q->next){
            const Transaction *tx = (const Transaction *)q->info;
            tx_calculer_id(tx, hash);
            if (strcmp(hash, (const char *)tx->txid) != 0){
                ok = probleme(bavard, index, "transaction modifiee (txid incoherent)");
            }
        }
        // verification 2 : Merkle
        merkle_racine(b->transactions, hash);
        if (strcmp(hash, (const char *)b->merkleTree) != 0){
            ok = probleme(bavard, index, "racine de Merkle incorrecte");
        }
        // verification 1 : hash du bloc
        bloc_calculer_hash(b, hash);
        if (strcmp(hash, (const char *)b->blockHash) != 0){
            ok = probleme(bavard, index, "hash du bloc incorrect");
        }
        precedent = b;
        index++;
    }
    if (index != bc->nbBlocks){
        ok = probleme(bavard, index, "nombre de blocs incorrect");
    }
    if (bavard){
        if (ok){
            printf("Bilan d'integrite : %d bloc(s) depuis le genesis : blockchain INTEGRE\n", index);
        } else {
            printf("Bilan d'integrite : %d bloc(s) depuis le genesis : blockchain CORROMPUE\n", index);
        }
    }
    return ok;
}
