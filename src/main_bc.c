/// \file main_bc.c
/// \brief Phase 5 : programme de l'autorite de certification (boucle principale)
/// \author Bousseksou Dorian, Boillat Clement, Napoletano Ethan, Mokhtari Tahar
///
/// Menu : nouvelle transaction (declaration ou revocation de clef), minage par un utilisateur
/// tire au hasard, affichage, verification d'integrite, recherches dans le registre.
/// Option : ./bin/bc [difficulte]   (DIFFICULTY de bc_rsa.h par defaut)

#include "blockchain.h"

FILE *logfp;

static int lire(const char *invite, char *buf, size_t taille){
    printf("%s", invite);
    fflush(stdout);
    if (fgets(buf, (int)taille, stdin) == NULL){
        return 0;
    }
    buf[strcspn(buf, "\r\n")] = '\0';
    return 1;
}

static int lire_entier(const char *invite, int *v){
    char buf[64];
    if (lire(invite, buf, sizeof(buf)) == 0){
        return 0;
    }
    char *fin;
    long x = strtol(buf, &fin, 10);
    if (fin == buf){
        return 0;
    }
    *v = (int)x;
    return 1;
}

static int choisir_utilisateur(void){
    int u;
    char invite[64];
    snprintf(invite, sizeof(invite), "Utilisateur (1 a %d) : ", MAX_USERS);
    if (lire_entier(invite, &u) == 0 || u < 1 || u > MAX_USERS){
        printf("Utilisateur invalide\n");
        return -1;
    }
    return u - 1;
}

static void menu(void){
    printf("\n===== Autorite de certification DIYPG =====\n"
           " 1. nouvelle transaction (NCK, RCK, NSK, RSK)\n"
           " 2. miner un bloc (mineur tire au hasard)\n"
           " 3. afficher la blockchain\n"
           " 4. afficher un bloc\n"
           " 5. verifier l'integrite\n"
           " 6. rechercher le proprietaire d'une clef (date, revocation)\n"
           " 7. lister les clefs d'un utilisateur (compte ou email)\n"
           " 8. afficher les comptes\n"
           " 9. afficher la file d'attente\n"
           "10. importer les requetes de l'interprete (" FICHIER_REQUETES ")\n"
           " 0. quitter\n");
}

int main(int argc, char *argv[]){
    srand((unsigned)time(NULL));
    logfp = stderr;
    int difficulte = DIFFICULTY;
    if (argc > 1){
        difficulte = atoi(argv[1]);
        if (difficulte < 0 || difficulte > 6){
            fprintf(stderr, "difficulte entre 0 et 6\n");
            return 1;
        }
    }

    static Registre r;
    reg_init(&r, difficulte);
    printf("Blockchain initialisee (genesis), difficulte %d\n", difficulte);

    int choix;
    char buf[MAX_BUF];
    char cle[MAX_BUF];
    while (1){
        menu();
        if (lire_entier("Choix : ", &choix) == 0){
            if (feof(stdin)){
                break;
            }
            continue;
        }
        if (choix == 0){
            break;
        }
        switch (choix){
        case 1: {
            int u = choisir_utilisateur();
            if (u < 0) break;
            char code[16];
            if (lire("Code (NCK, RCK, NSK, RSK) : ", code, sizeof(code)) == 0) break;
            if (lire("Clef publique (base64) : ", cle, sizeof(cle)) == 0) break;
            if (lire("Identite (email) : ", buf, sizeof(buf)) == 0) break;
            reg_nouvelle_requete(&r, u, code, cle, buf);
            break;
        }
        case 2: {
            int mineur = rand() % MAX_USERS;
            printf("Mineur tire au hasard : %s\n", r.comptes[mineur].user);
            reg_miner(&r, mineur);
            break;
        }
        case 3:
            bc_afficher(&r.bc);
            break;
        case 4: {
            int n;
            if (lire_entier("Numero du bloc : ", &n) == 0) break;
            Block *b = bc_bloc(&r.bc, n);
            if (b == NULL){
                printf("Pas de bloc %d\n", n);
            } else {
                bloc_afficher(b);
            }
            break;
        }
        case 5:
            bc_verifier(&r.bc, 1);
            break;
        case 6: {
            if (lire("Clef publique (base64) : ", cle, sizeof(cle)) == 0) break;
            InfoCle info = bc_info_cle(&r.bc, cle);
            if (info.etat == CLE_INCONNUE){
                printf("Clef inconnue du registre\n");
                break;
            }
            char date[32];
            strftime(date, sizeof(date), "%d/%m/%Y %H:%M:%S", localtime(&info.creation));
            printf("Proprietaire : %s (%s), clef de type %s, creee le %s (bloc %d)\n",
                   info.proprietaire, info.identite, info.type, date, info.bloc);
            if (info.etat == CLE_REVOQUEE){
                strftime(date, sizeof(date), "%d/%m/%Y %H:%M:%S", localtime(&info.revocation));
                printf("Clef REVOQUEE le %s\n", date);
            } else {
                printf("Clef valide (non revoquee)\n");
            }
            break;
        }
        case 7:
            if (lire("Compte (userN) ou email : ", buf, sizeof(buf)) == 0) break;
            if (bc_cles_de(&r.bc, buf, 1) == 0){
                printf("Aucune clef pour %s\n", buf);
            }
            break;
        case 8:
            reg_afficher_comptes(&r);
            break;
        case 9:
            reg_afficher_file(&r);
            break;
        case 10: {
            int u = choisir_utilisateur();
            if (u < 0) break;
            int nb = reg_importer_requetes(&r, FICHIER_REQUETES, u);
            if (nb >= 0){
                printf("%d requete(s) acceptee(s)\n", nb);
            }
            break;
        }
        default:
            printf("Choix inconnu\n");
        }
    }
    reg_liberer(&r);
    return 0;
}
