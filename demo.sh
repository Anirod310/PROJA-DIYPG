#!/bin/bash
# Demonstration DIYPG pour la soutenance (CC4) : environ 3 minutes
#   ./demo.sh          (compile d'abord avec make)
# Etapes : chiffrement, signature, document modifie, signer-chiffrer, certification,
#          blockchain (import, minage, recherche, verification), detection des fraudes
set -e
cd "$(dirname "$0")"
make -s all bin/tests_phase5 ${MAKE_ARGS}
DEMO=demo_tmp
rm -rf "$DEMO" && mkdir "$DEMO" && cd "$DEMO"

pause(){ echo; if [ -z "$DEMO_AUTO" ]; then read -r -p "--- [Entree] pour continuer : $1 ---" _ </dev/tty || true; else echo "===== $1 ====="; fi; echo; }

echo "Lettre confidentielle pour la soutenance DIYPG." > lettre.txt

pause "1. Interprete : clefs, chiffrement et signature"
printf '%s\n' \
  "newkeys perso crypt" "newkeys signe sign" "listkeys" \
  "crypt lettre.txt lettre.rsa perso" "bin-2b64 lettre.rsa lettre.b64" \
  "uncrypt lettre.rsa lettre_dec.txt perso" \
  "digest lettre.txt" \
  "signtext lettre.txt signe lettre.sig" \
  "verifysign lettre.txt lettre.sig signe" \
  "signcrypt lettre.txt signe perso lettre.sc" \
  "verifyuncrypt lettre.txt lettre.sc signe perso" \
  "certify perso" "clement@univ.fr" \
  "certify signe" "clement@univ.fr" \
  "quit" | ../bin/diypg
echo; echo "Fichier dechiffre identique a l'original :"; cmp lettre.txt lettre_dec.txt && echo "  oui"

pause "2. Un document modifie est detecte"
cp lettre.txt lettre_modifiee.txt && echo "(ajout d'une phrase)" >> lettre_modifiee.txt
printf '%s\n' "newkeys signe sign" "signtext lettre.txt signe l.sig" \
  "verifysign lettre_modifiee.txt l.sig signe" "quit" | ../bin/diypg | tail -3

pause "3. Autorite de certification : import des requetes, minage, recherche, verification"
printf '%s\n' 10 2 2 7 clement@univ.fr 8 5 0 | ../bin/bc 4 | grep -v '^ *[0-9]*\. \|=====\|^$'

pause "4. Fraudes : on modifie la blockchain de plusieurs facons, chaque fraude est detectee"
../bin/tests_phase5 2>/dev/null | sed -n '/detection des attaques/,/requetes de/p' | grep '^\[OK\]'

cd .. && rm -rf "$DEMO"
echo; echo "Fin de la demonstration."
