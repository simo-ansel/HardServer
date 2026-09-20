# HardServer

Hardening automatizzato per server Linux. Configura OpenSSH, firewall,
protezione dagli attacchi a forza bruta, sorveglianza dei file di sistema e
parametri del kernel, in modo reversibile e senza rischio di perdere
l'accesso al server.

![Bash](https://img.shields.io/badge/Bash-5.0%2B-4EAA25?logo=gnubash&logoColor=white)
![Linux](https://img.shields.io/badge/Linux-Debian%20%7C%20RHEL%20%7C%20Arch-FCC624?logo=linux&logoColor=black)
![ShellCheck](https://img.shields.io/badge/ShellCheck-clean-brightgreen)
![License](https://img.shields.io/badge/License-MIT-blue)

---

## Il problema che risolve

Uno script di hardening può facilmente chiuderti fuori dal tuo stesso server:
basta disabilitare l'autenticazione con password quando non è ancora stata
installata una chiave SSH, e l'accesso è perso in modo definitivo.

HardServer è costruito attorno a tre garanzie:

1. **Non ti chiude fuori.** Prima di toccare SSH verifica che esista una
   chiave utilizzabile. Se non la trova si ferma e spiega come crearla.
2. **Valida prima di applicare.** La configurazione di SSH viene controllata
   con `sshd -t` e, se non è valida, annullata automaticamente.
3. **È reversibile.** Ogni file viene copiato prima della modifica, e
   `--rollback` riporta il sistema allo stato precedente, rimuovendo anche
   i file che non esistevano.

---

## Guida rapida

```bash
git clone https://github.com/USERNAME/hardserver.git   # sostituisci USERNAME
cd hardserver
chmod +x hardserver.sh

# 1. Guarda com'è messo il server adesso (non modifica niente)
sudo ./hardserver.sh --audit

# 2. Configura
cp hardserver.conf.example hardserver.conf
nano hardserver.conf

# 3. Guarda cosa cambierebbe
sudo ./hardserver.sh --dry-run

# 4. Applica
sudo ./hardserver.sh --apply
```

> **Prima del passo 4 su un server remoto**: assicurati di poter accedere
> con una chiave SSH.
> ```bash
> ssh-keygen -t ed25519            # sul TUO computer, se non ne hai già una
> ssh-copy-id utente@server
> ssh utente@server                # deve funzionare senza chiedere la password
> ```
> Dopo l'applicazione, **verifica l'accesso da un secondo terminale prima di
> chiudere la sessione corrente**.

---

## Modalità

| Comando | Cosa fa |
|---|---|
| `--audit` | Esamina il sistema e riporta lo stato di ogni controllo. Non modifica nulla. |
| `--dry-run` | Elenca ogni modifica che verrebbe applicata. |
| `--apply` | Applica l'hardening, con backup di ogni file toccato. |
| `--rollback` | Ripristina l'ultimo backup. |
| `--list-backups` | Elenca i backup disponibili. |
| `--gen-ca [percorso]` | Genera una Certificate Authority SSH. |
| `--help` | Mostra l'elenco delle opzioni. |

---

## Cosa viene applicato

### OpenSSH

Le direttive vengono scritte in `/etc/ssh/sshd_config.d/99-hardserver.conf`,
senza toccare il file principale: per annullare tutto basta eliminare un file.

| Direttiva | Valore | Perché |
|---|---|---|
| `PermitRootLogin` | `no` | root è il primo bersaglio di ogni attacco automatico |
| `PasswordAuthentication` | `no` | le chiavi non sono indovinabili, le password sì |
| `PermitEmptyPasswords` | `no` | — |
| `KbdInteractiveAuthentication` | `no` | altra via d'accesso basata su password |
| `MaxAuthTries` | `3` | riduce i tentativi per connessione |
| `LoginGraceTime` | `30` | chiude le connessioni che restano appese |
| `X11Forwarding` | `no` | inutile su un server |
| `AllowTcpForwarding` | `no` | impedisce di usare il server come ponte |
| `LogLevel` | `VERBOSE` | necessario a Fail2Ban per riconoscere i tentativi |
| `Ciphers`, `KexAlgorithms`, `MACs` | moderni | esclude algoritmi obsoleti |

### Firewall

Politica predefinita: **tutto bloccato in ingresso**, solo le porte indicate
restano aperte. La porta SSH viene aperta *prima* di attivare il firewall,
per non interrompere la sessione in corso.

Usa UFW su Debian/Ubuntu e firewalld su Fedora/RHEL, a seconda di cosa trova.

### Fail2Ban

Blocca gli indirizzi che superano la soglia di tentativi falliti. La
configurazione viene scritta in `jail.local`, non in `jail.conf`, che gli
aggiornamenti del pacchetto sovrascrivono.

Include `ignoreip` per le reti locali: senza, un errore ripetuto dalla
propria rete porta ad autobloccarsi.

Su sistemi senza `/var/log/auth.log` (Arch, Fedora recenti) passa
automaticamente al backend `systemd`.

### Auditd

Sorveglia i file di sistema sensibili. Le regole vengono scritte in
`/etc/audit/rules.d/`, quindi **sopravvivono al riavvio**: quelle impostate
con `auditctl` da riga di comando si perdono.

Oltre ai file configurabili, sorveglia il caricamento dei moduli del kernel.

Per consultare gli eventi:
```bash
sudo ausearch -k hardserver_file
```

### Parametri del kernel

Scritti in `/etc/sysctl.d/99-hardserver.conf`:

- protezione dallo spoofing degli indirizzi (`rp_filter`)
- reindirizzamenti ICMP rifiutati, in entrata e in uscita
- instradamento dall'origine disattivato
- protezione dai SYN flood (`tcp_syncookies`)
- indirizzi del kernel e buffer dei messaggi non leggibili da utenti normali
- protezione dagli attacchi via link simbolici in `/tmp`

### Aggiornamenti automatici

`unattended-upgrades` su Debian/Ubuntu, `dnf-automatic` su Fedora/RHEL,
limitati agli aggiornamenti di sicurezza.

---

## Certificate Authority SSH

Con `authorized_keys` ogni server va aggiornato a mano quando una persona
entra o esce. Con una CA il server si fida di **una sola chiave**: i
certificati firmati valgono ovunque e scadono da soli.

**1. Genera la CA** — sulla tua macchina, non sul server:

```bash
./hardserver.sh --gen-ca ~/.ssh/hardserver_ca
```

Vengono creati `hardserver_ca` (privata) e `hardserver_ca.pub` (pubblica).
La chiave privata non va mai copiata sui server: chi la possiede può
generare certificati validi per qualsiasi utente.

**2. Firma la chiave di un utente:**

```bash
ssh-keygen -s ~/.ssh/hardserver_ca \
           -I "cert-admin" \
           -n admin \
           -V +52w \
           ~/.ssh/id_ed25519.pub
```

`-n` indica per quale utente del server il certificato è valido, `-V` la durata.

**3. Installa la CA sul server**, in `hardserver.conf`:

```bash
SSH_USE_CA=true
SSH_CA_PUBKEY="/root/hardserver_ca.pub"
```

```bash
sudo ./hardserver.sh --apply
```

**4. Collegati:**

```bash
ssh -i ~/.ssh/id_ed25519 admin@server
```

Il certificato viene presentato in automatico se si trova accanto alla chiave
privata con il nome `id_ed25519-cert.pub`.

Lo script rifiuta di installare una chiave privata al posto di quella
pubblica, controllo che evita un errore dalle conseguenze gravi.

---

## Distribuzioni supportate

| Famiglia | Distribuzioni | Firewall | Servizio SSH |
|---|---|---|---|
| Debian | Ubuntu, Debian, Mint, Pop!_OS, Kali | UFW | `ssh` |
| RHEL | Fedora, CentOS, Rocky, AlmaLinux, Oracle | firewalld | `sshd` |
| Arch | Arch, Manjaro, EndeavourOS | UFW o nftables | `sshd` |
| SUSE | openSUSE, SLES | firewalld | `sshd` |

Gestore pacchetti, nome dell'unità SSH, percorsi dei log, firewall e sistema
MAC vengono rilevati all'avvio: non serve configurare nulla a mano.

---

## Se qualcosa va storto

**Non riesco più a collegarmi via SSH**

Dalla console della macchina (accesso fisico, o console della VM/del provider):

```bash
sudo /percorso/hardserver.sh --rollback
sudo systemctl restart sshd     # oppure ssh su Debian/Ubuntu
```

**Voglio annullare solo la configurazione SSH**

```bash
sudo rm /etc/ssh/sshd_config.d/99-hardserver.conf
sudo systemctl restart sshd
```

**Lo script dice che rischio di restare fuori**

È il comportamento corretto: l'utente indicato non ha una chiave SSH.
Installala e riprova:

```bash
ssh-copy-id utente@server
```

**Mi sono bloccato da solo con Fail2Ban**

```bash
sudo fail2ban-client set sshd unbanip TUO_INDIRIZZO_IP
```

Per evitarlo, imposta `FAIL2BAN_IGNORE_IP` con la tua rete.

---

## Struttura del progetto

```
hardserver/
├── hardserver.sh              Entry point: gestisce le modalità
├── hardserver.conf.example    Modello di configurazione
└── lib/
    ├── ui.sh          Output a terminale e registro degli esiti
    ├── distro.sh      Rilevamento distribuzione e percorsi
    ├── preflight.sh   Controlli anti-lockout, eseguiti prima di tutto
    ├── backup.sh      Copie di sicurezza e ripristino
    ├── ssh.sh         Configurazione di OpenSSH e validazione
    ├── ssh_ca.sh      Certificate Authority
    └── services.sh    Firewall, Fail2Ban, auditd, kernel, aggiornamenti
```

Ogni modulo ha una responsabilità sola e comunica tramite funzioni con
prefisso (`ui::`, `distro::`, `ssh::`...). Le funzioni che modificano il
sistema hanno tutte una corrispondente `::audit` che verifica lo stato senza
toccare nulla: è il motivo per cui `--audit` e `--apply` non possono andare
fuori sincrono.

Tutti i file passano `shellcheck -S warning` senza segnalazioni.

---

## Licenza

MIT — vedi [LICENSE](LICENSE).
