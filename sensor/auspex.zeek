# Configuration Zeek du capteur Auspex.

# Logs en JSON : un enregistrement par ligne, lisible directement par Auspex.
@load policy/tuning/json-logs

# Adresses MAC des deux extrémités dans conn.log (orig_l2_addr, resp_l2_addr) :
# indispensable pour identifier le fabricant d'un automate.
@load policy/protocols/conn/mac-logging

# Paquets installés par zkg (parsers ICSNPP).
@load packages

# Les ports SPAN et les cartes réseau qui délèguent le calcul des sommes de
# contrôle produisent souvent des sommes fausses : ne pas jeter ces paquets.
redef ignore_checksums = T;

# Sujet et émetteur du certificat du serveur dans ssl.log : les équipements
# industriels présentent souvent le certificat par défaut de leur constructeur
# (Moxa, Hirschmann, RUGGEDCOM, Digi… relevés sur captures réelles).
@ifdef ( SSL::log_include_server_certificate_subject_issuer )
redef SSL::log_include_server_certificate_subject_issuer = T;
@endif

# En-tête « Server » des réponses HTTP dans http.log (champ server) : serveurs web
# embarqués des automates, IHM et passerelles.
redef record HTTP::Info += {
    server: string &log &optional;
};

event http_header(c: connection, is_orig: bool, original_name: string, name: string, value: string) &priority=3
    {
    if ( ! is_orig && name == "SERVER" && c?$http )
        c$http$server = value[:200];
    }

# --- Minimisation des données (RGPD, art. 5.1.c ; issue #38) -------------------
# Seuls les journaux lus par Auspex sont écrits : les autres flux de Zeek (DNS,
# SMTP, FTP, Kerberos, fichiers, certificats…) contiennent des données
# personnelles possibles et ne servent pas à l'inventaire. Liste vérifiée par
# tests/test_capteur_journaux.py contre les règles d'identification (rules/).

module Auspex;

export {
    ## Journaux écrits par le capteur (nom du fichier, sans « .log »).
    const journaux: set[string] = {
        # Moteur d'identification : connexions, DHCP (MAC, nom d'hôte), NTLM (nom NetBIOS)
        "conn", "dhcp", "ntlm",
        # Règles IT
        "http", "ssh", "ssl", "snmp",
        # Règles OT (Zeek et parsers ICSNPP)
        "modbus", "s7comm", "s7comm_plus", "dnp3", "cip_identity",
        "bacnet_discovery", "bacnet_property", "omron_fins_general", "omron_fins_detail",
        "hart_ip_universal_commands",
        # Diagnostic du capteur : erreurs de Zeek et des scripts, sans trafic
        "reporter",
    } &redef;

    ## Champs gardés dans http.log : identification du serveur (en-tête Server)
    ## et du client (User-Agent), sans l'adresse demandée, le référent ni les
    ## noms de fichiers.
    const champs_http: set[string] = {
        "ts", "uid", "id.orig_h", "id.orig_p", "id.resp_h", "id.resp_p",
        "trans_depth", "method", "host", "version", "user_agent", "status_code",
        "status_msg", "server", "request_body_len", "response_body_len",
    } &redef;

    ## Champs gardés dans ntlm.log : noms des machines, sans nom d'utilisateur
    ## ni domaine de l'utilisateur.
    const champs_ntlm: set[string] = {
        "ts", "uid", "id.orig_h", "id.orig_p", "id.resp_h", "id.resp_p",
        "hostname", "server_nb_computer_name", "server_dns_computer_name",
        "server_tree_name", "success",
    } &redef;
}

# Journaux en plus, pour des règles maison qui en lisent d'autres :
# AUSPEX_JOURNAUX_EN_PLUS="dns,kerberos" (noms séparés par des virgules ou des espaces).
event zeek_init() &priority=-10
    {
    local garder = copy(journaux);
    local en_plus = split_string(getenv("AUSPEX_JOURNAUX_EN_PLUS"), /[ ,]+/);
    for ( i in en_plus )
        if ( en_plus[i] != "" )
            add garder[en_plus[i]];

    for ( id in Log::active_streams )
        {
        local s = Log::active_streams[id];
        if ( ! s?$path || s$path !in garder )
            Log::disable_stream(id);
        }

    local fh = Log::get_filter(HTTP::LOG, "default");
    fh$include = champs_http;
    Log::add_filter(HTTP::LOG, fh);

    local fn = Log::get_filter(NTLM::LOG, "default");
    fn$include = champs_ntlm;
    Log::add_filter(NTLM::LOG, fn);
    }
