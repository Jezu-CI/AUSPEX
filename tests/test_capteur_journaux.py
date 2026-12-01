"""Minimisation des journaux du capteur (issue #38) : sensor/auspex.zeek n'écrit que
les journaux lus par Auspex, et cette liste suit les règles d'identification."""

import re
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent
ZEEK = (ROOT / "sensor" / "auspex.zeek").read_text(encoding="utf-8")


def _ensemble(nom: str) -> set[str]:
    m = re.search(rf"const {nom}: set\[string\] = \{{(.*?)\}} &redef;", ZEEK, re.S)
    assert m, f"{nom} introuvable dans sensor/auspex.zeek"
    corps = re.sub(r"#[^\n]*", "", m.group(1))
    return set(re.findall(r'"([^"]+)"', corps))


def test_journaux_lus_par_les_regles_sont_ecrits():
    lus = {"conn", "dhcp", "ntlm"}          # moteur (fingerprint/engine.py)
    for f in (ROOT / "rules").glob("*.yaml"):
        data = yaml.safe_load(f.read_text(encoding="utf-8")) or {}
        lus |= {r["log"] for r in data.get("rules") or [] if isinstance(r, dict) and "log" in r}
    manquants = lus - _ensemble("journaux")
    assert not manquants, f"journaux lus par les règles mais coupés sur le capteur : {sorted(manquants)}"


def test_journaux_sensibles_coupes():
    garde = _ensemble("journaux")
    for nom in ("dns", "smtp", "ftp", "rdp", "kerberos", "files", "smb_files", "smb_mapping",
                "x509", "sip", "software", "weird", "notice", "irc", "mysql", "radius"):
        assert nom not in garde, nom


def test_champs_minimaux():
    http, ntlm = _ensemble("champs_http"), _ensemble("champs_ntlm")
    assert {"server", "user_agent", "id.resp_h"} <= http
    assert not http & {"uri", "referrer", "username", "password", "orig_filenames", "resp_filenames"}
    assert {"hostname", "server_nb_computer_name"} <= ntlm
    assert not ntlm & {"username", "domainname"}


def test_desactivation_apres_creation_des_flux():
    # Les flux sont créés en zeek_init (priorité 5 par défaut) : la coupure passe après.
    assert re.search(r"event zeek_init\(\) &priority=-\d+\s*\{\s*local garder", ZEEK)
    assert "Log::disable_stream(id)" in ZEEK
    assert 'getenv("AUSPEX_JOURNAUX_EN_PLUS")' in ZEEK
