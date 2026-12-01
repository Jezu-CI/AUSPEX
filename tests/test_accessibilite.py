"""Accessibilité (WCAG 2.1 AA, issue #35) : contrastes des couleurs propres à Auspex
et formes de la carte, recalculés à chaque modification."""

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PLUGIN = ROOT / "netbox-plugin" / "netbox_auspex"
CARTE_CSS = (PLUGIN / "static" / "netbox_auspex" / "carte.css").read_text(encoding="utf-8")
CARTE_JS = (PLUGIN / "static" / "netbox_auspex" / "carte.js").read_text(encoding="utf-8")
CARTE_HTML = (PLUGIN / "templates" / "netbox_auspex" / "carte.html").read_text(encoding="utf-8")
MFA_HTML = (PLUGIN / "templates" / "netbox_auspex" / "mfa.html").read_text(encoding="utf-8")
BRANDING = (ROOT / "deploy" / "netbox" / "branding" / "auspex.css").read_text(encoding="utf-8")

CLAIR, SOMBRE, SOMBRE_FOND = "#ffffff", "#172024", "#11181b"   # surfaces de NetBox (thème Auspex)


def _lum(h: str) -> float:
    h = h.lstrip("#")
    c = [int(h[i:i + 2], 16) / 255 for i in (0, 2, 4)]
    c = [x / 12.92 if x <= 0.04045 else ((x + 0.055) / 1.055) ** 2.4 for x in c]
    return 0.2126 * c[0] + 0.7152 * c[1] + 0.0722 * c[2]


def contraste(a: str, b: str) -> float:
    la, lb = sorted((_lum(a), _lum(b)), reverse=True)
    return (la + 0.05) / (lb + 0.05)


def test_contraste_formule():
    assert round(contraste("#000000", "#ffffff"), 1) == 21.0
    assert round(contraste("#12805a", "#ffffff"), 2) == 4.93


def test_types_de_la_carte_visibles_sur_les_deux_themes():
    """Élément graphique : 3:1 au moins, sur fond clair comme sombre (WCAG 1.4.11)."""
    couleurs = dict(re.findall(r"\.node\.kind-(\w+) \.dot, [^{]*\{ fill: (#[0-9a-f]{6}); \}", CARTE_CSS))
    assert set(couleurs) == {"server", "workstation", "ot", "network"}
    for k, c in couleurs.items():
        assert contraste(c, CLAIR) >= 3 and contraste(c, SOMBRE) >= 3, (k, c)


def test_types_de_la_carte_pas_par_la_couleur_seule():
    """Chaque type a sa forme (WCAG 1.4.1), la même sur la carte et dans la légende."""
    formes = dict(re.findall(r'(\w+): "(M[^"]+)"', CARTE_JS.split("var SHAPES", 1)[1].split("};", 1)[0]))
    assert set(formes) == {"server", "ot", "network", "other"}
    assert len(set(formes.values())) == len(formes)                  # formes toutes différentes
    for k, d in formes.items():
        assert f'<path d="{d}" class="kind-{k}"/>' in CARTE_HTML, k
    assert 'class="kind-workstation"' in CARTE_HTML and 'class="kind-unknown"' in CARTE_HTML
    assert "KIND_LABELS[kind(n)]" in CARTE_JS                        # type lu par les lecteurs d'écran


def test_texte_d_avertissement_lisible():
    """Texte : 4,5:1 au moins (WCAG 1.4.3)."""
    clair = re.search(r"^\.auspex-panel-warn \{ color: (#[0-9a-f]{6})", CARTE_CSS, re.M).group(1)
    sombre = re.search(r'^\[data-bs-theme="dark"\] \.auspex-panel-warn \{ color: (#[0-9a-f]{6})', CARTE_CSS, re.M).group(1)
    assert contraste(clair, CLAIR) >= 4.5 and contraste(clair, "#f2f5f5") >= 4.5
    assert contraste(sombre, SOMBRE) >= 4.5


def test_contour_des_champs():
    """Contour d'un champ de saisie : 3:1 au moins (WCAG 1.4.11)."""
    clair, sombre = re.findall(r"--field:(#[0-9a-f]{6})", MFA_HTML)
    assert contraste(clair, "#f2f5f5") >= 3 and contraste(sombre, SOMBRE_FOND) >= 3
    assert "border:1px solid var(--field)" in MFA_HTML
    bord = re.search(r"\.ts-control \{\s*border-color: (#[0-9a-f]{6});", BRANDING).group(1)
    assert contraste(bord, SOMBRE_FOND) >= 3 and contraste(bord, SOMBRE) >= 3
