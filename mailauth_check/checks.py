"""Contrôle passif de SPF, DMARC et DKIM d'un domaine.

Seuls des enregistrements DNS publics (TXT) sont interrogés : aucune connexion
n'est ouverte vers les serveurs du domaine analysé.
"""
from __future__ import annotations

import base64
import re
from dataclasses import dataclass, field
from typing import Callable, Optional, Sequence

TxtLookup = Callable[[str], "list[str]"]

COMMON_DKIM_SELECTORS = (
    "default", "selector1", "selector2", "google", "k1", "k2", "s1", "s2", "mail", "dkim",
)
SPF_MAX_LOOKUPS = 10
# En dessous de cette taille décodée, une clé RSA publique est très probablement ≤ 1024 bits.
RSA_WEAK_KEY_BYTES = 200

_DOMAIN_RE = re.compile(
    r"^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{1,62}$"
)
_SPF_START_RE = re.compile(r"^v=spf1(\s|$)", re.IGNORECASE)
_DMARC_START_RE = re.compile(r"^v\s*=\s*DMARC1\s*(;|$)", re.IGNORECASE)
_ALL_RE = re.compile(r"^[+?~-]?all$", re.IGNORECASE)


class DnsLookupError(RuntimeError):
    """Le DNS n'a pas pu répondre (timeout, serveurs injoignables) : on ne sait PAS si l'enregistrement existe."""


@dataclass
class Finding:
    severity: str  # "ok" | "info" | "warning" | "critical"
    message: str


@dataclass
class CheckResult:
    name: str
    record: Optional[str] = None
    findings: list[Finding] = field(default_factory=list)

    def add(self, severity: str, message: str) -> None:
        self.findings.append(Finding(severity, message))


def dns_txt_lookup(name: str) -> list[str]:
    """Résout les enregistrements TXT de `name`.

    Liste vide si le nom n'existe pas ou ne publie rien. Lève DnsLookupError si le
    DNS ne répond pas : sans ça, une panne réseau serait rapportée à tort comme
    « aucun SPF / aucun DMARC » (faux positif critique).
    """
    import dns.exception  # importés ici : les tests n'ont pas besoin de dnspython
    import dns.resolver

    resolver = dns.resolver.Resolver()
    resolver.timeout = 3.0
    resolver.lifetime = 3.0
    try:
        answers = resolver.resolve(name, "TXT")
    except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
        return []
    except (dns.resolver.NoNameservers, dns.exception.Timeout) as exc:
        raise DnsLookupError(f"résolution DNS impossible pour {name} : {exc.__class__.__name__}") from None
    return ["".join(part.decode("utf-8", "replace") for part in rdata.strings) for rdata in answers]


def normalize_domain(value: str) -> str:
    domain = value.strip().lower().rstrip(".")
    if not _DOMAIN_RE.match(domain):
        raise ValueError(f"Nom de domaine invalide : {value!r}")
    return domain


def _parse_tags(record: str) -> dict[str, str]:
    tags: dict[str, str] = {}
    for part in record.split(";"):
        key, sep, value = part.partition("=")
        if sep:
            tags[key.strip().lower()] = value.strip()
    return tags


# --- SPF ------------------------------------------------------------------

def _spf_records(txt_records: Sequence[str]) -> list[str]:
    return [r for r in txt_records if _SPF_START_RE.match(r.strip())]


def _spf_lookups(domain: str, lookup: TxtLookup, chain: tuple[str, ...]) -> int:
    """Compte les requêtes DNS que déclenche l'évaluation du SPF de `domain`."""
    if domain in chain or len(chain) > SPF_MAX_LOOKUPS:
        return 0
    records = _spf_records(lookup(domain))
    if not records:
        return 0
    tokens = records[0].split()[1:]
    # RFC 7208 §6.1 : « redirect » est ignoré si l'enregistrement contient un mécanisme « all ».
    has_all = any(_ALL_RE.match(t) for t in tokens)
    total = 0
    for token in tokens:
        mech = token.lstrip("+-~?").lower()
        if mech.startswith("redirect="):
            if not has_all:
                total += 1 + _spf_lookups(mech.split("=", 1)[1], lookup, chain + (domain,))
            continue
        name, _, target = mech.partition(":")
        name = name.split("/")[0]
        if name == "include" and target:
            total += 1 + _spf_lookups(target, lookup, chain + (domain,))
        elif name in ("a", "mx", "ptr", "exists"):
            total += 1
    return total


def check_spf(domain: str, lookup: TxtLookup) -> CheckResult:
    result = CheckResult("SPF")
    records = _spf_records(lookup(domain))
    if not records:
        result.add("critical", "Aucun enregistrement SPF : rien ne limite les serveurs autorisés à envoyer pour ce domaine.")
        return result
    result.record = records[0]
    if len(records) > 1:
        result.add("critical", "Plusieurs enregistrements SPF : invalide (RFC 7208, §4.5), les récepteurs renvoient permerror.")

    tokens = records[0].split()[1:]
    all_token = next((t for t in tokens if _ALL_RE.match(t)), None)
    has_redirect = any(t.lower().startswith("redirect=") for t in tokens)
    if all_token is None:
        if not has_redirect:
            result.add("warning", "Ni « all » ni « redirect » : la politique par défaut est neutre.")
    else:
        qualifier = all_token[0] if all_token[0] in "+?~-" else "+"
        if qualifier == "-":
            result.add("ok", "Politique stricte (-all) : les serveurs non listés sont rejetés.")
        elif qualifier == "~":
            result.add("warning", "Politique souple (~all) : les serveurs non listés sont marqués suspects mais acceptés.")
        elif qualifier == "?":
            result.add("warning", "Politique neutre (?all) : aucune protection effective.")
        else:
            result.add("critical", "Politique « +all » : n'importe quel serveur est autorisé à envoyer pour ce domaine.")

    if any(t.lstrip("+-~?").lower().split(":")[0] == "ptr" for t in tokens):
        result.add("warning", "Mécanisme « ptr » déconseillé (RFC 7208, §5.5) : lent et peu fiable.")

    count = _spf_lookups(domain, lookup, ())
    if count > SPF_MAX_LOOKUPS:
        result.add("critical", f"{count} requêtes DNS (limite : {SPF_MAX_LOOKUPS}, RFC 7208, §4.6.4) : permerror, le SPF sera ignoré.")
    elif count >= SPF_MAX_LOOKUPS - 2:
        result.add("warning", f"{count}/{SPF_MAX_LOOKUPS} requêtes DNS : proche de la limite.")
    else:
        result.add("ok", f"{count}/{SPF_MAX_LOOKUPS} requêtes DNS.")
    return result


# --- DMARC ----------------------------------------------------------------

def check_dmarc(domain: str, lookup: TxtLookup) -> CheckResult:
    result = CheckResult("DMARC")
    records = [r for r in lookup(f"_dmarc.{domain}") if _DMARC_START_RE.match(r.strip())]
    if not records:
        result.add("critical", "Aucun enregistrement DMARC : aucune consigne pour les messages qui échouent SPF et DKIM.")
        return result
    result.record = records[0]
    if len(records) > 1:
        result.add("critical", "Plusieurs enregistrements DMARC : ils sont ignorés par les récepteurs (RFC 7489, §6.6.3).")

    tags = _parse_tags(records[0])
    policy = tags.get("p", "").lower()
    if policy == "reject":
        result.add("ok", "Politique p=reject : les messages usurpés sont rejetés.")
    elif policy == "quarantine":
        result.add("warning", "Politique p=quarantine : les messages usurpés vont en spam, sans être rejetés.")
    elif policy == "none":
        result.add("warning", "Politique p=none : surveillance seule, l'usurpation n'est pas bloquée.")
    else:
        result.add("critical", "Politique p= absente ou invalide : l'enregistrement est inutilisable.")

    pct = tags.get("pct")
    if pct is not None:
        try:
            if int(pct) < 100:
                result.add("warning", f"pct={pct} : la politique ne s'applique qu'à {pct} % des messages.")
        except ValueError:
            result.add("warning", f"pct={pct!r} : valeur invalide.")
    if tags.get("sp", "").lower() == "none" and policy in ("reject", "quarantine"):
        result.add("warning", "sp=none : les sous-domaines ne sont pas protégés.")
    if "rua" not in tags:
        result.add("info", "Pas d'adresse rua : aucun rapport agrégé n'est reçu.")
    return result


# --- DKIM -----------------------------------------------------------------

def check_dkim(domain: str, lookup: TxtLookup, selectors: Optional[Sequence[str]] = None) -> CheckResult:
    result = CheckResult("DKIM")
    found: list[tuple[str, str]] = []
    unanswered: list[str] = []
    for selector in selectors or COMMON_DKIM_SELECTORS:
        try:
            records = lookup(f"{selector}._domainkey.{domain}")
        except DnsLookupError:
            # Un sélecteur qui ne répond pas ne doit pas annuler tout le contrôle.
            unanswered.append(selector)
            continue
        for record in records:
            if re.search(r"\bv=DKIM1\b", record, re.IGNORECASE) or re.search(r"\bp=", record):
                found.append((selector, record))
                break
    if unanswered:
        result.add("info", f"Sélecteur(s) non vérifié(s), DNS sans réponse : {', '.join(unanswered)}.")
    if not found:
        result.add("info", "Aucun sélecteur courant trouvé. Cela ne prouve pas l'absence de DKIM : le sélecteur peut porter un autre nom (option --selector).")
        return result

    result.record = found[0][1]
    for selector, record in found:
        tags = _parse_tags(record)
        key = tags.get("p", "").replace(" ", "")
        if not key:
            # RFC 6376 §3.6.1 : p= vide est la façon normale de retirer un ancien sélecteur.
            result.add("info", f"Sélecteur « {selector} » : clé révoquée (p= vide), normal pour un ancien sélecteur retiré.")
            continue
        kind = tags.get("k", "rsa").lower()
        if kind != "rsa":
            result.add("ok", f"Sélecteur « {selector} » : clé {kind}.")
            continue
        try:
            size = len(base64.b64decode(key + "=" * (-len(key) % 4)))
        except ValueError:
            result.add("warning", f"Sélecteur « {selector} » : clé illisible.")
            continue
        if size < RSA_WEAK_KEY_BYTES:
            result.add("warning", f"Sélecteur « {selector} » : clé RSA probablement ≤ 1024 bits, à renouveler en 2048 bits.")
        else:
            result.add("ok", f"Sélecteur « {selector} » : clé RSA de taille correcte.")
    if all(not _parse_tags(record).get("p", "").strip() for _, record in found):
        result.add("warning", "Seules des clés révoquées ont été trouvées : aucune clé DKIM active parmi les sélecteurs testés.")
    return result


def analyze(domain: str, lookup: TxtLookup = dns_txt_lookup, selectors: Optional[Sequence[str]] = None) -> list[CheckResult]:
    domain = normalize_domain(domain)
    return [check_spf(domain, lookup), check_dmarc(domain, lookup), check_dkim(domain, lookup, selectors)]
