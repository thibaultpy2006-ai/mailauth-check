# mailauth-check

Outil en ligne de commande qui contrôle la configuration **SPF**, **DMARC** et **DKIM** d'un domaine, uniquement à partir de ses enregistrements DNS publics (requêtes TXT). Aucun paquet n'est envoyé vers les serveurs du domaine : l'analyse est passive.

## Ce qui est vérifié

| Contrôle | Points examinés |
|---|---|
| SPF | présence, enregistrement unique, qualificateur final (`-all`, `~all`, `?all`, `+all`), mécanisme `ptr`, nombre de requêtes DNS (limite de 10, RFC 7208) avec résolution récursive des `include` et `redirect`, protection contre les boucles |
| DMARC | présence, politique (`none`, `quarantine`, `reject`), `pct`, `sp`, adresse de rapports `rua` |
| DKIM | sélecteurs courants et sélecteurs fournis par l'utilisateur, clé révoquée, taille probable d'une clé RSA |

Limite connue : le sélecteur DKIM ne peut pas être découvert depuis le DNS. Si aucun sélecteur courant ne répond, l'outil le signale comme information et non comme une erreur. Pour tester un sélecteur précis, utiliser `--selector`.

## Installation

```bash
git clone https://github.com/thibaultpy2006-ai/mailauth-check.git
cd mailauth-check
python -m pip install .
```

## Utilisation

```bash
mailauth-check example.com
mailauth-check example.com example.org --selector prod2026
mailauth-check example.com --json
```

Niveaux affichés : `[OK]`, `[INFO]`, `[WARN]`, `[CRIT]`.

Code de sortie : `0` aucun problème critique, `1` au moins un problème critique, `2` domaine invalide. Cela permet un usage en intégration continue.

## Utilisation comme bibliothèque

```python
from mailauth_check import analyze

for check in analyze("example.com"):
    print(check.name, check.record)
    for finding in check.findings:
        print(" ", finding.severity, finding.message)
```

## Tests

```bash
python -m unittest discover -s tests
```

Les tests utilisent un résolveur DNS factice et ne nécessitent aucun accès réseau.

## Usage responsable

N'analysez que des domaines dont vous êtes responsable ou que vous avez le droit d'auditer. Les enregistrements lus sont publics, mais les résultats peuvent révéler des faiblesses exploitables pour l'usurpation d'identité.

## Licence

MIT
