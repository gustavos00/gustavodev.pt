"""Collects security incidents from public sources into the one file the Radar page reads.

Usage: python3 radar/recolha.py radar/data/radar.json
Reads public sources only, with no key, plus the hand-kept radar/confirmados.json. The page (radar/index.html) reads the keys written here.
"""
import csv
import hashlib
import html
import io
import json
import os
import re
import sys
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET
from datetime import date, datetime, timedelta, timezone
from email.utils import parsedate_to_datetime

UA = "breach-radar/1.0"
HOJE = date.today()
DESDE = HOJE - timedelta(days=365)

HIBP = "https://haveibeenpwned.com/api/v3/breaches"
CA = "https://oag.ca.gov/privacy/databreach/list-export"
WA = "https://data.wa.gov/resource/sb4j-ca4h.json"
KEV = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
FEEDS = [
    ("BleepingComputer", "https://www.bleepingcomputer.com/feed/"),
    ("SecurityWeek", "https://www.securityweek.com/feed/"),
    ("The Record", "https://therecord.media/feed"),
    ("Krebs on Security", "https://krebsonsecurity.com/feed/"),
    ("DataBreaches.net", "https://databreaches.net/feed/"),
]


SEM_CLASSIFICACAO = "Sem classificação"
WA_SETORES = {
    "Business": "Empresas (geral)",
    "Health": "Saúde",
    "Finance": "Finanças",
    "Education": "Educação",
    "Government": "Governo e política",
    "Non-Profit/Charity": "Sem fins lucrativos",
}
# First match wins, so the specific sectors come before the generic "Tecnologia".
SETOR_RULES = [
    ("Governo e política", r"government|ministry|municipal|\bcity of\b|\bcounty\b|\bstate of\b|department of|national pension|postal service|political party|\bgouv\b|police|\bcourt\b|public program|france's"),
    ("Saúde", r"health|medical|hospital|clinic|dental|pharma|eye care|laborator|\bcare\b|patient|therap|diagnos|surg|physician|medicine|hospice|wellness"),
    ("Educação", r"universit|college|school|education|student|institute|academy|training"),
    ("Finanças", r"bank|fintech|financ|insurance|invest|brokerage|credit union|lending|wealth|\bcapital\b|mortgage|crypto|coinbase|payment"),
    ("Telecomunicações", r"telco|telecom|broadband|communications|wireless"),
    ("Viagens e transportes", r"airline|airport|travel|hotel|cruise|\brail|amtrak|holiday|logistics|shipping|automotive|\bcars?\b|car-shopping"),
    ("Retalho e consumo", r"retail|fashion|clothing|restaurant|food|beverage|e-commerce|marketplace|\bstore|candle|beauty|grocer|burger|bread|delivery"),
    ("Media e entretenimento", r"streaming|music|gaming|\bgames?\b|esports|\bnews\b|broadcaster|magazine|\bmedia\b|publishing|forum|wiki|entertainment|\bsports?\b|chess|anime|dating|comic|trivia"),
    ("Indústria e construção", r"manufactur|construction|contracting|distribut|equipment|energy|industrial|engineering|boat"),
    ("Serviços profissionais", r"real estate|consult|\blaw\b|legal|\bllp\b|staffing|security firm|advisory|compliance|intellectual property"),
    ("Sem fins lucrativos", r"non-profit|nonprofit|foundation|charity|association|church|head start"),
    ("Tecnologia", r"software|platform|cloud|data cent|\bai\b|vpn|proxy|saas|\bapp\b|\bapi\b|\btech|cyber|hosting|online safety|analytics|server"),
]
PAIS_RULES = [
    ("Portugal", r"\bPortug"),
    ("França", r"\bFrench\b|\bFrance\b"),
    ("Alemanha", r"\bGerman"),
    ("Índia", r"\bIndia"),
    ("Brasil", r"\bBrazil"),
    ("Colômbia", r"\bColombia"),
    ("Turquia", r"\bTurk"),
    ("Suíça", r"\bSwiss\b|\bSwitzerland\b"),
    ("Países Baixos", r"\bDutch\b|\bNetherlands\b"),
    ("Austrália", r"\bAustralia"),
    ("Rússia", r"\bRussia"),
    ("Canadá", r"\bCanad"),
    ("Reino Unido", r"\bUK\b|\bBritish\b|\bUnited Kingdom\b|\bManchester\b"),
    ("Espanha", r"\bSpanish\b|\bSpain\b"),
    ("Itália", r"\bItal(y|ian)\b"),
    ("Japão", r"\bJapan"),
    ("China", r"\bChin(a|ese)\b"),
    ("México", r"\bMexic"),
    ("Estados Unidos", r"\bUS\b|\bU\.S\.|\bAmerican\b|\bUnited States\b"),
]
TLD_PAISES = {
    "pt": "Portugal", "fr": "França", "de": "Alemanha", "in": "Índia", "br": "Brasil", "tr": "Turquia",
    "ch": "Suíça", "nl": "Países Baixos", "au": "Austrália", "ru": "Rússia", "ca": "Canadá", "uk": "Reino Unido",
    "es": "Espanha", "it": "Itália", "jp": "Japão", "cn": "China", "mx": "México", "edu": "Estados Unidos",
    "gov": "Estados Unidos",
}


def classify_setor(text):
    low = text.lower()
    for setor, pattern in SETOR_RULES:
        if re.search(pattern, low):
            return setor
    return SEM_CLASSIFICACAO


def classify_pais(text, domain):
    for pais, pattern in PAIS_RULES:
        if re.search(pattern, text):
            return pais
    tld = (domain or "").rsplit(".", 1)[-1].lower()
    return TLD_PAISES.get(tld, SEM_CLASSIFICACAO)


def read_first_sentence(description):
    return html.unescape(re.sub(r"<[^>]+>", "", description or "")).split(". ")[0]


def fetch(url):
    req = urllib.request.Request(url, headers={"User-Agent": UA})
    with urllib.request.urlopen(req, timeout=60) as res:
        return res.read()


def make_id(prefix, text):
    return prefix + "-" + hashlib.sha1(text.encode("utf-8")).hexdigest()[:10]


def keep_https(url):
    return url if isinstance(url, str) and url.startswith("https://") else None


def parse_us_date(text):
    first = (text or "").split(",")[0].strip()
    try:
        return datetime.strptime(first, "%m/%d/%Y").date().isoformat()
    except ValueError:
        return None


def collect_violacoes():
    rows = []
    for b in json.loads(fetch(HIBP)):
        if b["IsFabricated"] or b["IsSpamList"] or b.get("IsStealerLog") or b.get("IsMalware"):
            continue
        added = b["AddedDate"][:10]
        if added < DESDE.isoformat():
            continue
        resumo = b["Title"] + ". " + read_first_sentence(b["Description"])
        rows.append({
            "id": b["Name"],
            "empresa": b["Title"],
            "dominio": b["Domain"] or None,
            "data_incidente": b["BreachDate"],
            "data_registo": added,
            "contas": b["PwnCount"],
            "setor": classify_setor(resumo + " " + (b["Domain"] or "").replace(".", " ")),
            "pais": classify_pais(resumo, b["Domain"]),
            "dados": ", ".join(b["DataClasses"]),
            "verificada": "Sim" if b["IsVerified"] else "Não",
            "comunicado": keep_https(b.get("DisclosureUrl")),
            "ficha": "https://haveibeenpwned.com/Breach/" + urllib.parse.quote(b["Name"]),
        })
    rows.sort(key=lambda r: r["data_registo"], reverse=True)
    return rows


def collect_notificacoes():
    rows = []
    seen = {}
    for r in csv.DictReader(io.StringIO(fetch(CA).decode("utf-8-sig"))):
        keys = list(r.keys())
        name = r[keys[0]].strip()
        reported = parse_us_date(r[keys[2]])
        if not reported or reported < DESDE.isoformat():
            continue
        base = "CA|%s|%s" % (name, reported)
        seen[base] = seen.get(base, 0) + 1
        rows.append({
            "id": make_id("CA", "%s|%d" % (base, seen[base])),
            "organizacao": name,
            "regulador": "Califórnia",
            "data_incidente": parse_us_date(r[keys[1]]),
            "data_notificacao": reported,
            "afetados": None,
            "causa": None,
            "setor": classify_setor(name),
            "pais": SEM_CLASSIFICACAO,
        })
    query = urllib.parse.urlencode({
        "$where": "datesubmitted >= '%sT00:00:00'" % DESDE.isoformat(),
        "$order": "datesubmitted DESC",
        "$limit": 5000,
    })
    for r in json.loads(fetch(WA + "?" + query)):
        affected = r.get("washingtoniansaffected")
        rows.append({
            "id": "WA-" + r["id"],
            "organizacao": r.get("name", "").strip(" ,"),
            "regulador": "Washington",
            "data_incidente": (r.get("datestart") or "")[:10] or None,
            "data_notificacao": r["datesubmitted"][:10],
            "afetados": int(affected) if affected and affected.isdigit() else None,
            "causa": r.get("databreachcause"),
            "setor": WA_SETORES.get(r.get("industrytype"), SEM_CLASSIFICACAO),
            "pais": "Estados Unidos" if r.get("entitystate") else SEM_CLASSIFICACAO,
        })
    rows.sort(key=lambda r: r["data_notificacao"], reverse=True)
    return rows


def collect_falhas():
    rows = []
    for v in json.loads(fetch(KEV))["vulnerabilities"]:
        if v["dateAdded"] < DESDE.isoformat():
            continue
        rows.append({
            "id": v["cveID"],
            "fornecedor": v["vendorProject"],
            "produto": v["product"],
            "falha": v["vulnerabilityName"],
            "data_registo": v["dateAdded"],
            "ransomware": "Sim" if v["knownRansomwareCampaignUse"] == "Known" else "Não confirmado",
            "ficha": "https://nvd.nist.gov/vuln/detail/" + v["cveID"],
        })
    rows.sort(key=lambda r: r["data_registo"], reverse=True)
    return rows


def collect_noticias():
    rows = []
    for fonte, url in FEEDS:
        for item in ET.fromstring(fetch(url)).iter("item"):
            link = keep_https((item.findtext("link") or "").strip())
            title = (item.findtext("title") or "").strip()
            when = item.findtext("pubDate")
            if not link or not title or not when:
                continue
            rows.append({
                "id": make_id("N", link),
                "titulo": title,
                "fonte": fonte,
                "data": parsedate_to_datetime(when).astimezone(timezone.utc).date().isoformat(),
                "link": link,
            })
    rows.sort(key=lambda r: r["data"], reverse=True)
    return rows


def load_confirmados():
    """Reads the hand-kept list of attacks an organisation confirmed itself, which no feed carries."""
    path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "confirmados.json")
    with open(path, encoding="utf-8") as f:
        rows = json.load(f)
    rows.sort(key=lambda r: r["data"], reverse=True)
    return rows


def describe_fonte(nome, tipo, url, rows, campo):
    return {
        "id": make_id("F", nome),
        "fonte": nome,
        "tipo": tipo,
        "url": url,
        "registos": len(rows),
        "mais_recente": max((r[campo] for r in rows), default=None),
    }


def main(out_path):
    violacoes = collect_violacoes()
    notificacoes = collect_notificacoes()
    falhas = collect_falhas()
    noticias = collect_noticias()
    confirmados = load_confirmados()
    ca = [r for r in notificacoes if r["regulador"] == "Califórnia"]
    wa = [r for r in notificacoes if r["regulador"] == "Washington"]
    comunicados = [r for r in violacoes if r["comunicado"]]
    fontes = [
        describe_fonte("Comunicados das próprias empresas", "Empresas", "https://haveibeenpwned.com/PwnedWebsites", comunicados, "data_registo"),
        describe_fonte("Have I Been Pwned", "Registo verificado", "https://haveibeenpwned.com/PwnedWebsites", violacoes, "data_registo"),
        describe_fonte("Procurador-Geral da Califórnia", "Regulador", "https://oag.ca.gov/privacy/databreach/list", ca, "data_notificacao"),
        describe_fonte("Procurador-Geral de Washington", "Regulador", "https://www.atg.wa.gov/data-breach-notifications", wa, "data_notificacao"),
        describe_fonte("CISA, catálogo de falhas exploradas", "Governo", "https://www.cisa.gov/known-exploited-vulnerabilities-catalog", falhas, "data_registo"),
    ]
    for fonte, url in FEEDS:
        own = [r for r in noticias if r["fonte"] == fonte]
        fontes.append(describe_fonte(fonte, "Imprensa especializada", url, own, "data"))
    fontes.append(describe_fonte("Ataques confirmados pela organização", "Lista mantida à mão", None, confirmados, "data"))
    radar = {
        "recolhido": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "confirmados": confirmados,
        "violacoes": violacoes,
        "notificacoes": notificacoes,
        "falhas": falhas,
        "noticias": noticias,
        "fontes": fontes,
    }
    with open(out_path, "w", encoding="utf-8") as f:
        json.dump(radar, f, ensure_ascii=False, separators=(",", ":"))
    for name in ("confirmados", "violacoes", "notificacoes", "falhas", "noticias", "fontes"):
        print(name, len(radar[name]))


if __name__ == "__main__":
    main(sys.argv[1])
