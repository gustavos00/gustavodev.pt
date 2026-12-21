"""Collects security incidents from public sources into the one file the Radar page reads.

Usage: python3 radar/recolha.py radar/data/radar.json
Reads public sources only, with no key: the breach registers named below, the news feeds listed in
radar/fontes.json and the hand-kept radar/confirmados.json. A source that fails keeps its rows from the
file already at the output path, and says so in the "fontes" rows. News older than HISTORICO_NOTICIAS
days is dropped; newer headlines are kept across runs, because a feed only carries its latest few.
The page (radar/index.html) reads the keys written here.
"""
import concurrent.futures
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
HISTORICO_NOTICIAS = 90

HIBP = "https://haveibeenpwned.com/api/v3/breaches"
CA = "https://oag.ca.gov/privacy/databreach/list-export"
WA = "https://data.wa.gov/resource/sb4j-ca4h.json"
KEV = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
TIPOS = {
    "generalista": "Imprensa generalista",
    "especializada": "Imprensa especializada",
    "oficial": "Organismo oficial",
    "empresa": "Empresa de segurança ou tecnologia",
}
# A general newspaper carries every subject, so its headlines must name an attack outright.
FILTRO_ESTRITO = re.compile(
    r"ciberataque|cyber[ -]?attack|\bhack(ed|er|ers|ing|eado|eada)?\b|ransomware|data breach|violação de dados|fuga de dados"
    r"|vazamento de dados|ataque informático|pirat\w* informátic\w*|piratage|cyberattaque|fuite de données"
    r"|cyberangriff|hackerangriff|datenleck|brecha de (datos|seguridad)|filtración de datos",
    re.IGNORECASE,
)
FILTRO_LARGO = re.compile(
    r"breach|hack|ransomware|cyber[ -]?attack|leak|stolen|steal|extort|compromis|intrusion|attack(ed|ers?)?\b|exposed"
    r"|exploit|incident|takedown|arrest|angriff|datenleck|attaque|fuite|ataque|brecha|filtraci",
    re.IGNORECASE,
)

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
    with urllib.request.urlopen(req, timeout=90) as res:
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
    return rows


def collect_california():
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
    return rows


def collect_washington():
    rows = []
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
    return rows


def get_local_name(tag):
    return tag.rsplit("}", 1)[-1]


def parse_feed_date(text):
    text = (text or "").strip()
    try:
        return parsedate_to_datetime(text).astimezone(timezone.utc).date().isoformat()
    except (TypeError, ValueError):
        pass
    try:
        when = datetime.fromisoformat(text.replace("Z", "+00:00"))
    except ValueError:
        return None
    return (when.astimezone(timezone.utc) if when.tzinfo else when).date().isoformat()


def read_entry(entry):
    """Returns (title, link, date) of an RSS item or an Atom entry."""
    title = link = when = None
    for child in entry:
        name = get_local_name(child.tag)
        if name == "title" and title is None:
            title = " ".join("".join(child.itertext()).replace("<![CDATA[", "").replace("]]>", "").split())
        elif name == "link" and link is None:
            if child.get("href"):
                if child.get("rel", "alternate") == "alternate":
                    link = child.get("href").strip()
            elif child.text:
                link = child.text.strip()
        elif name in ("pubDate", "published", "updated", "date") and when is None:
            when = parse_feed_date(child.text)
    return title, keep_https(link), when


def collect_feed(feed):
    filtro = FILTRO_ESTRITO if feed["tipo"] == "generalista" else FILTRO_LARGO
    rows = []
    for entry in ET.fromstring(fetch(feed["url"])).iter():
        if get_local_name(entry.tag) not in ("item", "entry"):
            continue
        title, link, when = read_entry(entry)
        if not title or not link or not when or when > HOJE.isoformat() or not filtro.search(title):
            continue
        rows.append({
            "id": make_id("N", link),
            "titulo": title,
            "fonte": feed["nome"],
            "tipo": TIPOS[feed["tipo"]],
            "pais": feed["pais"],
            "data": when,
            "link": link,
        })
    return rows


def load_json(path, fallback):
    try:
        with open(path, encoding="utf-8") as f:
            return json.load(f)
    except (OSError, ValueError):
        return fallback


def load_confirmados():
    """Reads the hand-kept list of attacks an organisation confirmed itself, which no feed carries."""
    path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "confirmados.json")
    rows = load_json(path, [])
    rows.sort(key=lambda r: r["data"], reverse=True)
    return rows


def run_source(collect):
    """Returns (rows, error): a failing source must not stop the others."""
    try:
        return collect(), None
    except Exception as error:
        return None, "%s: %s" % (type(error).__name__, str(error)[:120])


def describe_fonte(nome, tipo, pais, url, rows, campo, error):
    if error is None:
        estado = "Atualizada"
    elif rows:
        estado = "Falhou nesta recolha; mostra a última cópia"
    else:
        estado = "Falhou nesta recolha"
    return {
        "id": make_id("F", nome),
        "fonte": nome,
        "tipo": tipo,
        "pais": pais,
        "url": url,
        "registos": len(rows),
        "mais_recente": max((r[campo] for r in rows if r.get(campo)), default=None),
        "estado": estado,
    }


def main(out_path):
    anterior = load_json(out_path, {})
    feeds = load_json(os.path.join(os.path.dirname(os.path.abspath(__file__)), "fontes.json"), [])
    registos = {
        "violacoes": collect_violacoes,
        "california": collect_california,
        "washington": collect_washington,
        "falhas": collect_falhas,
    }
    with concurrent.futures.ThreadPoolExecutor(max_workers=16) as pool:
        tarefas = {nome: pool.submit(run_source, collect) for nome, collect in registos.items()}
        tarefas_feeds = [pool.submit(run_source, lambda feed=feed: collect_feed(feed)) for feed in feeds]
        resultados = {nome: tarefa.result() for nome, tarefa in tarefas.items()}
        resultados_feeds = [tarefa.result() for tarefa in tarefas_feeds]

    notificacoes_antes = anterior.get("notificacoes", [])
    copias = {
        "violacoes": anterior.get("violacoes", []),
        "california": [r for r in notificacoes_antes if r["regulador"] == "Califórnia"],
        "washington": [r for r in notificacoes_antes if r["regulador"] == "Washington"],
        "falhas": anterior.get("falhas", []),
    }
    dados = {nome: (rows if error is None else copias[nome]) for nome, (rows, error) in resultados.items()}
    erros = {nome: error for nome, (rows, error) in resultados.items()}
    violacoes = sorted(dados["violacoes"], key=lambda r: r["data_registo"], reverse=True)
    falhas = sorted(dados["falhas"], key=lambda r: r["data_registo"], reverse=True)
    ca = dados["california"]
    wa = dados["washington"]
    notificacoes = sorted(ca + wa, key=lambda r: r["data_notificacao"], reverse=True)
    confirmados = load_confirmados()

    limite = (HOJE - timedelta(days=HISTORICO_NOTICIAS)).isoformat()
    por_id = {r["id"]: r for r in anterior.get("noticias", []) if r.get("data", "") >= limite and "tipo" in r}
    for rows, error in resultados_feeds:
        for r in rows or []:
            if r["data"] >= limite:
                por_id[r["id"]] = r
    noticias = sorted(por_id.values(), key=lambda r: (r["data"], r["fonte"]), reverse=True)

    comunicados = [r for r in violacoes if r["comunicado"]]
    fontes = [
        describe_fonte("Ataques confirmados pela organização", "Lista mantida à mão", None, None, confirmados, "data", None),
        describe_fonte("Comunicados das próprias empresas", "Empresas", None, "https://haveibeenpwned.com/PwnedWebsites", comunicados, "data_registo", erros["violacoes"]),
        describe_fonte("Have I Been Pwned", "Registo verificado", "Austrália", "https://haveibeenpwned.com/PwnedWebsites", violacoes, "data_registo", erros["violacoes"]),
        describe_fonte("Procurador-Geral da Califórnia", "Regulador", "Estados Unidos", "https://oag.ca.gov/privacy/databreach/list", ca, "data_notificacao", erros["california"]),
        describe_fonte("Procurador-Geral de Washington", "Regulador", "Estados Unidos", "https://www.atg.wa.gov/data-breach-notifications", wa, "data_notificacao", erros["washington"]),
        describe_fonte("CISA, catálogo de falhas exploradas", "Organismo oficial", "Estados Unidos", "https://www.cisa.gov/known-exploited-vulnerabilities-catalog", falhas, "data_registo", erros["falhas"]),
    ]
    for feed, (rows, error) in zip(feeds, resultados_feeds):
        own = [r for r in noticias if r["fonte"] == feed["nome"]]
        fontes.append(describe_fonte(feed["nome"], TIPOS[feed["tipo"]], feed["pais"], feed["url"], own, "data", error))
    for nome, error in list(erros.items()) + [(feed["nome"], error) for feed, (rows, error) in zip(feeds, resultados_feeds)]:
        if error:
            print("falhou:", nome, error)

    radar = {
        "recolhido": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "confirmados": confirmados,
        "violacoes": violacoes,
        "notificacoes": notificacoes,
        "falhas": falhas,
        "noticias": noticias,
        "fontes": fontes,
    }
    os.makedirs(os.path.dirname(os.path.abspath(out_path)), exist_ok=True)
    with open(out_path, "w", encoding="utf-8") as f:
        json.dump(radar, f, ensure_ascii=False, separators=(",", ":"))
    for name in ("confirmados", "violacoes", "notificacoes", "falhas", "noticias", "fontes"):
        print(name, len(radar[name]))


if __name__ == "__main__":
    main(sys.argv[1])
