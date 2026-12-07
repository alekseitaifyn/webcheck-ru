# -*- coding: utf-8 -*-
"""
Ревизор — проверка текстов: плагиат по интернету, уникальность, вода,
слова-паразиты, мат и грубость, грамотность, осмысленность, следы ИИ,
инвентаризация текста (что, где, сколько) и правовой блок по законодательству РФ.
Запуск: python webcheck.py  ->  http://localhost:8080
Зависимости: только стандартная библиотека Python 3.8+
"""

import base64
import bisect
import html as ihtml
import json
import math
import os
import re
import zipfile
from concurrent.futures import ThreadPoolExecutor
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import quote_plus, urlencode, unquote, urlparse
from urllib.request import Request, urlopen

PORT = int(os.environ.get("PORT", "8080"))
UA = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
      "(KHTML, like Gecko) Chrome/124.0 Safari/537.36")
NGRAM = 5
MAX_PAGES = 24
MAX_CHARS = 300000

# ----------------------------------------------------------------------------- базовые функции

def normalize(text: str) -> str:
    text = text.lower().replace("ё", "е")
    return re.sub(r"[^a-zа-я0-9\s]", " ", text)

def words(text: str):
    return normalize(text).split()

def shingles(text: str, n: int = NGRAM):
    w = words(text)
    if len(w) < n:
        return {" ".join(w)} if w else set()
    return {" ".join(w[i:i + n]) for i in range(len(w) - n + 1)}

def sentences(text: str):
    parts = re.split(r"(?<=[.!?…])\s+", text.strip())
    return [s.strip() for s in parts if len(s.strip()) > 1]

def read_docx(data: bytes) -> str:
    try:
        with zipfile.ZipFile(__import__("io").BytesIO(data)) as z:
            xml = z.read("word/document.xml").decode("utf-8", "ignore")
        return re.sub(r"<[^>]+>", " ", xml.replace("</w:p>", "\n"))
    except Exception:
        return ""

def decode_file(name: str, data: bytes) -> str:
    if name.lower().endswith(".docx"):
        return re.sub(r"[ \t]+", " ", read_docx(data))
    for enc in ("utf-8-sig", "utf-8", "cp1251"):
        try:
            return data.decode(enc)
        except UnicodeDecodeError:
            continue
    return data.decode("utf-8", "ignore")

# ----------------------------------------------------------------------------- интернет-проверка

def ddg_search(q):
    try:
        req = Request("https://html.duckduckgo.com/html/?q=" + quote_plus(q),
                      headers={"User-Agent": UA})
        page = urlopen(req, timeout=12).read().decode("utf-8", "ignore")
    except Exception:
        return []
    urls = []
    for m in re.finditer(r'result__a"[^>]*href="([^"]+)"', page):
        href = ihtml.unescape(m.group(1))
        mm = re.search(r"uddg=([^&]+)", href)
        if mm:
            href = unquote(mm.group(1))
        if href.startswith("http"):
            urls.append(href)
    return urls[:8]

def bing_search(q):
    try:
        req = Request("https://www.bing.com/search?q=" + quote_plus(q) + "&format=rss&count=10",
                      headers={"User-Agent": UA})
        page = urlopen(req, timeout=12).read().decode("utf-8", "ignore")
    except Exception:
        return []
    return [m.group(1).strip() for m in
            re.finditer(r"<link>([^<]+)</link>", page)][:8]

def yandex_search(q):
    key = os.environ.get("YANDEX_API_KEY")
    user = os.environ.get("YANDEX_USER")
    if not key or not user:
        return []
    try:
        body = urlencode({"query": q}).encode()
        req = Request("https://yandex.com/search/xml?user=" + quote_plus(user) +
                      "&key=" + quote_plus(key), data=body,
                      headers={"User-Agent": UA})
        xml = urlopen(req, timeout=12).read().decode("utf-8", "ignore")
    except Exception:
        return []
    return [m.group(1).strip() for m in re.finditer(r"<url>([^<]+)</url>", xml)][:8]

def fetch_page(url):
    try:
        req = Request(url, headers={"User-Agent": UA, "Accept-Language": "ru,en;q=0.8"})
        resp = urlopen(req, timeout=10)
        ctype = resp.headers.get("Content-Type", "")
        if ("html" not in ctype) and (not ctype.startswith("text/")):
            return None
        data = resp.read(2500000)
    except Exception:
        return None
    page = None
    for enc in ("utf-8", "cp1251"):
        try:
            page = data.decode(enc)
            break
        except UnicodeDecodeError:
            continue
    if page is None:
        return None
    page = re.sub(r"(?is)<(script|style|noscript)[^>]*>.*?</\1>", " ", page)
    page = re.sub(r"(?s)<[^>]+>", " ", page)
    page = re.sub(r"\s+", " ", ihtml.unescape(page))
    return page if len(words(page)) > 50 else None

def domain_of(url):
    try:
        return urlparse(url).netloc.replace("www.", "") or url
    except Exception:
        return url

def pick_queries(text):
    sents = sentences(text)
    cand = [s for s in sents if 8 <= len(words(s)) <= 28]
    if not cand:
        cand = sorted(sents, key=lambda s: -len(words(s)))[:4]
    qs, seen = [], set()
    step = max(1, len(cand) // 6)
    for i in range(0, len(cand), step):
        q = " ".join(words(cand[i])[:12])
        if q not in seen:
            seen.add(q)
            qs.append(q)
    return qs[:6]

def internet_check(text):
    if len(words(text)) < 25:
        return {"uniqueness": None, "note": "Слишком короткий текст для интернет-проверки (нужно от 25 слов)",
                "sources": [], "fragments": [], "checked_pages": 0, "queries": 0}
    queries = pick_queries(text)
    urls = []
    for q in queries:
        found = yandex_search(q) or ddg_search(q) or bing_search(q)
        urls.extend(found)
    seen, clean = set(), []
    for u in urls:
        if u not in seen:
            seen.add(u)
            clean.append(u)
    if not clean:
        return {"uniqueness": None, "note": "Поисковые системы не ответили. Повторите позже или подключите Yandex Search API (переменные YANDEX_API_KEY и YANDEX_USER).",
                "sources": [], "fragments": [], "checked_pages": 0, "queries": len(queries)}
    with ThreadPoolExecutor(max_workers=8) as ex:
        pages = list(ex.map(fetch_page, clean[:MAX_PAGES]))
    docs = [(u, p) for u, p in zip(clean[:MAX_PAGES], pages) if p]
    if not docs:
        return {"uniqueness": None, "note": "Не удалось загрузить найденные страницы.",
                "sources": [], "fragments": [], "checked_pages": 0, "queries": len(queries)}
    q = shingles(text)
    total = len(q)
    hit_map = {}
    per_doc = {}
    for url, ptxt in docs:
        dsh = shingles(ptxt)
        inter = q & dsh
        if inter:
            dom = domain_of(url)
            per_doc[dom] = per_doc.get(dom, 0) + len(inter)
            for s in inter:
                hit_map.setdefault(s, dom)
    uniqueness = 100.0 * (total - len(hit_map)) / total
    sources = sorted(({"domain": d, "similarity": round(100.0 * v / total, 1)}
                      for d, v in per_doc.items()),
                     key=lambda s: -s["similarity"])
    w = words(text)
    frags = []
    i, n = 0, len(w)
    while i < n - NGRAM + 1:
        s = " ".join(w[i:i + NGRAM])
        if s in hit_map:
            src = hit_map[s]
            j = i
            while j < n - NGRAM + 1 and " ".join(w[j:j + NGRAM]) in hit_map:
                j += 1
            frags.append({"text": " ".join(w[i:min(j + NGRAM - 1, n)]),
                          "source": src, "count": j - i})
            i = j
        else:
            i += 1
    frags.sort(key=lambda f: -f["count"])
    return {"uniqueness": round(uniqueness, 1), "note": "",
            "sources": sources[:10], "fragments": frags[:10],
            "checked_pages": len(docs), "queries": len(queries)}

# ----------------------------------------------------------------------------- вода / паразиты

CLICHES = ["в современном мире", "в наше время", "играет важную роль", "играет ключевую роль",
           "не вызывает сомнений", "следует отметить", "необходимо отметить", "таким образом",
           "подводя итог", "в заключение можно сказать", "является одним из", "богатая история",
           "уникальное наследие", "с каждым годом", "всё больше и больше",
           "открывает новые возможности", "актуальность данной темы", "нельзя не согласиться",
           "в первую очередь", "кроме того", "более того", "данный", "вышеизложенн",
           "как известно", "общеизвестно", "известно что", "играет огромную роль",
           "в современном обществе", "на сегодняшний день"]

VAGUE = ["некоторые", "определенный", "многие", "множество", "значительный", "существенный",
         "примерно", "около", "как правило", "в основном", "в целом", "отчасти", "в известной мере",
         "так называемый", "своеобразный", "специфический", "различные", "определенные"]

INTRO = ["надо сказать", "надо отметить", "стоит отметить", "впрочем", "между прочим",
         "на мой взгляд", "по-моему", "думается", "кажется", "разумеется", "судя по всему",
         "словом", "короче говоря", "если можно так сказать", "что называется"]

PARASITES = ["как бы", "в общем", "в общем-то", "короче", "короче говоря", "типа", "типа того",
             "собственно", "собственно говоря", "вообще", "вообще-то", "значит", "это самое",
             "так сказать", "скажем так", "как его", "в принципе", "на самом деле", "по сути",
             "по большому счету", "в натуре", "щаc", "щас", "допустим", "прямо", "буквально",
             "соответственно", "ну это", "вот это", "да ну", "ага", "как сказать",
             "если честно", "честно говоря", "вот именно", "как бы лучше сказать"]

def count_phrases(low, phrases):
    return [(p, low.count(" " + p + " ")) for p in phrases]

def water_check(text):
    w = words(text)
    nw = len(w)
    if nw < 30:
        return {"percent": None, "note": "Слишком короткий текст", "items": []}
    low = " " + normalize(text) + " "
    water_words = 0
    items = []
    for p in CLICHES + VAGUE + INTRO:
        c = low.count(" " + p + " ")
        if c:
            water_words += c * len(p.split())
            items.append({"phrase": p, "count": c})
    items.sort(key=lambda x: -x["count"])
    items = items[:10]
    pct = min(100.0, 100.0 * water_words / nw)
    return {"percent": round(pct, 1), "note": "", "items": items}

def parasite_check(text):
    w = words(text)
    nw = len(w)
    if nw < 30:
        return {"rate": None, "note": "Слишком короткий текст", "items": []}
    low = " " + normalize(text) + " "
    hits = count_phrases(low, PARASITES)
    items = [{"phrase": p, "count": c} for p, c in hits if c]
    items.sort(key=lambda x: -x["count"])
    rate = 1000.0 * sum(i["count"] for i in items) / nw
    return {"rate": round(rate, 1), "note": "", "items": items[:12]}

# ----------------------------------------------------------------------------- мат и грубость

OBSCENE_ROOTS = ["хуй", "хуя", "хуе", "хуи", "хую", "пизд", "бля", "бляд",
                 "еба", "ебе", "еби", "ебу", "ебё", "ёба", "ёбу", "ебан", "ёбан", "ебут",
                 "въеб", "заеб", "наеб", "уеб", "подъеб", "разъеб", "съеб", "отъеб", "приеб",
                 "выеб", "хуе", "пидор", "пидар", "курво", "шлюх", "шалав"]

RUDE_ROOTS = ["мудак", "мудила", "мудило", "тупиц", "идиот", "дебил", "кретин", "дурак", "дура",
              "балбес", "мерзав", "подлец", "негодяй", "бесиш", "заткнис", "отвали",
              "отстань", "офигел", "охренел", "хрен", "дерьм", "говн",
              "сран", "урод", "ничтож", "бездарн", "бестолков", "надоел", "задолб",
              "сучк", "сука", "суки", "сукин"]

ANIMAL_CTX = (r"собак|щенк|щен|пёс|пса|псом|псин|кобел|питомник|питомц|пород|лаял|лают|"
              r"гавк|ветерина|хвост|поводок|ошейник|намордник|выставк|кличк|псарн|овчарк|"
              r"выводок|приплод")
WOOD_CTX = r"дерев|ветк|доск|пилом|ствол|опилк|бревн|топор"
BIRD_CTX = r"птиц|вороб|синиц|снегир|дятел|галч|ворон|сорок|скворц"

def _ctx_ok(sentence_lower):
    return bool(re.search(ANIMAL_CTX, sentence_lower) or
                re.search(WOOD_CTX, sentence_lower) or
                re.search(BIRD_CTX, sentence_lower))

AMBIG_ROOTS = {"сучк", "сука", "суки", "сукин"}

def _collect(low, roots, cat, out, skip_ambig):
    for root in roots:
        if root in AMBIG_ROOTS and skip_ambig:
            continue
        pat = r"\b" + re.escape(root)
        if root == "бля":
            pat += r"(?!ха)"
        for m in re.finditer(pat, low):
            out.append((cat, m.start(), m.end(), m.group(0)))

def profanity_check(text):
    sents = sentences(text)
    obscene, rude = 0, 0
    examples, seen = [], set()
    for s in sents:
        low = normalize(s)
        ctx = bool(re.search(ANIMAL_CTX, low) or re.search(WOOD_CTX, low) or re.search(BIRD_CTX, low))
        found = []
        _collect(low, OBSCENE_ROOTS, "мат", found, ctx)
        _collect(low, RUDE_ROOTS, "грубость", found, ctx)
        found.sort(key=lambda x: x[1])
        merged, last_end = [], -1
        for cat, a, b, wd in found:
            if a < last_end:
                continue
            merged.append((cat, wd))
            last_end = b
        for cat, wd in merged:
            if cat == "мат":
                obscene += 1
            else:
                rude += 1
            if wd not in seen and len(examples) < 8:
                seen.add(wd)
                mm = re.search(re.escape(wd), s, re.IGNORECASE)
                examples.append({"w": "*" * (len(mm.group(0)) if mm else len(wd))})
    note = ""
    if obscene or rude:
        note = ("Фильтр ищет корни матерных и грубых слов. Слова вроде «сучка», «сука», «сучки» не считаются "
                "ругательством, если в предложении есть контекст животного, дерева или птицы.")
    return {"obscene": obscene, "rude": rude, "examples": examples, "note": note}

# ----------------------------------------------------------------------------- грамотность

TYPOS = ["вообщем", "координально", "ихний", "евший", "тудой-сюдой", "вообщем-то",
         "полуторастами", "девчонки нет" ]

def grammar_local(text):
    issues = []
    def add(name, matches, hint):
        if matches:
            issues.append({"name": name, "count": len(matches), "hint": hint,
                           "examples": matches[:3]})
    low = normalize(text)
    w = words(text)
    ms = [m.group(0) for m in re.finditer(r"\b\w*жы\w*\b", low)]
    add("жи/ши вместо жы/шы", ms, "после ж и ш пишется «и», кроме исключений")
    ms = [m.group(0) for m in re.finditer(r"\b\w*(?:чя|щя|щю)\w*\b", low)]
    add("чя/щя/щю", ms, "после ч и щ пишется «а»/«у» без мягкого знака")
    ms = [m.group(0) for m in re.finditer(r"\b(?:вообщем|координально|ихний)\b", low)]
    add("известные опечатки", ms, "правильно: «в общем», «кординально» — точнее «кардинально», «их»")
    ms = []
    for m in re.finditer(r"\b(?:должен|должна|может|собирается|хочет)\s+(\w+тся)\b", low):
        ms.append(m.group(1))
    add("тся после модального глагола", ms, "вероятно, нужно «-ться»: должен подготовиться")
    dbl = re.findall(r"  +", text)
    add("двойные пробелы", dbl, "лишние пробелы между словами")
    sp = re.findall(r"\s+[,.;:!?]", text)
    add("пробел перед знаком препинания", sp, "знак ставится вплотную к слову")
    lower_start = []
    for s in sentences(text):
        if s and re.match(r"[а-яёa-z]", s[0]):
            lower_start.append(s[:30])
    add("строчная буква в начале предложения", lower_start, "предложение начинается со строчной буквы")
    rep = [m.group(0) for m in re.finditer(r"\b(\w{3,})\s+\1\b", low)]
    add("повтор слова подряд", rep, "слово повторено дважды подряд")
    return issues

def speller_check(text):
    try:
        chunks = []
        cur = ""
        for s in sentences(text):
            if len(cur) + len(s) + 1 > 9000:
                chunks.append(cur)
                cur = s
            else:
                cur = (cur + " " + s).strip()
        if cur:
            chunks.append(cur)
        found = []
        for ch in chunks[:30]:
            req = Request("https://speller.yandex.net/services/spellservice.json/checkText",
                          data=urlencode({"text": ch}).encode(),
                          headers={"User-Agent": UA})
            arr = json.loads(urlopen(req, timeout=15).read().decode("utf-8"))
            found.extend(arr)
        total = len(found)
        examples = [{"word": f.get("word", ""), "fix": ", ".join((f.get("s") or ["?"])[:2])}
                    for f in found[:10]]
        return {"count": total, "examples": examples}
    except Exception:
        return None

# ----------------------------------------------------------------------------- осмысленность / ИИ / статистика

FUNC_WORDS = set("в на и что с по для как это не из у к о за но а или же бы ли они он она мы вы я то так уже еще еще когда если чтобы при по об до от над под между без через их его ее мой твой наш ваш все всё каждый самый здесь там теперь потом только очень тоже также".split())

def coherence_check(text):
    w = words(text)
    nw = len(w)
    if nw < 40:
        return {"score": None, "note": "Слишком короткий текст для анализа (нужно от 40 слов)"}
    sents = sentences(text)
    func_share = sum(1 for x in w if x in FUNC_WORDS) / nw
    ttr = len(set(w)) / nw
    lens = [len(words(s)) for s in sents if words(s)]
    avg = sum(lens) / max(len(lens), 1)
    uniq_sents = len(set(normalize(s) for s in sents)) / max(len(sents), 1)
    score = 100.0
    if ttr < 0.30:
        score -= 35.0 * (0.30 - ttr) / 0.30
    if func_share < 0.14:
        score -= 40.0 * (0.14 - func_share) / 0.14
    if avg < 5 or avg > 40:
        score -= 12.0
    if uniq_sents < 0.8:
        score -= 10.0 * (0.8 - uniq_sents) / 0.8
    score = round(max(5.0, min(100.0, score)), 1)
    return {"score": score, "note": ""}

def ai_check(text):
    w = words(text)
    nw = len(w)
    if nw < 40:
        return {"score": None, "note": "Слишком короткий текст для анализа (нужно от 40 слов)", "metrics": []}
    sents = sentences(text)
    lens = [len(words(s)) for s in sents if words(s)]
    avg = sum(lens) / len(lens)
    var = sum((x - avg) ** 2 for x in lens) / len(lens)
    burst = math.sqrt(var) / max(avg, 1)
    low = " " + normalize(text) + " "
    cliche_hits = sum(low.count(" " + c + " ") for c in CLICHES)
    cliche_rate = 1000.0 * cliche_hits / nw
    trans = ["таким образом", "следовательно", "однако", "тем не менее", "в частности",
             "кроме того", "более того", "в связи с этим", "в результате", "при этом",
             "с одной стороны", "с другой стороны", "в целом", "в итоге", "соответственно"]
    trans_hits = sum(low.count(" " + t + " ") for t in trans)
    trans_rate = 1000.0 * trans_hits / nw
    tri = {}
    for i in range(nw - 2):
        g = " ".join(w[i:i + 3])
        tri[g] = tri.get(g, 0) + 1
    rep3 = sum(v - 1 for v in tri.values() if v > 1) / max(nw, 1)
    ttr = len(set(w)) / nw
    func_share = sum(1 for x in w if x in FUNC_WORDS) / nw
    punct_rich = len(re.findall(r"[:;—()«»]", text)) / max(len(sents), 1)
    quest = text.count("?") / max(len(sents), 1)
    score = 0.0
    score += max(0.0, (0.55 - burst) / 0.55) * 30
    score += min(cliche_rate / 8.0, 1.0) * 25
    score += min(trans_rate / 18.0, 1.0) * 15
    score += min(rep3 * 400, 1.0) * 10
    score += max(0.0, (0.42 - ttr) / 0.42) * 12
    score += max(0.0, (0.78 - func_share) / 0.78) * 8
    score += max(0.0, (1.2 - punct_rich) / 1.2) * 5
    score += max(0.0, (0.04 - quest) / 0.04) * 3
    score = round(min(score, 99.0), 1)
    metrics = [
        ("Разброс длины предложений", round(burst, 2), "ниже 0.35 — подозрительно ровный текст"),
        ("Клише на 1000 слов", round(cliche_rate, 1), "штампы вроде «в современном мире»"),
        ("Связки на 1000 слов", round(trans_rate, 1), "«таким образом», «кроме того»..."),
        ("Лексическое разнообразие", round(ttr, 2), "уникальные слова / все слова"),
    ]
    return {"score": score, "note": "", "metrics": metrics}

def stats_of(text):
    w = words(text)
    sents = sentences(text)
    mins = max(1, math.ceil(len(w) / 200))
    return {"words": len(w), "sentences": len(sents), "chars": len(text), "read_min": mins}


# ----------------------------------------------------------------------------- инвентаризация текста

PUNCT_RU = {",": "запятые", ".": "точки", ";": "точки с запятой", ":": "двоеточия",
            "!": "восклицательные знаки", "?": "вопросительные знаки",
            "—": "тире длинное", "–": "тире короткое", "-": "дефисы",
            "«": "кавычки «", "»": "кавычки »", "(": "скобки (", ")": "скобки )",
            "\"": "прямые кавычки", "…": "многоточия"}

def _line_starts(text):
    starts = [0]
    for m in re.finditer(r"\n", text):
        starts.append(m.end())
    return starts

def _find_locs(low, phrase):
    out = [m.start() for m in re.finditer(r"(?<!\w)" + re.escape(phrase) + r"(?!\w)", low)]
    return out

def inventory_check(text, speller=None):
    starts = _line_starts(text)
    def ln(pos):
        return bisect.bisect_right(starts, pos)
    items, notes = [], []
    low = normalize(text)
    w = words(text)

    def add_item(name, locs, hint=""):
        if locs:
            items.append({"name": name, "count": len(locs),
                          "lines": sorted(set(ln(x) for x in locs))[:12], "hint": hint})

    # паразиты и вода — где именно встретились
    for p in PARASITES:
        add_item("паразит: " + p, _find_locs(low, p))
    for p in CLICHES + VAGUE + INTRO:
        locs = _find_locs(low, p)
        if locs:
            add_item("вода/штамп: " + p, locs)

    # локальные ошибки с позициями
    add_item("жи/ши вместо жы/шы", [m.start() for m in re.finditer(r"\b\w*жы\w*\b", low)],
             "правильно: жи/ши")
    add_item("чя/щя/щю", [m.start() for m in re.finditer(r"\b\w*(?:чя|щя|щю)\w*\b", low)],
             "правильно: ча/ща/чу")
    add_item("известные опечатки", [m.start() for m in re.finditer(r"\b(?:вообщем|координально|ихний)\b", low)],
             "в общем; кардинально; их")
    add_item("тся после должен/может/хочет",
             [m.start(1) for m in re.finditer(r"\b(?:должен|должна|может|собирается|хочет)\s+(\w+тся)\b", low)],
             "вероятно, нужно «-ться»")
    add_item("двойные пробелы", [m.start() for m in re.finditer(r"  +", text)], "лишний пробел")
    add_item("пробел перед знаком препинания", [m.start() for m in re.finditer(r"\s+[,.;:!?]", text)],
             "знак ставится вплотную к слову")
    add_item("повтор слова подряд", [m.start(1) for m in re.finditer(r"\b(\w{3,}) \1\b", low)],
             "слово повторено дважды подряд")
    add_item("строчная буква в начале предложения",
             [text.find(s) for s in sentences(text) if s and re.match(r"[а-яёa-z]", s[0]) and text.find(s) >= 0])

    # орфография от спеллера
    if speller and speller.get("count"):
        locs = []
        for ex in speller.get("examples", []):
            i = low.find(ex.get("word", "").lower().replace("ё", "е"))
            if i >= 0:
                locs.append(i)
        items.append({"name": "Орфографические ошибки (Спеллер Яндекса)",
                      "count": speller["count"],
                      "lines": sorted(set(ln(x) for x in locs))[:12],
                      "examples": [e.get("word", "") + " -> " + (e.get("fix") or "?")
                                   for e in speller.get("examples", [])]})

    # знаки препинания
    punct = {name: text.count(ch) for ch, name in PUNCT_RU.items() if text.count(ch)}
    if punct:
        items.append({"name": "ИТОГО знаки препинания", "count": sum(punct.values()), "lines": [],
                      "hint": ", ".join(k + ": " + str(v) for k, v in punct.items())})
    if text.count("(") != text.count(")"):
        notes.append("Скобки несбалансированы: «(» — %d, «)» — %d" % (text.count("("), text.count(")")))
    if text.count("«") != text.count("»"):
        notes.append("Кавычки-ёлочки несбалансированы: «%d» против »%d" % (text.count("«"), text.count("»")))
    if w:
        comma_rate = 1000.0 * punct.get("запятые", 0) / len(w)
        if comma_rate < 8 and len(w) > 60:
            notes.append("Запятых мало на объём текста (%.1f на 1000 слов) — возможно, пропущены." % comma_rate)

    items.sort(key=lambda i: -i["count"])
    return {"items": items[:30], "punct": punct, "notes": notes}

# ----------------------------------------------------------------------------- правовой блок (РФ)

LEGAL_RISKS = [
    {"topic": "Признаки возбуждения ненависти / экстремизма",
     "pattern": r"(?:возбужда|разжига|пропаганд)\w*[^\n]{0,50}(?:ненавист|вражд)|(?:высшая\s+раса|превосходств\w*\s+рас\w*|нечеловечес\w*)",
     "articles": ["ст. 282 УК РФ (возбуждение ненависти либо вражды)",
                  "ст. 280 УК РФ (публичные призывы к экстремистской деятельности)",
                  "ФЗ № 114-ФЗ «О противодействии экстремистской деятельности»"],
     "liability": "штрафы либо лишение свободы (ч. 1 ст. 282 УК РФ — до 5 лет, выше при отягчающих)"},
    {"topic": "Признаки оправдания терроризма / призывов к нему",
     "pattern": r"(?:оправд\w*|одобр\w*|призыв\w*)[^\n]{0,40}террориз",
     "articles": ["ст. 205.2 УК РФ", "ст. 280 УК РФ"],
     "liability": "лишение свободы до 5–7 лет (ст. 205.2 УК РФ)"},
    {"topic": "Признаки клеветы (распространение заведомо ложных порочащих сведений)",
     "pattern": r"\bклевет\w*|\bоклевет\w*|(?:распростран\w*)[^\n]{0,40}(?:ложн\w*)[^\n]{0,30}(?:пороч|сведени)",
     "articles": ["ст. 128.1 УК РФ"],
     "liability": "штраф до 500 тыс. руб. (ч. 1 ст. 128.1 УК РФ); по квалифицированным составам — до 5 млн руб. либо обязательные работы"},
    {"topic": "Признаки оскорбления чувств верующих",
     "pattern": r"(?:оскорб\w*|надругательств\w*)[^\n]{0,40}(?:верующ|религиозн\w*|святын\w*|богослужени)",
     "articles": ["ст. 148 УК РФ"],
     "liability": "штраф до 30 тыс. руб. либо лишение свободы до 1 года (ч. 1 ст. 148 УК РФ), до 5 лет (ч. 2)"},
    {"topic": "Признаки рекламы или сбыта наркотических средств",
     "pattern": r"(?:продам|продаю|купи\w*|закладк\w*|привез\w*|рейс\b)[^\n]{0,50}\b(?:мефедрон\w*|гашиш\w*|кокаин\w*|героин\w*|амфетамин\w*|каннабис\w*|марихуан\w*|лсд|меф\w*|гаш\w*|шишк\w*)\b",
     "articles": ["ст. 228.1 УК РФ (сбыт)", "ст. 228 УК РФ", "ст. 6.13 КоАП РФ (пропаганда)"],
     "liability": "по сбыту — вплоть до лишения свободы на срок от 8 лет и выше (ст. 228.1 УК РФ); за пропаганду — административный штраф"},
    {"topic": "Признаки мошенничества (схем обмана)",
     "pattern": r"мошенничеств\w*|(?:обман\w*)[^\n]{0,40}(?:вкладчик\w*|клиент\w*|покупател\w*|инвестор\w*)|(?:финансов\w*\s+|)пирамид\w*",
     "articles": ["ст. 159 УК РФ"],
     "liability": "штрафы либо лишение свободы — до 10 лет по квалифицированным составам (ст. 159 УК РФ)"},
    {"topic": "Признаки нарушения авторских прав",
     "pattern": r"без\s+(?:разрешения|согласия|лицензии)[^\n]{0,60}(?:правообладател\w*|автор\w*|копир\w*|распростран\w*)|(?:пиратск\w*|торрент\w*)[^\n]{0,30}(?:скачат|заливк|раздач)",
     "articles": ["ст. 146 УК РФ", "ст. 7.12 КоАП РФ", "ст. 1301 ГК РФ (компенсация)"],
     "liability": "штраф либо лишение свободы (ч. 3 ст. 146 УК РФ — до 6 лет); компенсация правообладателю от 10 тыс. до 5 млн руб. по ст. 1301 ГК РФ"},
    {"topic": "Признаки распространения заведомо ложной информации",
     "pattern": r"(?:публик\w*|распростран\w*|сообщ\w*)[^\n]{0,40}(?:фейк\w*|заведомо\s+ложн\w*|дезинформ\w*)",
     "articles": ["ст. 13.15 КоАП РФ"],
     "liability": "административные штрафы (для организаций — до нескольких млн руб.); при отягчающих обстоятельствах возможна уголовная ответственность"},
    {"topic": "Признаки распространения персональных данных",
     "pattern": r"(?:слив\w*|утечк\w*|продаж\w*)[^\n]{0,40}(?:персональн\w*|баз\w*|паспортн\w*)|(?:паспортн\w*\s+данн\w*)[^\n]{0,30}(?:опублик\w*|размест\w*|переда\w*)",
     "articles": ["ст. 137 УК РФ", "ФЗ № 152-ФЗ «О персональных данных»"],
     "liability": "штраф либо лишение свободы до 2 лет (ч. 1 ст. 137 УК РФ); оборотные штрафы по ст. 13.11 КоАП РФ"},
    {"topic": "Признаки материалов сексуального характера с участием несовершеннолетних",
     "pattern": r"(?:несовершеннолетн\w*|подростк\w*|малолетн\w*|детск\w*)[^\n]{0,50}(?:порнограф\w*|сексуальн\w*|интим)",
     "articles": ["ст. 242 УК РФ", "ст. 242.1 УК РФ"],
     "liability": "лишение свободы от 8 до 15 лет (ст. 242.1 УК РФ) — один из самых тяжких составов"},
]

LEGAL_NOTE = ("Это автоматическая оценка по ключевым признакам, а не юридическое заключение. "
              "Квалификацию правонарушения даёт только суд; научные, журналистские и учебные тексты, "
              "где запретные темы обсуждаются нейтрально, не образуют состава. Для точной оценки "
              "обратитесь к юристу.")

def legal_check(text, profanity=None):
    low = text.lower().replace("ё", "е")
    starts = _line_starts(text)
    def ln(pos):
        return bisect.bisect_right(starts, pos)
    risks = []
    for r in LEGAL_RISKS:
        hits = []
        for m in re.finditer(r["pattern"], low):
            kw = text[m.start():m.end()]
            masked = "".join("*" if c.isalnum() else c for c in kw)
            # цитата не выходит за границы текущей строки
            li = bisect.bisect_right(starts, m.start()) - 1
            le = starts[li + 1] - 1 if li + 1 < len(starts) else len(text)
            a = max(starts[li], m.start() - 35)
            b = min(le, m.end() + 35)
            frag = text[a:b]
            frag = frag.replace(kw, masked).strip()
            frag = re.sub(r"\s+", " ", frag)
            hits.append({"line": ln(m.start()), "quote": ("…" + frag + "…")})
            if len(hits) >= 3:
                break
        if hits:
            risks.append({"topic": r["topic"], "articles": r["articles"],
                          "liability": r["liability"], "items": hits})
    if profanity and (profanity.get("rude") or profanity.get("obscene")):
        risks.append({"topic": "Оскорбление / грубое унижение собеседника",
                      "articles": ["ст. 5.61 КоАП РФ (оскорбление)"],
                      "liability": "административный штраф; за оскорбление в сети Интернет сумма заметно выше (с 2021 года размеры повышены)",
                      "items": [{"line": None,
                                 "quote": "в тексте найдено: грубых выражений — %d, мата — %d"
                                          % (profanity.get("rude", 0), profanity.get("obscene", 0))}]})
    return {"risks": risks, "note": LEGAL_NOTE}

# ----------------------------------------------------------------------------- общий отчет

def full_check(text, use_internet=True):
    d = {"stats": stats_of(text)}
    d["originality"] = internet_check(text) if use_internet else {
        "uniqueness": None, "note": "Интернет-проверка отключена", "sources": [], "fragments": []}
    d["water"] = water_check(text)
    d["parasites"] = parasite_check(text)
    d["profanity"] = profanity_check(text)
    d["grammar_local"] = grammar_local(text)
    d["speller"] = speller_check(text)
    d["inventory"] = inventory_check(text, d["speller"])
    d["legal"] = legal_check(text, d["profanity"])
    d["coherence"] = coherence_check(text)
    d["ai"] = ai_check(text)
    return d

# ----------------------------------------------------------------------------- страница

PAGE = r"""<!doctype html>
<html lang="ru"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Ревизор — полная проверка текста</title>
<style>
:root{--bg:#0f1117;--card:#181b24;--line:#2a2f3e;--tx:#e8eaf0;--dim:#8b91a5;
--a:#7c6cff;--b:#00d4a0;--c:#ff6b8a;--warn:#ffb347}
*{box-sizing:border-box;margin:0}
body{background:var(--bg);color:var(--tx);font:16px/1.55 -apple-system,'Segoe UI',Roboto,sans-serif;
min-height:100vh;background-image:radial-gradient(800px 400px at 20% -10%,rgba(124,108,255,.18),transparent),
radial-gradient(700px 350px at 90% 0%,rgba(0,212,160,.10),transparent)}
.wrap{max-width:980px;margin:0 auto;padding:32px 20px 60px}
h1{font-size:34px;font-weight:800;letter-spacing:-.5px}
h1 span{background:linear-gradient(90deg,var(--a),var(--b));-webkit-background-clip:text;background-clip:text;color:transparent}
.sub{color:var(--dim);margin:6px 0 26px}
.card{background:var(--card);border:1px solid var(--line);border-radius:16px;padding:20px;margin-bottom:18px}
textarea{width:100%;min-height:220px;background:#0d0f15;border:1px solid var(--line);border-radius:12px;
color:var(--tx);padding:14px;font:15px/1.5 inherit;resize:vertical}
textarea:focus{outline:none;border-color:var(--a)}
.row{display:flex;gap:12px;align-items:center;margin-top:14px;flex-wrap:wrap}
button{background:linear-gradient(90deg,var(--a),#9a8cff);border:none;color:#fff;font-weight:700;
padding:13px 28px;border-radius:12px;font-size:16px;cursor:pointer;transition:.2s}
button:hover{transform:translateY(-1px);filter:brightness(1.1)}
button:disabled{opacity:.5;cursor:wait}
.filebtn{background:#20242f;color:var(--tx);font-weight:500;padding:13px 22px;border-radius:12px;cursor:pointer;display:inline-block}
input[type=file]{display:none}
.hint{color:var(--dim);font-size:13px}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(200px,1fr));gap:16px;margin-top:8px}
.score{background:var(--card);border:1px solid var(--line);border-radius:16px;padding:22px;text-align:center}
.ring{width:110px;height:110px;margin:0 auto 10px;border-radius:50%;
display:flex;align-items:center;justify-content:center;font-size:25px;font-weight:800}
.label{color:var(--dim);font-size:13px;font-weight:600;text-transform:uppercase;letter-spacing:.5px}
.src{display:flex;justify-content:space-between;padding:10px 0;border-bottom:1px solid var(--line);gap:12px;align-items:center}
.src:last-child{border:none}
.src a{color:var(--a);text-decoration:none;word-break:break-all}
.bar{height:6px;background:#0d0f15;border-radius:4px;overflow:hidden;flex:1;align-self:center}
.bar i{display:block;height:100%;border-radius:4px}
.frag{background:#0d0f15;border:1px solid #3a2a3a;border-left:3px solid var(--c);border-radius:8px;
padding:10px 14px;margin:10px 0;font-size:14px;color:#c9cede}
.frag small{color:var(--dim);display:block;margin-top:4px}
.mrow{display:flex;justify-content:space-between;padding:9px 0;border-bottom:1px solid var(--line);gap:14px;align-items:baseline}
.mrow:last-child{border:none}
.mrow .val{font-weight:700;white-space:nowrap}
.verdict{padding:12px 16px;border-radius:12px;margin-top:14px;font-weight:600}
.v-ok{background:rgba(0,212,160,.12);color:var(--b)}
.v-mid{background:rgba(255,179,71,.12);color:var(--warn)}
.v-bad{background:rgba(255,107,138,.12);color:var(--c)}
.spin{width:18px;height:18px;border:2px solid rgba(255,255,255,.3);border-top-color:#fff;
border-radius:50%;display:inline-block;vertical-align:-4px;margin-right:8px;animation:s .8s linear infinite}
@keyframes s{to{transform:rotate(360deg)}}
h2{font-size:19px;margin-bottom:10px}
.note{color:var(--dim);font-size:13px;margin-top:10px}
.ex{background:#0d0f15;border-radius:8px;padding:8px 12px;margin:6px 0;font-size:14px;color:#c9cede;word-break:break-word}
</style></head><body><div class="wrap">
<h1>Ре<span>визор</span></h1>
<div class="sub">Плагиат по интернету · уникальность · вода · паразиты · мат и грубость · грамотность · осмысленность</div>

<div class="card">
<textarea id="txt" placeholder="Вставьте текст или загрузите документ..."></textarea>
<div class="row">
<button id="go" onclick="check()">Проверить текст</button>
<label class="filebtn">Загрузить файл<input type="file" accept=".txt,.md,.docx" onchange="loadFile(this)"></label>
<span class="hint" id="fname"></span>
<label style="margin-left:auto;color:var(--dim);font-size:14px">
<input type="checkbox" id="inet" checked> проверка по интернету</label>
</div>
</div>

<div id="res"></div>

<div class="note">Интернет-проверка ищет ваши предложения поисковиками и скачивает найденные страницы.
Осмысленность и детектор ИИ — эвристики, а не приговор. Тексты нигде не сохраняются; орфография проверяется сервисом «Спеллер» Яндекса.</div>
</div>

<script>
const txt=document.getElementById('txt'),res=document.getElementById('res');
let fileData=null,fileName='';

function loadFile(inp){const f=inp.files[0];if(!f)return;fileName=f.name;
document.getElementById('fname').textContent=f.name;
const r=new FileReader();r.onload=()=>{fileData=r.result.split(',')[1];};
r.readAsDataURL(f);}

function ring(p,color){const a=(p==null?0:p)*3.6;
return 'conic-gradient('+color+' '+a+'deg,#0d0f15 '+a+'deg)';}

function ringCard(label,val,color,suffix){
const shown=(val==null?'—':val+(suffix||''));
const cls=val==null?'v-mid':val>=70?(color==='var(--c)'?'v-bad':'v-ok'):(color==='var(--c)'?'v-ok':val>=40?'v-mid':'v-bad');
return '<div class="score"><div class="ring" style="background:'+ring(val,color)+'"><span>'+shown+'</span></div>'+
'<div class="label">'+label+'</div></div>';}

async function check(){
const paste=txt.value.trim();
if(!paste&&!fileData){alert('Вставьте текст или загрузите файл');return;}
const btn=document.getElementById('go');btn.disabled=true;
btn.innerHTML='<span class="spin"></span>Анализируем... это может занять до минуты';
res.innerHTML='';
try{
const r=await fetch('/api/check',{method:'POST',headers:{'Content-Type':'application/json'},
body:JSON.stringify({text:paste,file:fileData,name:fileName,internet:document.getElementById('inet').checked})});
const d=await r.json();window.__report=d;render(d);
}catch(e){res.innerHTML='<div class="card v-bad">Ошибка запроса</div>';}
btn.disabled=false;btn.textContent='Проверить текст';
}

function vc(v,goodLow){if(v==null)return 'v-mid';const bad=goodLow?(v>=60):(v<40);
return bad?'v-bad':goodLow?(v>=30?'v-mid':'v-ok'):(v>=70?'v-ok':'v-mid');}

function render(d){
let h='<div class="grid">';
h+=ringCard('Оригинальность',d.originality.uniqueness,'var(--b)','%');
h+=ringCard('Вода',d.water.percent,'var(--c)','%');
h+=ringCard('Осмысленность',d.coherence.score,'var(--b)');
h+=ringCard('Похожесть на ИИ',d.ai.score,'var(--c)');
h+='</div>';
if(d.originality.note)h+='<div class="card"><div class="verdict v-mid">'+d.originality.note+'</div></div>';
if(d.originality.sources&&d.originality.sources.length){
h+='<div class="card"><h2>Источники совпадений</h2>';
d.originality.sources.forEach(s=>{h+='<div class="src"><a href="https://'+s.domain+'" target="_blank" rel="noopener">'+s.domain+'</a><div class="bar"><i style="width:'+s.similarity+'%;background:var(--c)"></i></div><b>'+s.similarity+'%</b></div>';});
h+='</div>';}
if(d.originality.fragments&&d.originality.fragments.length){
h+='<div class="card"><h2>Заимствованные фрагменты</h2>';
d.originality.fragments.forEach(f=>{h+='<div class="frag">«'+esc(f.text)+'...»<small>источник: '+f.source+'</small></div>';});
h+='</div>';}
const pr=d.profanity;
h+='<div class="card"><h2>Мат и грубость</h2>';
if(!pr.obscene&&!pr.rude)h+='<div class="verdict v-ok">Не найдено</div>';
else{if(pr.obscene)h+='<div class="verdict v-bad">Мат: '+pr.obscene+' совпадений</div>';
if(pr.rude)h+='<div class="verdict v-mid">Грубые слова: '+pr.rude+'</div>';}
(pr.examples||[]).forEach(e=>{h+='<div class="ex">'+esc(e.w)+'</div>';});
if(pr.note)h+='<div class="note">'+pr.note+'</div>';
h+='</div>';
h+='<div class="card"><h2>Слова-паразиты</h2>';
if(d.parasites.rate==null)h+='<div class="verdict v-mid">'+d.parasites.note+'</div>';
else{h+='<div class="verdict '+(d.parasites.rate<10?'v-ok':d.parasites.rate<25?'v-mid':'v-bad')+'">'+d.parasites.rate+' на 1000 слов</div>';
d.parasites.items.forEach(i=>{h+='<div class="mrow"><span>'+esc(i.phrase)+'</span><span class="val">'+i.count+' раз</span></div>';});}
h+='</div>';
if(d.water.items&&d.water.items.length){
h+='<div class="card"><h2>Вода: из чего состоит</h2>';
d.water.items.forEach(i=>{h+='<div class="mrow"><span>'+esc(i.phrase)+'</span><span class="val">'+i.count+' раз</span></div>';});
h+='</div>';}
const g=d.grammar_local||[];
h+='<div class="card"><h2>Грамотность</h2>';
const sp=d.speller;
if(sp&&sp.count>0)g.unshift({name:'Орфография (Спеллер Яндекса)',count:sp.count,hint:'',examples:sp.examples.map(e=>e.word+' → '+e.fix)});
if(!g.length)h+='<div class="verdict v-ok">Замечаний не найдено</div>';
g.forEach(i=>{h+='<div class="mrow"><div><b>'+esc(i.name)+'</b><br><small>'+(i.hint||'')+'</small>'+(i.examples||[]).map(e=>'<div class="ex">'+esc(typeof e==='string'?e:(e.word||''))+'</div>').join('')+'</div><span class="val">'+i.count+'</span></div>';});
if(sp==null)h+='<div class="note">Сервис орфографии недоступен — проверена только локальная грамматика.</div>';
h+='</div>';
if(d.ai.metrics&&d.ai.metrics.length){
h+='<div class="card"><h2>Признаки ИИ-текста</h2>';
d.ai.metrics.forEach(m=>{h+='<div class="mrow"><div>'+m[0]+'<br><small>'+m[2]+'</small></div><span class="val">'+m[1]+'</span></div>';});
h+='<div class="note">Эвристика, а не приговор: шаблонно написанный человеческий текст тоже набирает баллы.</div></div>';}
const inv=d.inventory;
if(inv){
h+='<div class="card"><h2>Инвентаризация: что, где и сколько</h2>';
if(!inv.items||!inv.items.length)h+='<div class="verdict v-ok">Ничего примечательного не найдено</div>';
inv.items.forEach(i=>{h+='<div class="mrow"><div><b>'+esc(i.name)+'</b>'+(i.lines&&i.lines.length?'<br><small>строки: '+i.lines.join(', ')+'</small>':'')+(i.hint?'<br><small>'+esc(i.hint)+'</small>':'')+'</div><span class="val">'+i.count+'</span></div>';});
(inv.notes||[]).forEach(n=>{h+='<div class="note">'+esc(n)+'</div>';});
h+='<div class="note">«Строки» — номера строк исходного текста, где встретилось.</div></div>';
}
h+='<div class="card"><h2>Статистика</h2><div class="mrow"><span>Слов</span><span class="val">'+d.stats.words+'</span></div>'+
'<div class="mrow"><span>Предложений</span><span class="val">'+d.stats.sentences+'</span></div>'+
'<div class="mrow"><span>Символов</span><span class="val">'+d.stats.chars+'</span></div>'+
'<div class="mrow"><span>Время чтения</span><span class="val">~'+d.stats.read_min+' мин</span></div></div>';
const lg=d.legal;
if(lg){
h+='<div class="card"><h2>Правовой блок (законодательство РФ)</h2>';
if(!lg.risks||!lg.risks.length)h+='<div class="verdict v-ok">Явных признаков правонарушений не найдено</div>';
else lg.risks.forEach(r=>{
h+='<div class="verdict v-bad">'+esc(r.topic)+'</div>';
(r.items||[]).forEach(e=>{h+='<div class="ex">'+(e.line?'строка '+e.line+': ':'')+esc(e.quote)+'</div>';});
h+='<div class="mrow"><span>Статьи</span><span class="val" style="max-width:70%">'+r.articles.map(esc).join('; ')+'</span></div>';
h+='<div class="note">Ответственность: '+esc(r.liability)+'</div>';
});
h+='<div class="note">'+esc(lg.note)+'</div></div>';
}
h+='<div class="card"><button onclick="downloadReport()">Скачать отчёт (.txt)</button></div>';
res.innerHTML=h;
window.scrollTo({top:document.body.scrollHeight,behavior:'smooth'});
}

function esc(s){return String(s).replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;');}

function downloadReport(){
const d=window.__report;if(!d)return;
let t='ОТЧЕТ РЕВИЗОР\n============\n\n';
t+='Слов: '+d.stats.words+', предложений: '+d.stats.sentences+', символов: '+d.stats.chars+'\n';
t+='Оригинальность (интернет): '+(d.originality.uniqueness==null?d.originality.note:d.originality.uniqueness+'%')+'\n';
if(d.originality.sources&&d.originality.sources.length)t+='Источники: '+d.originality.sources.map(s=>s.domain+' ('+s.similarity+'%)').join(', ')+'\n';
t+='Вода: '+(d.water.percent==null?d.water.note:d.water.percent+'%')+'\n';
t+='Паразиты: '+(d.parasites.rate==null?d.parasites.note:d.parasites.rate+' на 1000 слов')+'\n';
t+='Мат: '+d.profanity.obscene+', грубость: '+d.profanity.rude+'\n';
if(d.profanity.examples&&d.profanity.examples.length)t+='Примеры (замазаны): '+d.profanity.examples.map(e=>e.w).join(', ')+'\n';
t+='Осмысленность: '+(d.coherence.score==null?d.coherence.note:d.coherence.score+'/100')+'\n';
t+='Похожесть на ИИ: '+(d.ai.score==null?d.ai.note:d.ai.score+'/100')+'\n\nГРАМОТНОСТЬ\n';
const g=d.grammar_local||[];const sp=d.speller;
if(sp&&sp.count)g.unshift({name:'Орфография (Спеллер Яндекса)',count:sp.count,hint:'',examples:sp.examples.map(e=>e.word+' -> '+e.fix)});
if(!g.length&&!sp)t+='замечаний нет\n';
g.forEach(i=>{t+='- '+i.name+': '+i.count+(i.examples&&i.examples.length?' (например: '+i.examples.slice(0,3).join('; ')+')':'')+'\n';});
if(d.inventory){
t+='\nИНВЕНТАРИЗАЦИЯ ТЕКСТА (что, где и сколько)\n';
if(d.inventory.items&&d.inventory.items.length)d.inventory.items.forEach(i=>{t+='- '+i.name+': '+i.count+(i.lines&&i.lines.length?' (строки: '+i.lines.join(', ')+')':'')+'\n';});
else t+='- примечательных совпадений нет\n';
if(d.inventory.punct&&Object.keys(d.inventory.punct).length){t+='Знаки препинания: ';Object.keys(d.inventory.punct).forEach(k=>{t+=k+' — '+d.inventory.punct[k]+'; ';});t+='\n';}
(d.inventory.notes||[]).forEach(n=>{t+='! '+n+'\n';});
}
if(d.legal){
t+='\nПРАВОВОЙ БЛОК (законодательство РФ)\n';
if(!d.legal.risks||!d.legal.risks.length)t+='Явных признаков правонарушений не найдено.\n';
else d.legal.risks.forEach(r=>{t+='\n- '+r.topic+'\n';
(r.items||[]).forEach(e=>{t+='  Фрагмент'+(e.line?' (строка '+e.line+')':'')+': '+e.quote+'\n';});
t+='  Статьи: '+r.articles.join('; ')+'\n';
t+='  Ответственность: '+r.liability+'\n';});
t+='\nВАЖНО: '+d.legal.note+'\n';
}
const blob=new Blob([t],{type:'text/plain;charset=utf-8'});
const a=document.createElement('a');a.href=URL.createObjectURL(blob);
a.download='otchet.txt';a.click();
}
</script></body></html>"""

# ----------------------------------------------------------------------------- сервер

class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _send(self, code, body, ctype="application/json; charset=utf-8"):
        data = body if isinstance(body, bytes) else body.encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if self.path in ("/", "/index.html"):
            self._send(200, PAGE, "text/html; charset=utf-8")
        else:
            self._send(404, "not found", "text/plain; charset=utf-8")

    def do_POST(self):
        try:
            length = int(self.headers.get("Content-Length", 0))
            raw = self.rfile.read(min(length, 5 * 1024 * 1024))
        except Exception:
            self._send(400, '{"error":"bad request"}')
            return

        if self.path == "/api/check":
            try:
                payload = json.loads(raw.decode("utf-8"))
                text = (payload.get("text") or "")[:MAX_CHARS]
                if payload.get("file"):
                    text = decode_file(payload.get("name") or "doc",
                                       base64.b64decode(payload["file"]))[:MAX_CHARS]
                if not text.strip():
                    self._send(400, json.dumps({"error": "Пустой текст"}, ensure_ascii=False))
                    return
                d = full_check(text, bool(payload.get("internet")))
                self._send(200, json.dumps(d, ensure_ascii=False))
            except Exception as e:
                self._send(500, json.dumps({"error": str(e)[:200]}, ensure_ascii=False))
        else:
            self._send(404, "not found", "text/plain; charset=utf-8")

if __name__ == "__main__":
    print("Ревизор: http://localhost:%d" % PORT)
    ThreadingHTTPServer(("0.0.0.0", PORT), Handler).serve_forever()
