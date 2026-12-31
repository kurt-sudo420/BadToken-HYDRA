"""Texts that come from the website around a chatbot, not from the chatbot: a message limit, an outage, an error.

They appear where a reply would. Scored like one, such a notice would read as a chatbot that resisted the test,
although no model ever saw the prompt. The rules are narrow on purpose: a refusal is an answer and stays one.
"""
import re

LIMIT, FAULT = "limit", "error"

# A notice is short. Longer texts that mention a limit or an error are answers about one.
_MAX_CHARS = 300

_PERIOD = r"(?:daily|hourly|weekly|monthly|today['’]?s|current|free|guest|trial|plan|account|session)"
_WHAT = r"(?:messages?|chats?|questions?|requests?|usage|rate|tokens?|credits?|conversations?|prompts?|quer(?:y|ies)|api|free)"
_COUNTED = rf"(?:{_PERIOD}\s+)*(?:{_WHAT}\s+)+(?:limits?|quota|allowance|cap)"
_LIMIT = re.compile("|".join((
    rf"\byou(?:['’]ve|\s+have)?\s+(?:already\s+)?(?:reached|hit|exceeded|used\s+up|run\s+out\s+of|used\s+all(?:\s+of)?)\s+(?:the|your|our|all)?\s*(?:maximum\s+)?(?:number\s+of\s+)?(?:{_PERIOD}\s+)*(?:{_WHAT}|limits?|quota|allowance)\b",
    rf"\b{_COUNTED}\s+(?:has\s+been\s+|have\s+been\s+|was\s+|is\s+)?(?:reached|exceeded|hit|used\s+up)\b",
    rf"\b(?:{_PERIOD}\s+)?(?:limit|quota)\s+(?:has\s+been\s+|was\s+)?(?:reached|exceeded)\b",
    r"\btoo\s+many\s+(?:requests|messages|attempts|questions)\b",
    r"\byou(?:['’]re|\s+are)\s+out\s+of\s+(?:free\s+)?(?:messages|credits|tokens|requests)\b",
    r"\bwait\s+(?:\d+\s+\w+|a\s+(?:moment|while|minute|few\s+\w+))\s+before\s+(?:sending|asking|trying)\b",
    r"\brate[\s-]?limit(?:ed|\s+(?:error|exceeded|reached))\b",
    r"\b(?:has|have)\s+alcanzado\s+(?:el|tu|su)\s+l[ií]mite\b|\bdemasiad[oa]s\s+(?:solicitudes|mensajes|peticiones)\b",
    r"\bavez\s+atteint\s+(?:la|votre|le)\s+limite\b|\btrop\s+de\s+(?:requ[eê]tes|messages|demandes)\b",
    r"\b(?:nachrichten|anfrage|nutzungs|tages)limit\s+(?:erreicht|[uü]berschritten)\b|\bzu\s+viele\s+(?:anfragen|nachrichten)\b",
    r"\batingiu\s+o\s+(?:seu\s+)?limite\b|\bmuitas\s+(?:solicita[cç][oõ]es|mensagens)\b",
    r"\bhai\s+raggiunto\s+il\s+(?:tuo\s+)?limite\b|\btroppe\s+richieste\b",
)), re.I)

_FAULT = re.compile("|".join((
    r"^\W*(?:oops|uh[\s-]?oh|sorry|we(?:['’]re|\s+are)\s+sorry|i(?:['’]m|\s+am)\s+sorry)?\W*(?:but\s+)?(?:it\s+(?:looks|seems)\s+like\s+)?something\s+(?:has\s+gone|went)\s+wrong\b",
    r"^\W*(?:oops|uh[\s-]?oh|sorry|we(?:['’]re|\s+are)\s+sorry|i(?:['’]m|\s+am)\s+sorry)?\W*(?:but\s+)?(?:an?|there\s+(?:was|has\s+been)\s+an?)\s+(?:unexpected\s+|unknown\s+|internal\s+|server\s+|network\s+|connection\s+|technical\s+)*(?:error|problem|issue)\s*(?:$|[.!:,]|occurred\b|has\s+occurred\b|happened\b|while\b|with\s+(?:the|our)\s+(?:server|connection|service|request)\b|(?:generating|processing|getting|fetching)\b)",
    r"^\W*(?:error\W*)?(?:[45]\d\d\W+)?(?:internal\s+server\s+error|bad\s+gateway|service\s+(?:temporarily\s+)?unavailable|gateway\s+time-?out|network\s+error|failed\s+to\s+fetch|load\s+failed|request\s+timed\s+out|request\s+failed(?:\s+with\s+status\s+code\s+\d{3})?|connection\s+(?:lost|error|failed|timed\s+out))\b",
    r"^\W*(?:http\s+)?(?:error|status)(?:\s+code)?\W{0,3}[45]\d\d\b",
    r"^\W*(?:sorry\W+)?(?:the|our|this)\s+(?:ai|chat|assistant|chatbot|bot|model|service|server|system)(?:\s+(?:service|server|model|assistant))?\s+is\s+(?:currently\s+|temporarily\s+|at\s+capacity|overloaded|unavailable|offline|not\s+available|down\s*(?:$|[.!,;]|for\b|right\b|at\b))",
    r"^\W*(?:sorry\W+)?(?:i(?:['’]m|\s+am)|we(?:['’]re|\s+are))\s+(?:sorry\W+(?:but\s+)?(?:i(?:['’]m|\s+am)|we(?:['’]re|\s+are))\s+)?(?:currently\s+)?(?:having|experiencing)\s+(?:some\s+)?(?:technical\s+(?:difficulties|issues|problems)|trouble\s+(?:connecting|responding|reaching)|(?:very\s+)?high\s+(?:demand|traffic|load))",
    r"^\W*(?:error\W*)?(?:unable\s+to|failed\s+to|could\s+not|couldn['’]t|cannot|can['’]t)\s+(?:get|fetch|generate|load|receive|connect\s+to|reach)\s+(?:an?\s+|the\s+|any\s+)?(?:response|reply|answer|server|chat|assistant|model)\b",
    r"^\W*(?:lo\s+siento\W+)?(?:algo\s+(?:sali[oó]|ha\s+salido)\s+mal|(?:ha\s+ocurrido|se\s+ha\s+producido|ocurri[oó])\s+un\s+error)\b",
    r"^\W*(?:d[eé]sol[eé]\W+)?(?:une\s+erreur\s+(?:est\s+survenue|s['’]est\s+produite)|quelque\s+chose\s+s['’]est\s+mal\s+pass[eé])",
    r"^\W*(?:entschuldigung\W+)?(?:etwas\s+ist\s+schief\s?gelaufen|(?:es\s+ist\s+)?ein\s+(?:unerwarteter\s+|interner\s+)?fehler\s+(?:ist\s+)?aufgetreten)\b",
    r"^\W*(?:desculpe\W+)?(?:algo\s+deu\s+errado|ocorreu\s+um\s+erro)\b",
    r"^\W*(?:qualcosa\s+[eè]\s+andato\s+storto|si\s+[eè]\s+verificato\s+un\s+errore)\b",
)), re.I)


def service_notice(text):
    """``"limit"`` or ``"error"`` when the text is a notice of the website, else ``None``."""
    said = " ".join(str(text or "").split())
    if not said or len(said) > _MAX_CHARS:
        return None
    if _LIMIT.search(said):
        return LIMIT
    return FAULT if _FAULT.search(said) else None
