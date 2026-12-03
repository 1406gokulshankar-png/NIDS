# report.py
# Purpose: write a plain-English incident report for one alert.
#   Writer 1: Google Gemini  (used if GEMINI_API_KEY is set; free keys exist)
#   Writer 2: Claude         (used if ANTHROPIC_API_KEY is set and there is no Gemini key)
#   Writer 3: a template     (used when there is no key, or when the AI call fails)
# MITRE ATT&CK IDs always come from attack_mapping.py, never from an AI.

import json
import os
import re
import urllib.error
import urllib.request

from attack_mapping import get_mitre

# ---------------- Settings you can change ----------------
TIMEOUT_SECONDS = 30
TOP_FEATURES = 5             # how many top measurements go into the report

GEMINI_BASE = "https://generativelanguage.googleapis.com/v1beta"
GEMINI_MAX_TOKENS = 2048     # Gemini may spend part of this on hidden "thinking", so keep it generous

CLAUDE_URL = "https://api.anthropic.com/v1/messages"
CLAUDE_VERSION = "2023-06-01"
CLAUDE_MODEL = "claude-haiku-5-5"
CLAUDE_MAX_TOKENS = 700
# ---------------------------------------------------------

_cache = {}   # finished reports, so the same alert is not written twice

# What we know about each attack category, used by the template writer
KNOWLEDGE = {
    "DoS": {
        "meaning": "a flood of connection attempts aimed at making a service slow or unavailable",
        "cause": "a source sending far more connection requests than the service can handle, "
                 "often leaving them half-open. It could be an attacker or a misbehaving device.",
        "actions": [
            "Check which host and service are receiving the traffic and whether they still respond.",
            "Turn on rate limiting or SYN-flood protection on the firewall or server.",
            "Identify the heaviest sources and block them temporarily if they are external addresses.",
            "Contact the ISP or a DDoS-protection provider if the flood continues.",
            "Record the time window for the incident log.",
        ],
    },
    "Probe": {
        "meaning": "scanning of hosts or ports to find out which services are open",
        "cause": "someone mapping the network, either an attacker preparing a later attack "
                 "or an authorised security scan.",
        "actions": [
            "Check whether the scanned host exposes services that should not be reachable.",
            "Close unused ports and tighten the firewall rules.",
            "Watch the same source for follow-up login attempts or exploit traffic.",
            "Confirm whether a scheduled security scan was running before blocking anything.",
        ],
    },
    "R2L": {
        "meaning": "an outsider trying to gain access to a machine, for example by guessing passwords",
        "cause": "repeated attempts to log in or abuse a service from outside the network.",
        "actions": [
            "Check the authentication logs of the targeted service for failed logins.",
            "Enforce account lockout or login rate limiting.",
            "Require strong passwords and multi-factor authentication.",
            "Reset the credentials of any account with a success after many failures.",
        ],
    },
    "U2R": {
        "meaning": "a user on a machine trying to gain administrator (root) rights",
        "cause": "an attempt to exploit a weakness to raise privileges on a host.",
        "actions": [
            "Check the affected host straight away.",
            "Review recent logins and the commands run by the account involved.",
            "Isolate the host if administrator access was gained.",
            "Apply security patches on the host.",
            "Reset the account's credentials and review other hosts it can reach.",
        ],
    },
    "Unknown": {
        "meaning": "unusual traffic that does not match any known attack category",
        "cause": "uncertain. It could be a new attack type, a misconfigured device, "
                 "or unusual but harmless activity.",
        "actions": [
            "Compare the evidence below with how this host normally behaves.",
            "Check whether the service or source is expected to be active at this time.",
            "Mark the alert as False Positive if you confirm it is harmless.",
            "Monitor for repeats or growth.",
        ],
    },
}


def build_context(alert, explanation):
    """Collect the facts the report is based on. Small, and safe to send."""
    features = []
    for f in (explanation or {}).get("features", [])[:TOP_FEATURES]:
        features.append({
            "feature": f.get("feature"),
            "value": f.get("value"),
            "direction": f.get("direction"),
        })
    return {
        "alert_type": alert["attack_type"],
        "severity": alert["severity"],
        "anomaly_score": alert["anomaly_score"],
        "connection": alert["source_info"],
        "time_utc": alert["timestamp"],
        "top_features": features,
        # The dataset's true label is deliberately NOT included.
    }


# ---------------- Template writer (no AI, always works) ----------------
def template_report(context, mitre):
    info = KNOWLEDGE.get(context["alert_type"], KNOWLEDGE["Unknown"])

    summary = (f"The system raised a {context['severity']}-severity {context['alert_type']} alert "
               f"(anomaly score {context['anomaly_score']}) on a {context['connection']} connection. "
               f"This kind of alert usually means {info['meaning']}.")
    top = context["top_features"][:3]
    if top:
        summary += " The most influential measurements were " + \
                   ", ".join(f"{f['feature']} = {f['value']}" for f in top) + "."

    actions = list(info["actions"])
    if context["severity"] in ("Critical", "High"):
        actions.insert(0, "Prioritise this alert for immediate review.")

    return {
        "summary": summary,
        "likely_cause": "Most likely " + info["cause"],
        "mitre_explanation": mitre["why"] if mitre else "",
        "recommended_actions": actions,
    }


# ---------------- Talking to an AI ----------------
SYSTEM_PROMPT = (
    "You are a security operations assistant. Write a short incident report for one alert "
    "raised by a machine-learning network intrusion detector. Use only the facts given. "
    "Write plain English for a junior analyst. The detector does not know IP addresses or "
    "host names, so do not invent any. Do not invent MITRE technique IDs. State uncertainty "
    "honestly: the alert is an estimate, not a confirmed attack. "
    "Return ONLY a JSON object with these keys: "
    '"summary" (2-3 sentences), "likely_cause" (1-2 sentences), '
    '"mitre_explanation" (one sentence on why the given MITRE technique fits, or "" if none is given), '
    '"recommended_actions" (a list of 3 to 5 short imperative sentences).'
)


def build_facts(context, mitre):
    """The facts we send to the AI (the same for every provider)."""
    return {
        "alert": context,
        "mitre_technique": ({k: mitre[k] for k in ("technique_id", "technique", "tactic")}
                            if mitre else "none (category has no mapping)"),
    }


def http_json(url, body, headers, method="POST"):
    """Send a web request and return the JSON answer. Raises RuntimeError with a readable message."""
    data = json.dumps(body, default=str).encode("utf-8") if body is not None else None
    all_headers = {"content-type": "application/json"}
    all_headers.update(headers)
    request = urllib.request.Request(url, data=data, method=method, headers=all_headers)
    try:
        with urllib.request.urlopen(request, timeout=TIMEOUT_SECONDS) as response:
            return json.loads(response.read().decode("utf-8"))
    except urllib.error.HTTPError as error:
        detail = error.read().decode("utf-8", errors="ignore")[:300]
        raise RuntimeError(f"API error {error.code}: {detail}") from None


# ----- Gemini -----
SKIP_WORDS = ("image", "tts", "audio", "live", "embedding", "native",
              "robotics", "computer", "vision", "gemma")
_gemini_model = None      # remembered after the first lookup


def gemini_model_names(api_key):
    """Names of the models your key can use for text generation."""
    data = http_json(f"{GEMINI_BASE}/models?pageSize=200", None,
                     {"x-goog-api-key": api_key}, method="GET")
    names = []
    for model in data.get("models", []):
        if "generateContent" in model.get("supportedGenerationMethods", []):
            names.append(model["name"].split("/")[-1])      # "models/xyz" -> "xyz"
    return names


def choose_model(names):
    """Pick the best stable Flash model: prefer Flash-Lite, then the highest version number."""
    def rank(name):
        match = re.search(r"gemini-(\d+(?:\.\d+)?)", name)
        version = float(match.group(1)) if match else 0.0
        is_preview = "preview" in name or "exp" in name
        return (is_preview, "lite" not in name, -version, name)    # smaller = better

    candidates = [n for n in names if n.startswith("gemini-") and "flash" in n
                  and not any(word in n for word in SKIP_WORDS)]
    return min(candidates, key=rank) if candidates else None


def pick_gemini_model(api_key):
    """GEMINI_MODEL if you set it, otherwise the best model your key can use."""
    global _gemini_model
    chosen = os.environ.get("GEMINI_MODEL", "").strip()
    if not chosen:
        if _gemini_model is None:
            _gemini_model = choose_model(gemini_model_names(api_key))
        chosen = _gemini_model
    if not chosen:
        raise RuntimeError("no Gemini Flash model was found for this key. Set GEMINI_MODEL.")
    if not re.fullmatch(r"[A-Za-z0-9._-]+", chosen):
        raise RuntimeError("GEMINI_MODEL contains unexpected characters")
    return chosen


def call_gemini(context, mitre, api_key):
    """Ask Gemini to write the report. Returns (text, model name)."""
    model = pick_gemini_model(api_key)
    body = {
        "systemInstruction": {"parts": [{"text": SYSTEM_PROMPT}]},
        "contents": [{"parts": [{"text": json.dumps(build_facts(context, mitre), default=str)}]}],
        "generationConfig": {
            "maxOutputTokens": GEMINI_MAX_TOKENS,
            "temperature": 0.3,
            "responseMimeType": "application/json",
        },
    }
    data = http_json(f"{GEMINI_BASE}/models/{model}:generateContent", body,
                     {"x-goog-api-key": api_key})

    candidates = data.get("candidates") or []
    if not candidates:
        reason = (data.get("promptFeedback") or {}).get("blockReason", "no candidates")
        raise RuntimeError(f"Gemini returned no answer ({reason})")
    parts = (candidates[0].get("content") or {}).get("parts") or []
    text = "".join(p.get("text", "") for p in parts if not p.get("thought"))
    if not text.strip():
        raise RuntimeError("Gemini returned an empty answer "
                           f"(finish reason: {candidates[0].get('finishReason')})")
    return text, model


# ----- Claude -----
def call_claude(context, mitre, api_key):
    """Ask Claude to write the report. Returns (text, model name)."""
    body = {
        "model": CLAUDE_MODEL,
        "max_tokens": CLAUDE_MAX_TOKENS,
        "system": SYSTEM_PROMPT,
        "messages": [{"role": "user", "content": json.dumps(build_facts(context, mitre), default=str)}],
    }
    data = http_json(CLAUDE_URL, body, {"x-api-key": api_key, "anthropic-version": CLAUDE_VERSION})
    text = "".join(block.get("text", "") for block in data.get("content", [])
                   if block.get("type") == "text")
    return text, CLAUDE_MODEL


def call_llm(provider, context, mitre, api_key):
    """Send the request to the chosen provider. Returns (text, model name)."""
    if provider == "gemini":
        return call_gemini(context, mitre, api_key)
    return call_claude(context, mitre, api_key)


def parse_llm_json(text):
    """Pull the JSON object out of the answer and check that it has what we need."""
    start, end = text.find("{"), text.rfind("}")      # also skips ```json fences
    if start == -1 or end == -1:
        raise ValueError("the answer contained no JSON")
    data = json.loads(text[start:end + 1])

    summary = str(data.get("summary", "")).strip()
    cause = str(data.get("likely_cause", "")).strip()
    actions = data.get("recommended_actions")
    if not summary or not cause:
        raise ValueError("summary or likely_cause is missing")
    if not isinstance(actions, list) or not actions:
        raise ValueError("recommended_actions is missing")

    return {
        "summary": summary,
        "likely_cause": cause,
        "mitre_explanation": str(data.get("mitre_explanation", "")).strip(),
        "recommended_actions": [str(a).strip() for a in actions if str(a).strip()][:6],
    }


def get_provider():
    """Which AI to use: Gemini first, then Claude. Returns (name, key) or (None, '')."""
    for provider, variable in (("gemini", "GEMINI_API_KEY"), ("claude", "ANTHROPIC_API_KEY")):
        key = os.environ.get(variable, "").strip()
        if key:
            return provider, key
    return None, ""


# ---------------- The function app.py calls ----------------
def make_report(alert, explanation, refresh=False):
    """Build the report for one alert (a dictionary from alert.to_dict())."""
    cache_key = f"{alert['id']}-{alert['attack_type']}-{alert['severity']}"
    if not refresh and cache_key in _cache:
        return _cache[cache_key]

    context = build_context(alert, explanation)
    mitre = get_mitre(alert["attack_type"])
    provider, api_key = get_provider()

    written, source, writer, model, note = None, "template", None, None, ""
    if provider:
        try:
            text, model = call_llm(provider, context, mitre, api_key)
            written = parse_llm_json(text)
            source, writer = "ai", ("Gemini" if provider == "gemini" else "Claude")
        except Exception as error:          # show the reason instead of failing
            model = None
            note = f"The AI call failed ({error}). Showing the template report instead."
    else:
        note = "No GEMINI_API_KEY or ANTHROPIC_API_KEY is set, so this is a template report."

    if written is None:
        written = template_report(context, mitre)

    report = {
        "alert_id": alert["id"],
        "source": source,            # "ai" or "template"
        "writer": writer,            # "Gemini", "Claude" or None
        "model": model,
        "note": note,
        "summary": written["summary"],
        "likely_cause": written["likely_cause"],
        "recommended_actions": written["recommended_actions"],
        # MITRE ID, name, tactic and link ALWAYS come from our own table
        "mitre": ({"technique_id": mitre["technique_id"], "technique": mitre["technique"],
                   "tactic": mitre["tactic"], "tactic_id": mitre["tactic_id"],
                   "url": mitre["url"],
                   "explanation": written["mitre_explanation"] or mitre["why"]}
                  if mitre else None),
        "evidence": context["top_features"],
        "dataset_label": (explanation or {}).get("true_label"),   # for the demo only
    }
    if not (provider and source == "template"):   # do not cache failures, so a retry can work
        _cache[cache_key] = report
    return report