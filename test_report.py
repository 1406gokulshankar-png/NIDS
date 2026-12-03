# test_report.py
# Run with:  python test_report.py

import os

import report
from attack_mapping import get_mitre

ALERT = {"id": 7, "attack_type": "DoS", "severity": "High", "anomaly_score": 0.91,
         "source_info": "tcp / http", "timestamp": "2026-11-29T10:00:00",
         "status": "New", "test_row_index": 5}
EXPLANATION = {
    "features": [{"feature": "count", "value": 229, "shap": -0.2, "direction": "pushes toward attack"},
                 {"feature": "serror_rate", "value": 1.0, "shap": -0.1, "direction": "pushes toward attack"}],
    "true_label": "neptune",
    "model": "Isolation Forest",
}
GOOD_JSON = ('{"summary": "S", "likely_cause": "C", "mitre_explanation": "M", '
             '"technique_id": "T9999", "recommended_actions": ["a", "b", "c"]}')


def clear_keys():
    for name in ("GEMINI_API_KEY", "ANTHROPIC_API_KEY", "GEMINI_MODEL"):
        os.environ.pop(name, None)
    report._cache.clear()


def test_mitre_table():
    assert get_mitre("DoS")["technique_id"] == "T1498"
    assert get_mitre("Probe")["technique_id"] == "T1046"
    assert get_mitre("R2L")["technique_id"] == "T1110"
    assert get_mitre("U2R")["technique_id"] == "T1068"
    assert get_mitre("Unknown") is None
    assert get_mitre("Normal") is None


def test_context_hides_the_dataset_label():
    context = report.build_context(ALERT, EXPLANATION)
    assert "neptune" not in str(context)
    assert len(context["top_features"]) == 2


def test_template_for_every_category():
    for category in ["DoS", "Probe", "R2L", "U2R", "Unknown"]:
        alert = dict(ALERT, attack_type=category)
        written = report.template_report(report.build_context(alert, EXPLANATION), get_mitre(category))
        assert written["summary"] and written["likely_cause"]
        assert len(written["recommended_actions"]) >= 3
        assert (written["mitre_explanation"] == "") == (category == "Unknown")


def test_urgent_first_action_only_for_high_severity():
    high = report.template_report(report.build_context(ALERT, EXPLANATION), get_mitre("DoS"))
    low = report.template_report(report.build_context(dict(ALERT, severity="Low"), EXPLANATION), get_mitre("DoS"))
    assert high["recommended_actions"][0].startswith("Prioritise")
    assert not low["recommended_actions"][0].startswith("Prioritise")


def test_parse_plain_and_fenced_json():
    assert report.parse_llm_json(GOOD_JSON)["summary"] == "S"
    assert report.parse_llm_json("```json\n" + GOOD_JSON + "\n```")["likely_cause"] == "C"


def test_parse_rejects_bad_answers():
    for bad in ["not json", '{"summary": "S"}',
                '{"summary": "", "likely_cause": "C", "recommended_actions": ["a"]}']:
        try:
            report.parse_llm_json(bad)
        except ValueError:
            continue
        raise AssertionError("should have rejected: " + bad)


def test_model_choice():
    names = ["gemini-2.5-flash", "gemini-3.5-flash", "gemini-3.5-flash-lite",
             "gemini-3.6-flash-lite-preview", "gemini-3.5-flash-image", "gemini-3.5-flash-tts",
             "gemini-3.5-pro", "gemma-3-27b-it"]
    assert report.choose_model(names) == "gemini-3.5-flash-lite"     # stable, lite, newest
    assert report.choose_model(["gemini-2.5-flash", "gemini-3.5-flash"]) == "gemini-3.5-flash"
    assert report.choose_model(["gemini-3.5-pro", "gemini-3.5-flash-image"]) is None


def test_provider_choice():
    clear_keys()
    assert report.get_provider() == (None, "")
    os.environ["ANTHROPIC_API_KEY"] = "claude-key"
    assert report.get_provider() == ("claude", "claude-key")
    os.environ["GEMINI_API_KEY"] = "gemini-key"
    assert report.get_provider() == ("gemini", "gemini-key")          # Gemini wins when both are set
    clear_keys()


def test_no_key_gives_template():
    clear_keys()
    result = report.make_report(ALERT, EXPLANATION)
    assert result["source"] == "template" and "API_KEY" in result["note"]
    assert result["mitre"]["technique_id"] == "T1498"


def test_ai_failure_falls_back_to_template():
    clear_keys()
    os.environ["GEMINI_API_KEY"] = "test-key"
    original = report.call_llm

    def boom(*args, **kwargs):
        raise RuntimeError("network down")

    report.call_llm = boom
    try:
        result = report.make_report(ALERT, EXPLANATION)
    finally:
        report.call_llm = original
        clear_keys()
    assert result["source"] == "template" and "network down" in result["note"]
    assert result["recommended_actions"]


def test_ai_text_is_used_but_mitre_comes_from_our_table():
    clear_keys()
    os.environ["GEMINI_API_KEY"] = "test-key"
    original = report.call_llm
    report.call_llm = lambda provider, context, mitre, api_key: (GOOD_JSON, "test-model")
    try:
        result = report.make_report(ALERT, EXPLANATION)
    finally:
        report.call_llm = original
        clear_keys()
    assert result["source"] == "ai" and result["summary"] == "S"
    assert result["writer"] == "Gemini" and result["model"] == "test-model"
    assert result["mitre"]["technique_id"] == "T1498"      # the AI's "T9999" is ignored


if __name__ == "__main__":
    test_mitre_table()
    test_context_hides_the_dataset_label()
    test_template_for_every_category()
    test_urgent_first_action_only_for_high_severity()
    test_parse_plain_and_fenced_json()
    test_parse_rejects_bad_answers()
    test_model_choice()
    test_provider_choice()
    test_no_key_gives_template()
    test_ai_failure_falls_back_to_template()
    test_ai_text_is_used_but_mitre_comes_from_our_table()
    print("test_report: all checks passed")