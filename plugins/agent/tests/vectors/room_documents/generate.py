"""Write the vectors of the four room documents.

One minimal document of each kind with its BLAKE3, and the same document
refused three ways. The JSON and BLAKE3 here share no code with the plugin.
Regenerate with:

    PYTHONDONTWRITEBYTECODE=1 /usr/bin/python3.11 generate.py
"""

import importlib.util
import json
from pathlib import Path

HERE = Path(__file__).parent


def load(path):
    spec = importlib.util.spec_from_file_location("provider_vectors", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


digest = load(HERE.parent / "model_provider" / "generate.py").digest


def canonical(value):
    # RFC 8785 for objects, arrays, ASCII strings, integers and null.
    return json.dumps(value, sort_keys=True, separators=(",", ":"))


def trigger(code, role):
    return {"code": code, "event": "act", "role": role, "topic": None}


ACT_TEXTS = [
    "{actor} greets {target}.",
    "{actor} asks {target} about {topic}.",
    "{actor} tells {target} about {topic}.",
    "{actor} makes {target} an offer on {topic}.",
    "{actor} says yes to {target} on {topic}.",
    "{actor} says no to {target} on {topic}.",
    "{actor} says goodbye to {target}.",
]

DOCUMENTS = {
    "resident_goals": {
        "schema": "pigloros.resident-goals.v1",
        "goals": [
            {
                "code": 1,
                "label": "make a friend",
                "progress": [{**trigger(1, "actor"), "delta": 1}],
                "target": 10,
            }
        ],
    },
    "resident_memory_codes": {
        "schema": "pigloros.resident-memory-codes.v1",
        "kinds": [
            {
                "code": 1,
                "label": "was greeted",
                "reinforce": 10,
                "salience": 100,
                "trigger": trigger(1, "target"),
            }
        ],
    },
    "speech_topics": {
        "schema": "pigloros.speech-topics.v1",
        "topics": [{"code": 1, "label": "weather"}],
    },
    "speech_templates": {
        "schema": "pigloros.speech-templates.v1",
        "language": "en",
        "templates": [
            {"act": act, "text": text, "topic": None}
            for act, text in enumerate(ACT_TEXTS, 1)
        ],
    },
}


def vector(value):
    text = canonical(value)
    members = list(value.items())
    wrong_order = json.dumps(dict(sorted(members, reverse=True)), separators=(",", ":"))
    assert wrong_order != text
    return {
        "document": text,
        "blake3": digest(text.encode()).hex(),
        "extra_member": canonical({**value, "zz": 1}),
        "wrong_order": wrong_order,
        "non_canonical": text.replace(":", ": ", 1),
    }


vectors = {name: vector(value) for name, value in DOCUMENTS.items()}
(HERE / "vectors.json").write_text(json.dumps(vectors, indent=1, sort_keys=True) + "\n")
