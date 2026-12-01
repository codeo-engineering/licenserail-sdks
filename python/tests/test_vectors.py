import json
import pathlib
import sys
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "src"))

from licenserail.core import (  # noqa: E402
    Fingerprint, compare_versions, evaluate, fingerprint_matches, hash_component, is_version, parse_time, verify_token,
)

VECTORS = pathlib.Path(__file__).resolve().parents[2] / "test-vectors"


def load(name):
    return json.loads((VECTORS / name).read_text(encoding="utf-8"))


class Vectors(unittest.TestCase):
    def test_tokens(self):
        v = load("tokens.json")
        for c in v["cases"]:
            payload = verify_token(c["token"], v["publicKeyPem"])
            self.assertEqual(payload is not None, c["expect"]["signatureValid"], c["name"])
            for k, val in (c["expect"].get("payload") or {}).items():
                self.assertEqual(payload.get(k), val, f"{c['name']}: {k}")

    def test_fingerprint(self):
        for c in load("fingerprint.json")["cases"]:
            self.assertEqual(hash_component(c["vendor"], c["product"], c["part"], c["raw"]), c["hash"], c)

    def test_match(self):
        for c in load("match.json")["cases"]:
            self.assertEqual(fingerprint_matches(Fingerprint.from_json(c["registered"]), Fingerprint.from_json(c["presented"])), c["matches"], c["name"])

    def test_match_strategies(self):
        for c in load("match-strategies.json")["cases"]:
            got = fingerprint_matches(Fingerprint.from_json(c["registered"]), Fingerprint.from_json(c["presented"]), c["strategy"])
            self.assertEqual(got, c["matches"], c["name"])

    def test_versions(self):
        v = load("versions.json")
        for c in v["isVersion"]:
            self.assertEqual(is_version(c["version"]), c["valid"], repr(c["version"]))
        for c in v["compare"]:
            self.assertEqual(compare_versions(c["a"], c["b"]), c["sign"], c)
            self.assertEqual(compare_versions(c["b"], c["a"]), -c["sign"], c)

    def test_evaluate(self):
        v = load("evaluate.json")
        for c in v["cases"]:
            status = evaluate(verify_token(c["token"], v["publicKeyPem"]), c["product"], Fingerprint.from_json(c["machine"]),
                              parse_time(c["now"]), parse_time(c["lastSeen"]))
            self.assertEqual(status, c["status"], c["name"])


if __name__ == "__main__":
    unittest.main()
