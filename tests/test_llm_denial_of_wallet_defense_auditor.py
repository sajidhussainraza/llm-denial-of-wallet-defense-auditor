import json
import pathlib
import sys
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))
import llm_denial_of_wallet_defense_auditor as m

ROOT = pathlib.Path(__file__).resolve().parents[1]


def load(name):
    return json.loads((ROOT / "examples" / f"sample-{name}.json").read_text())


class AuditTests(unittest.TestCase):
    def test_weights_sum_to_100(self):
        self.assertEqual(sum(w for _, _, w, _, _ in m.CHECKS), 100)

    def test_hardened_scores_100(self):
        r = m.audit(load("hardened"))
        self.assertEqual(r["overall_score"], 100.0)
        self.assertEqual(r["verdict"], "HARDENED")
        self.assertEqual(r["apps"][0]["findings"], [])

    def test_exposed_scores_28(self):
        r = m.audit(load("exposed"))
        self.assertEqual(r["overall_score"], 28.0)
        self.assertEqual(len(r["apps"][0]["findings"]), 7)

    def test_critical_scores_0(self):
        self.assertEqual(m.audit(load("critical"))["overall_score"], 0.0)

    def test_missing_controls_count_as_false(self):
        r = m.audit({"llm_apps": [{"id": "a", "criticality": "low"}]})
        self.assertEqual(r["overall_score"], 0.0)

    def test_criticality_weighting(self):
        data = {"llm_apps": [
            {"id": "a", "criticality": "critical",
             **{k: True for k, *_ in m.CHECKS}},
            {"id": "b", "criticality": "low"}]}
        # (100*4 + 0*1) / 5 = 80
        self.assertEqual(m.audit(data)["overall_score"], 80.0)

    def test_invalid_input_raises(self):
        for bad in [{}, {"llm_apps": []}, {"llm_apps": [{"criticality": "low"}]},
                    {"llm_apps": [{"id": "a", "criticality": "urgent"}]}]:
            with self.assertRaises(ValueError):
                m.audit(bad)

    def test_cli_fail_below_and_formats(self):
        ex = str(ROOT / "examples" / "sample-exposed.json")
        self.assertEqual(m.main([ex, "--fail-below", "75"]), 1)
        self.assertEqual(m.main([ex, "--format", "json"]), 0)
        self.assertEqual(m.main([ex, "--format", "csv"]), 0)
        self.assertEqual(m.main(["/nonexistent.json"]), 2)


if __name__ == "__main__":
    unittest.main()
