import unittest

from app.analytics.data_processor import load_assessment_csv
from app.analytics.security_metrics import summarize
from app.simulation.brute_force_demo import search_space
from app.simulation.dictionary_demo import demonstrate


class AnalyticsAndSimulationTests(unittest.TestCase):
    def test_valid_synthetic_csv(self):
        frame = load_assessment_csv(b"strength_score,length,entropy_category\n1,8,low\n4,24,high\n")
        result = summarize(frame)
        self.assertEqual(result["records"], 2)
        self.assertEqual(result["mean_score"], 2.5)

    def test_rejects_sensitive_csv_columns(self):
        with self.assertRaises(ValueError): load_assessment_csv(b"password,strength_score,length\nfoo,1,4\n")

    def test_rejects_invalid_scores(self):
        with self.assertRaises(ValueError): load_assessment_csv(b"strength_score,length\n5,4\n")

    def test_search_space_is_arithmetic_only(self):
        short = search_space(8, 10)
        long = search_space(16, 10)
        self.assertGreater(long["search_space_log10"], short["search_space_log10"])

    def test_dictionary_demo_local(self):
        result = demonstrate("alpha", frozenset({"alpha", "beta"}))
        self.assertEqual(result["demonstration_position"], 1)


if __name__ == "__main__": unittest.main()
