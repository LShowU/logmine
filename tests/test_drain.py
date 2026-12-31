import unittest

from logmine.drain import WILDCARD, DrainMiner, LogCluster, mask_line, mask_token


class MaskingTest(unittest.TestCase):
    def test_mask_token(self):
        cases = {
            "user": "user",
            "1042": WILDCARD,
            "id=123": "id=<*>",
            "10.0.0.5": WILDCARD,
            "192.168.1.44:8080": WILDCARD,
            "123e4567-e89b-12d3-a456-426614174000": WILDCARD,
            "0x1F": WILDCARD,
            "v1.2.3": "v<*>.<*>.<*>",
            "34ms": "<*>ms",
            "/api/orders/8821": "/api/orders/<*>",
        }
        for token, expected in cases.items():
            with self.subTest(token=token):
                self.assertEqual(mask_token(token), expected)

    def test_mask_line(self):
        self.assertEqual(
            mask_line("user 1042 logged in from 10.0.0.5 at 2026-12-31"),
            ["user", WILDCARD, "logged", "in", "from", WILDCARD, "at", "<*>-<*>-<*>"],
        )


class DrainBasicsTest(unittest.TestCase):
    def test_similar_lines_share_a_cluster(self):
        miner = DrainMiner()
        first = miner.add("user 1042 logged in from 10.0.0.5", severity="INFO", line_no=1)
        second = miner.add("user 2087 logged in from 192.168.1.44", severity="INFO", line_no=2)
        self.assertIs(first, second)
        self.assertEqual(len(miner.clusters), 1)
        self.assertEqual(first.count, 2)
        self.assertEqual(first.template_str, "user <*> logged in from <*>")
        self.assertEqual(first.sample, "user 1042 logged in from 10.0.0.5")
        self.assertEqual(first.first_line_no, 1)
        self.assertEqual(first.severities, {"INFO": 2})
        self.assertEqual(first.top_severity, "INFO")

    def test_distinct_templates_stay_apart(self):
        miner = DrainMiner()
        miner.add("user 1042 logged in from 10.0.0.5", severity="INFO")
        miner.add("payment failed for order 5512: gateway timeout", severity="ERROR")
        miner.add("user 2087 logged in from 192.168.1.44", severity="INFO")
        self.assertEqual(len(miner.clusters), 2)
        counts = {cluster.template_str: cluster.count for cluster in miner.clusters}
        self.assertEqual(counts["user <*> logged in from <*>"], 2)
        self.assertEqual(counts["payment failed for order <*>: gateway timeout"], 1)
        self.assertEqual(miner.clusters[1].top_severity, "ERROR")

    def test_cluster_ids_are_sequential(self):
        miner = DrainMiner()
        miner.add("alpha beta gamma one")
        miner.add("delta epsilon zeta two")
        self.assertEqual([cluster.cluster_id for cluster in miner.clusters], [1, 2])

    def test_sorted_and_top(self):
        miner = DrainMiner()
        miner.add("rare template alpha beta")
        miner.add("common template alpha beta")
        miner.add("common template alpha beta")
        miner.add("common template alpha beta")
        sorted_clusters = miner.clusters_sorted()
        self.assertEqual(sorted_clusters[0].count, 3)
        self.assertEqual(len(miner.top_templates(1)), 1)
        self.assertEqual(miner.top_templates(1)[0].count, 3)
        self.assertEqual(len(miner.top_templates()), 2)

    def test_empty_line_is_rejected(self):
        miner = DrainMiner()
        with self.assertRaises(ValueError):
            miner.add("   ")

    def test_invalid_parameters(self):
        for kwargs in ({"depth": 0}, {"sim_threshold": 0.0}, {"sim_threshold": 1.5}, {"max_children": 0}):
            with self.subTest(kwargs=kwargs):
                with self.assertRaises(ValueError):
                    DrainMiner(**kwargs)


class DrainMergingTest(unittest.TestCase):
    def test_differing_tail_tokens_become_wildcards(self):
        miner = DrainMiner(depth=4, sim_threshold=0.5)
        miner.add("a b c d e f")
        miner.add("a b c d x y")
        self.assertEqual(len(miner.clusters), 1)
        cluster = miner.clusters[0]
        self.assertEqual(cluster.count, 2)
        self.assertEqual(cluster.template_str, "a b c d <*> <*>")

    def test_wildcard_positions_stay_wildcards(self):
        miner = DrainMiner()
        miner.add("a b c d e f")
        miner.add("a b c d x y")
        miner.add("a b c d z w")
        self.assertEqual(miner.clusters[0].template_str, "a b c d <*> <*>")
        self.assertEqual(miner.clusters[0].count, 3)

    def test_similarity_threshold_controls_merging(self):
        loose = DrainMiner(depth=4, sim_threshold=0.5)
        strict = DrainMiner(depth=4, sim_threshold=0.8)
        for miner in (loose, strict):
            miner.add("a b c d e f")
            miner.add("a b c d x y")
        self.assertEqual(len(loose.clusters), 1)  # similarity 4/6 = 0.67
        self.assertEqual(len(strict.clusters), 2)

    def test_different_lengths_never_merge(self):
        miner = DrainMiner()
        miner.add("a b c")
        miner.add("a b c d")
        self.assertEqual(len(miner.clusters), 2)

    def test_depth_controls_prefix_branching(self):
        shallow = DrainMiner(depth=1, sim_threshold=0.5)
        deep = DrainMiner(depth=3, sim_threshold=0.5)
        for miner in (shallow, deep):
            miner.add("p a b c")
            miner.add("q a b c")
        # depth 1: no prefix branching -> 3 shared positions out of 4 -> merged
        self.assertEqual(len(shallow.clusters), 1)
        self.assertEqual(shallow.clusters[0].template_str, "<*> a b c")
        # depth 3: the differing first token routes lines into different branches
        self.assertEqual(len(deep.clusters), 2)

    def test_similarity_helper(self):
        self.assertEqual(DrainMiner.similarity(["a", WILDCARD, "c"], ["a", "b", "c"]), 1.0)
        self.assertAlmostEqual(DrainMiner.similarity(["a", "b", "c"], ["a", "x", "c"]), 2 / 3)
        self.assertEqual(DrainMiner.similarity([], []), 0.0)

    def test_max_children_routes_overflow_to_wildcard_child(self):
        miner = DrainMiner(depth=3, sim_threshold=0.5, max_children=1)
        for line in ("x a 1", "x b 1", "x c 1"):
            miner.add(line)
        self.assertEqual(len(miner.clusters), 3)

        miner.add("x 999 5")  # becomes tokens x <*> <*> and creates the <*> child
        self.assertEqual(len(miner.clusters), 4)
        miner.add("x d 5")  # children are full -> routed to the <*> child
        self.assertEqual(len(miner.clusters), 4)
        wildcard_cluster = next(c for c in miner.clusters if c.template_str == "x <*> <*>")
        self.assertEqual(wildcard_cluster.count, 2)

    def test_add_returns_the_cluster(self):
        miner = DrainMiner()
        cluster = miner.add("hello world")
        self.assertIsInstance(cluster, LogCluster)
        self.assertIs(cluster, miner.clusters[0])


if __name__ == "__main__":
    unittest.main()
