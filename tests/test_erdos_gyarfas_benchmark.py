import copy
import importlib.util
import itertools
from pathlib import Path
import unittest


PATH = Path(__file__).resolve().parents[1] / 'benchmarks/erdos_gyarfas_2026_10_15/check_witness.py'
SPEC = importlib.util.spec_from_file_location('erdos_gyarfas_checker', PATH)
CHECKER = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(CHECKER)


class ErdosGyarfasBenchmarkTests(unittest.TestCase):
    def test_chords_do_not_invalidate_simple_cycle(self):
        graph = {'vertices': 4, 'edges': [list(e) for e in itertools.combinations(range(4), 2)],
                 'cycle': [0, 1, 2, 3]}
        result = CHECKER.check(graph)
        self.assertTrue(result['valid'])
        self.assertFalse(result['general_conjecture_certified'])
        self.assertFalse(result['counterexample_absence_certified'])
        self.assertFalse(result['novelty_certified'])

    def test_every_small_labelled_graph_and_cycle_agrees_with_direct_definition(self):
        edges = list(itertools.combinations(range(5), 2))
        cycles = list(itertools.permutations(range(5), 4))
        for bits in range(1 << len(edges)):
            chosen = {edge for i, edge in enumerate(edges) if bits & (1 << i)}
            degrees = [sum(v in e for e in chosen) for v in range(5)]
            for cycle in cycles:
                expected = min(degrees) >= 3 and all(
                    tuple(sorted((u, v))) in chosen
                    for u, v in zip(cycle, cycle[1:] + cycle[:1]))
                value = {'vertices': 5, 'edges': [list(e) for e in chosen], 'cycle': list(cycle)}
                try:
                    actual = CHECKER.check(value)['valid']
                except ValueError:
                    actual = False
                self.assertEqual(actual, expected)

    def test_malformed_and_wrong_cycles_rejected(self):
        base = {'vertices': 4, 'edges': [list(e) for e in itertools.combinations(range(4), 2)],
                'cycle': [0, 1, 2, 3]}
        cases = []
        for bad in [True, 3, 257, '4']:
            item = copy.deepcopy(base); item['vertices'] = bad; cases.append(item)
        for bad in [[0, 1, 2], [0, 1, 2, 3, 0], [0, 1, 0, 3], [0, 1, True, 3], [0, 1, 2, 4]]:
            item = copy.deepcopy(base); item['cycle'] = bad; cases.append(item)
        for edge in [[0, 0], [1, 0], [0, 4], [True, 2], [0, 1, 2]]:
            item = copy.deepcopy(base); item['edges'][-1] = edge; cases.append(item)
        item = copy.deepcopy(base); item['edges'].pop(); cases.append(item)
        item = copy.deepcopy(base); item['extra'] = 0; cases.append(item)
        for value in cases:
            with self.subTest(value=value), self.assertRaises(ValueError):
                CHECKER.check(value)

    def test_duplicate_json_keys_are_rejected(self):
        with self.assertRaises(ValueError):
            CHECKER.no_duplicate_keys([('vertices', 4), ('vertices', 5)])


if __name__ == '__main__':
    unittest.main()
