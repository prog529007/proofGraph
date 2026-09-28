from pathlib import Path
import os
import tempfile
import unittest

from proofgraph_research.experiment_procedure import run_python_procedure


@unittest.skipUnless(os.geteuid() == 0 and Path('/run/systemd/system').is_dir(), 'native Linux root/systemd test')
class ProcedureContainmentTests(unittest.TestCase):
    def test_offline_read_only_inputs_and_bounded_candidate(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            secret = root / 'not-mounted'
            secret.write_text('private evaluator data')
            source = ('''import json, socket, sys
from pathlib import Path
problem=json.loads(Path(sys.argv[1]).read_text())
assert problem == {"example": 7}
try:
    Path(sys.argv[1]).write_text("changed")
except OSError:
    pass
else:
    raise AssertionError("input writable")
try:
    Path(''' + repr(str(secret)) + ''').read_text()
except OSError:
    pass
else:
    raise AssertionError("ambient file readable")
try:
    socket.create_connection(("1.1.1.1",443),timeout=.2)
except OSError:
    pass
else:
    raise AssertionError("network available")
Path(sys.argv[2]).write_text(json.dumps({"answer": 7}))
''').encode()
            result = run_python_procedure(source, {'example': 7}, root, timeout_seconds=5)
            self.assertEqual(result['status'], 'completed', result)
            self.assertEqual(result['candidate'], {'answer': 7})
            self.assertEqual(secret.read_text(), 'private evaluator data')

    def test_overlarge_output_not_accepted(self):
        with tempfile.TemporaryDirectory() as temporary:
            result = run_python_procedure(b'import sys; from pathlib import Path; Path(sys.argv[2]).write_bytes(b"x"*2000000)',
                                          {}, Path(temporary), timeout_seconds=5)
            self.assertNotEqual(result['status'], 'completed', result)

    def test_deadline_is_bounded(self):
        with tempfile.TemporaryDirectory() as temporary:
            result = run_python_procedure(b'import time; time.sleep(20)', {}, Path(temporary), timeout_seconds=1)
            self.assertNotEqual(result['status'], 'completed', result)

    def test_deeply_nested_candidate_is_rejected_not_checker_failure(self):
        with tempfile.TemporaryDirectory() as temporary:
            source = b'import sys; from pathlib import Path; Path(sys.argv[2]).write_text("["*200000+"0"+"]"*200000)'
            result = run_python_procedure(source, {}, Path(temporary), timeout_seconds=5)
            self.assertEqual(result['status'], 'invalid_output', result)


if __name__ == '__main__':
    unittest.main()
