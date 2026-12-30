"""The whole suite again, against a later compatible revision of the contract."""
import os
import shutil
import subprocess
import sys
import tempfile
import unittest

from . import later
from .stub import CONTRACT, ROOT

MARK = "PIGLOROS_LATER_RUN"


class LaterContract(unittest.TestCase):
    @unittest.skipIf(os.environ.get(MARK), "this is that run")
    def test_every_test_passes_after_compatible_additions(self):
        directory = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, directory)
        contract = os.path.join(directory, "contract")
        later.make(CONTRACT, contract)
        done = subprocess.run([sys.executable, "-I", "-B", "-m", "unittest"], cwd=ROOT, capture_output=True,
                              text=True, timeout=300,
                              env=dict(os.environ, PIGLOROS_CONTRACT=contract, **{MARK: "1"}))
        self.assertEqual(done.returncode, 0, done.stderr[-6000:])
