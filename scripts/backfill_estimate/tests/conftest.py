import sys
from pathlib import Path

SCRIPTS_DIR = Path(__file__).resolve().parents[2]
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

REPO_ROOT = Path(__file__).resolve().parents[3]
TESTDATA = Path(__file__).resolve().parent.parent / "testdata"
PARAMS_JSON = TESTDATA / "parity-params.json"
FIXTURE_JSON = TESTDATA / "feasible-fixture.json"
WINDOW_FIXTURE_JSON = TESTDATA / "window-fixture.json"
