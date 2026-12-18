import os
import sys
import tempfile

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

# Must be set BEFORE app.py is imported, since app.py reads these at
# import time and refuses to start without a real secret key.
os.environ["APP_SECRET_KEY"] = "test-only-random-key-not-used-in-prod"
_tmp_db = tempfile.NamedTemporaryFile(suffix=".db", delete=False)
os.environ["APP_DB_PATH"] = _tmp_db.name

import app as flask_app_module  # noqa: E402


@pytest.fixture()
def client():
    flask_app_module.init_db()
    flask_app_module.app.config["TESTING"] = True
    with flask_app_module.app.test_client() as c:
        yield c
    os.remove(_tmp_db.name)
    open(_tmp_db.name, "a").close()  # recreate empty file for next test
