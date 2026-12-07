"""Run the independent 12-case fixture with the shipping codec in its external slot."""
import importlib.util
import os
from pathlib import Path
import re
import shlex
import tempfile
import unittest
from unittest.mock import patch

P = Path(__file__).resolve().parents[1]
external = Path(os.environ.get("SAP1_FIXTURES", Path(__file__).resolve().parent/"sap1-fixtures"))
if not (external/"runner.py").is_file() or not (external/"fixture.c").is_file():
    raise unittest.SkipTest("set SAP1_FIXTURES to the external CDC fixture directory")
spec = importlib.util.spec_from_file_location("external_sap1_runner", external/"runner.py")
model = importlib.util.module_from_spec(spec)
spec.loader.exec_module(model)

class Sap1FixtureTests(model.Sap1FixtureTests):
    @classmethod
    def setUpClass(cls):
        with tempfile.TemporaryDirectory() as temp:
            # The independently authored registry declares the same C identifiers.
            # Namespace its constants only. The original runner excludes its codec.
            source = (external/"fixture.c").read_text()
            source = re.sub(r"\bSAP1_(?!EXTERNAL_CODEC\b)", "MODEL_", source)
            source = re.sub(r"\benum sap1_", "enum model_", source)
            fixture = Path(temp)/"model.c"
            fixture.write_text(source)
            sources = [P/f for f in ("tests/sap1_golden_codec.c","client_whiteboard.c","crc32.c")]
            flags = ["-I"+str(P),"-DUSB_HOST_TEST","-DPAYLOAD_MODEL_ZR","-DPAYLOAD_SAP1=1",
                     "-DPAYLOAD_TEXT_SHELL=0","-DPAYLOAD_DEV_EXTRACT=1",
                     '-DSAP1_FIXTURE_SOURCE="'+str(fixture)+'"',"-include",str(P/"tests/sap1_trace.h"),
                     "-Wl,--wrap=whiteboard_encode","-Wno-unused-function"]
            env = {"SAP1_CODEC_SRCS":shlex.join(map(str,sources)), "SAP1_CFLAGS":shlex.join(flags)}
            with patch.dict(os.environ,env), patch.object(model,"FIXTURE_C",P/"tests/sap1_model.c"):
                super().setUpClass()

if __name__ == "__main__":
    unittest.main(verbosity=2)
