"""probeCanvasReadback (static/js/editor/canvas-readback.js) flags browsers
whose canvas reads come back blank or noised (resistFingerprinting, Tor
Browser, Brave). Driven through `node --input-type=module`; skips when
`node` is missing.
"""
import json
import shutil
import subprocess
from pathlib import Path

import pytest

_REPO = Path(__file__).resolve().parent.parent
_MOD = _REPO / "static" / "js" / "editor" / "canvas-readback.js"
_HAS_NODE = shutil.which("node") is not None


def _probe(read_js):
    js = f"""
    import {{ probeCanvasReadback }} from '{_MOD.as_posix()}';
    const doc = {{
      createElement: () => ({{
        getContext: () => ({{
          fillRect() {{}},
          getImageData: (x, y, w, h) => {{
            const data = new Uint8ClampedArray(w * h * 4);
            for (let i = 0; i < data.length; i += 4) {{ {read_js} }}
            return {{ data }};
          }},
        }}),
      }}),
    }};
    console.log(JSON.stringify(probeCanvasReadback(doc)));
    """
    proc = subprocess.run(
        ["node", "--input-type=module"],
        input=js, capture_output=True, text=True, cwd=str(_REPO), timeout=30,
    )
    assert proc.returncode == 0, proc.stderr
    return json.loads(proc.stdout.strip())


@pytest.mark.skipif(not _HAS_NODE, reason="node binary not on PATH")
def test_exact_readback_is_not_blocked():
    assert _probe("data.set([12, 34, 56, 255], i);") is False


@pytest.mark.skipif(not _HAS_NODE, reason="node binary not on PATH")
def test_blank_readback_is_blocked():
    assert _probe("data.set([255, 255, 255, 255], i);") is True


@pytest.mark.skipif(not _HAS_NODE, reason="node binary not on PATH")
def test_noised_readback_is_blocked():
    assert _probe("data.set([12, i === 8 ? 35 : 34, 56, 255], i);") is True


@pytest.mark.skipif(not _HAS_NODE, reason="node binary not on PATH")
def test_throwing_readback_is_blocked():
    assert _probe("throw new Error('SecurityError');") is True
