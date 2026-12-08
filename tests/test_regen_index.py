import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def test_regen_index_reads_utf8_manifest(tmp_path):
    """regen_index.py writes UTF-8; it must also read UTF-8 explicitly.

    The shipped claude-skills.json contains an em dash in a description, which
    fails to decode under a non-UTF-8 locale (Windows ANSI code page, LC_ALL=C).
    """
    manifest = {
        "name": "claude-red",
        "version": "0.3.0",
        "license": "MIT",
        "homepage": "https://github.com/SnailSploit/claude-red",
        "categories": {"demo": ["offensive-demo"]},
        "skills": [
            {
                "name": "offensive-demo",
                "category": "demo",
                "path": "Skills/demo/offensive-demo/SKILL.md",
                "description": "BLE attack \u2014 GATT enumeration",
            }
        ],
        "skill_count": 1,
        "category_count": 1,
    }
    (tmp_path / "claude-skills.json").write_text(
        json.dumps(manifest, ensure_ascii=False), encoding="utf-8"
    )
    skill = tmp_path / "Skills" / "demo" / "offensive-demo" / "SKILL.md"
    skill.parent.mkdir(parents=True)
    skill.write_text(
        '---\nname: offensive-demo\ndescription: "GATT \u2014 enumeration"\n---\n',
        encoding="utf-8",
    )
    shutil.copy2(ROOT / "regen_index.py", tmp_path / "regen_index.py")

    env = os.environ.copy()
    env["PYTHONUTF8"] = "0"
    env["LC_ALL"] = "C"
    result = subprocess.run(
        [sys.executable, "regen_index.py"],
        cwd=tmp_path,
        env=env,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
    )

    assert result.returncode == 0, result.stderr
    out = json.loads((tmp_path / "claude-skills.json").read_text(encoding="utf-8"))
    assert out["skill_count"] == 1
    assert out["skills"][0]["description"] == "GATT \u2014 enumeration"
