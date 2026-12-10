import os
import subprocess
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]


def test_convert_rules_does_not_replace_output_after_failure(tmp_path):
    rules = tmp_path / "rules"
    (rules / "sigma-critical-windows").mkdir(parents=True)
    output = tmp_path / "uberAgent-ESA-am-sigma-critical-windows.conf"
    output.write_text("existing rules\n")

    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    sigma = bin_dir / "sigma"
    sigma.write_text("#!/bin/sh\nprintf 'partial output\\n'\nexit 7\n")
    sigma.chmod(0o755)

    result = subprocess.run(
        ["bash", str(ROOT / "convert-rules.sh"), str(rules)],
        cwd=tmp_path,
        env={**os.environ, "PATH": f"{bin_dir}{os.pathsep}{os.environ['PATH']}"},
        check=False,
    )

    assert result.returncode == 7
    assert output.read_text() == "existing rules\n"
    assert not (tmp_path / f"{output.name}.tmp").exists()


def test_convert_rules_does_not_publish_empty_output(tmp_path):
    rules = tmp_path / "rules"
    (rules / "sigma-critical-windows").mkdir(parents=True)
    output = tmp_path / "uberAgent-ESA-am-sigma-critical-windows.conf"
    output.write_text("stale rules\n")

    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    sigma = bin_dir / "sigma"
    sigma.write_text("#!/bin/sh\nexit 0\n")
    sigma.chmod(0o755)

    result = subprocess.run(
        ["bash", str(ROOT / "convert-rules.sh"), str(rules)],
        cwd=tmp_path,
        env={**os.environ, "PATH": f"{bin_dir}{os.pathsep}{os.environ['PATH']}"},
        capture_output=True,
        text=True,
        check=False,
    )

    assert result.returncode == 0
    assert not output.exists()
    assert not (tmp_path / f"{output.name}.tmp").exists()
    assert f"File {output.name} contains 0 rules." in result.stdout
