import base64
import csv
import hashlib
import io
import os
import shutil
import site
import subprocess
import sys
import venv
from datetime import UTC, datetime, timedelta
from email import policy
from email.parser import BytesParser
from unittest.mock import Mock
from zipfile import ZipFile, ZipInfo

import pytest
from packaging.requirements import Requirement
from typer.testing import CliRunner

from codeenigma.bundler.poetry import PoetryBundler
from codeenigma.cli import app
from codeenigma.extensions import ExpiryExtension
from codeenigma.private import NONCE, SECRET_KEY
from codeenigma.runtime.cython.builder import CythonRuntimeBuilder
from codeenigma.strategies import CodeEnigmaObfuscationStrategy
from codeenigma.wheel import WheelObfuscator

DIST_INFO = "wheel_example-1.0.0.dist-info"
TAG = "cp312-cp312-win_amd64"
LONG_REQUIREMENT = (
    "uvloop==0.23.0; platform_python_implementation != 'PyPy' and "
    "sys_platform != 'cygwin' and sys_platform != 'win32'"
)


@pytest.fixture
def wheel(tmp_path):
    path = tmp_path / "wheel_example-1.0.0-2-py2.py3-none-any.whl"
    with ZipFile(path, "w") as archive:
        archive.writestr(
            "wheel_example/__init__.py",
            "from .main import main\n",
        )
        archive.writestr(
            "wheel_example/main.py",
            "from importlib.resources import files\n"
            "def main():\n"
            "    print(files('wheel_example').joinpath('message.txt').read_text())\n",
        )
        archive.writestr("wheel_example/message.txt", "protected hello")
        archive.writestr("wheel_example/py.typed", "")
        archive.writestr("wheel_example/__pycache__/main.cpython-312.pyc", b"stale")
        archive.writestr("namespace_example/module.py", "VALUE = 42\n")
        archive.writestr("standalone.py", "VALUE = 17\n")
        archive.writestr(
            "wheel_example-1.0.0.data/purelib/extra_module.py", "VALUE = 23\n"
        )
        archive.writestr(
            "wheel_example-1.0.0.data/scripts/example.py",
            "#!python\nprint('script hello')\n",
        )
        archive.writestr(
            f"{DIST_INFO}/METADATA",
            "Metadata-Version: 2.4\nName: wheel-example\nVersion: 1.0.0\n"
            "Requires-Python: >=3.11\nRequires-Dist: click>=8\n"
            "Provides-Extra: test\nRequires-Dist: pytest; extra == 'test'\n"
            f"Requires-Dist: {LONG_REQUIREMENT}\n"
            "Author: Ren\u00e9 Example\n"
            "\nExample description.\n",
        )
        archive.writestr(
            f"{DIST_INFO}/WHEEL",
            "Wheel-Version: 1.0\nGenerator: test\nRoot-Is-Purelib: true\n"
            "Build: 2\nTag: py2-none-any\nTag: py3-none-any\n",
        )
        archive.writestr(
            f"{DIST_INFO}/entry_points.txt",
            "[console_scripts]\nwheel-example = wheel_example:main\n",
        )
        archive.writestr(f"{DIST_INFO}/licenses/LICENSE", "example license")
        archive.writestr(f"{DIST_INFO}/RECORD", "old record")
        archive.writestr(f"{DIST_INFO}/RECORD.jws", "old signature")
        archive.writestr(f"{DIST_INFO}/RECORD.p7s", "old signature")
    return path


@pytest.fixture
def strategy():
    return CodeEnigmaObfuscationStrategy(SECRET_KEY, NONCE)


@pytest.fixture
def runtime(tmp_path):
    path = tmp_path / f"codeenigma_runtime-1.2.2-{TAG}.whl"
    with ZipFile(path, "w") as archive:
        archive.writestr("codeenigma_runtime.cp312-win_amd64.pyd", b"native code")
        archive.writestr(
            "codeenigma_runtime-1.2.2.dist-info/WHEEL",
            f"Wheel-Version: 1.0\nRoot-Is-Purelib: false\nTag: {TAG}\n",
        )
        archive.writestr(
            "codeenigma_runtime-1.2.2.dist-info/METADATA",
            "Metadata-Version: 2.4\nName: codeenigma_runtime\nVersion: 1.2.2\n"
            "Requires-Dist: cryptography>=40.0.4\nRequires-Dist: rich>=13.0.0\n",
        )
    builder = Mock(spec=CythonRuntimeBuilder)
    builder.build_wheel.return_value = path
    return builder


def assert_record(archive):
    rows = list(csv.reader(io.StringIO(archive.read(f"{DIST_INFO}/RECORD").decode())))
    assert {row[0] for row in rows} == set(archive.namelist())
    for name, digest, size in rows:
        if name == f"{DIST_INFO}/RECORD":
            assert (digest, size) == ("", "")
        else:
            data = archive.read(name)
            expected = base64.urlsafe_b64encode(hashlib.sha256(data).digest())
            assert digest == "sha256=" + expected.rstrip(b"=").decode()
            assert int(size) == len(data)


def test_repackages_wheel(wheel, strategy, runtime, tmp_path):
    output_dir = tmp_path / "output"
    output_dir.mkdir()
    existing = output_dir / "keep.txt"
    existing.write_text("keep")
    original = wheel.read_bytes()
    result = WheelObfuscator(wheel, strategy, runtime, output_dir).run()
    assert result.name == f"wheel_example-1.0.0-2-{TAG}.whl"
    assert wheel.read_bytes() == original
    assert existing.read_text() == "keep"
    with ZipFile(result) as archive:
        names = archive.namelist()
        assert not any(
            name.endswith((".pyc", ".pyo", ".jws", ".p7s")) for name in names
        )
        assert not any(name.startswith("codeenigma_runtime-") for name in names)
        assert archive.read("wheel_example/message.txt") == b"protected hello"
        assert archive.read(f"{DIST_INFO}/licenses/LICENSE") == b"example license"
        assert archive.read("wheel_example/py.typed") == b""
        assert b"wheel_example:main" in archive.read(f"{DIST_INFO}/entry_points.txt")
        for name in names:
            if name.endswith(".py"):
                assert b"execute_secure_code(" in archive.read(name)
                assert b"def main" not in archive.read(name)
        assert archive.read("wheel_example-1.0.0.data/scripts/example.py").startswith(
            b"#!python\n"
        )
        metadata = BytesParser(policy=policy.compat32).parsebytes(
            archive.read(f"{DIST_INFO}/METADATA")
        )
        assert metadata["Name"] == "wheel-example"
        assert metadata["Requires-Python"] == ">=3.11"
        assert metadata.get_payload() == "Example description.\n"
        assert metadata.get_all("Requires-Dist") == [
            "click>=8",
            "pytest; extra == 'test'",
            LONG_REQUIREMENT,
            "cryptography>=40.0.4",
            "rich>=13.0.0",
        ]
        for requirement in metadata.get_all("Requires-Dist"):
            assert "\n" not in requirement
            Requirement(requirement)
        assert b"Author: Ren\xc3\xa9 Example\n" in archive.read(f"{DIST_INFO}/METADATA")
        wheel_metadata = archive.read(f"{DIST_INFO}/WHEEL").decode()
        assert "Root-Is-Purelib: false" in wheel_metadata
        assert f"Tag: {TAG}" in wheel_metadata
        assert "Tag: py" not in wheel_metadata
        assert_record(archive)


@pytest.mark.parametrize(
    "member", ["../outside.py", "/absolute.py", "C:/bad.py", "a\\bad.py"]
)
def test_rejects_unsafe_members(wheel, strategy, runtime, tmp_path, member):
    with ZipFile(wheel, "a") as archive:
        info = ZipInfo("placeholder")
        info.filename = member
        archive.writestr(info, "print('unsafe')")
    with pytest.raises(ValueError, match="Unsafe wheel member"):
        WheelObfuscator(wheel, strategy, runtime, tmp_path / "output").run()
    runtime.build_wheel.assert_not_called()
    assert not (tmp_path / "output").exists()


def test_rejects_platform_wheel(wheel, strategy, runtime, tmp_path):
    native = wheel.rename(tmp_path / "wheel_example-1.0.0-cp312-cp312-win_amd64.whl")
    with pytest.raises(ValueError, match="platform-independent"):
        WheelObfuscator(native, strategy, runtime, tmp_path / "output").run()
    runtime.build_wheel.assert_not_called()


@pytest.mark.parametrize(
    ("name", "replacement", "message"),
    [
        (
            f"{DIST_INFO}/WHEEL",
            b"Root-Is-Purelib: false\nTag: cp312-cp312-win_amd64\n",
            "platform-independent",
        ),
        (f"{DIST_INFO}/METADATA", None, "missing"),
        ("codeenigma_runtime.py", b"", "already contains"),
    ],
)
def test_rejects_invalid_wheel(
    wheel, strategy, runtime, tmp_path, name, replacement, message
):
    with ZipFile(wheel) as archive:
        contents = {
            item: archive.read(item) for item in archive.namelist() if item != name
        }
    if replacement is not None:
        contents[name] = replacement
    with ZipFile(wheel, "w") as archive:
        for item, content in contents.items():
            archive.writestr(item, content)
    with pytest.raises(ValueError, match=message):
        WheelObfuscator(wheel, strategy, runtime, tmp_path / "output").run()
    runtime.build_wheel.assert_not_called()


def test_cli_accepts_wheel(wheel, tmp_path, monkeypatch):
    run = Mock()
    monkeypatch.setattr(WheelObfuscator, "run", run)
    result = CliRunner().invoke(
        app, ["obfuscate", str(wheel), "-o", str(tmp_path / "out")]
    )
    assert result.exit_code == 0, result.output
    run.assert_called_once()


def test_cli_still_accepts_source_directory(tmp_path, monkeypatch):
    run = Mock()
    monkeypatch.setattr("codeenigma.cli.Orchestrator.run", run)
    result = CliRunner().invoke(app, ["obfuscate", str(tmp_path)])
    assert result.exit_code == 0, result.output
    run.assert_called_once()


def test_cli_reports_invalid_wheel(tmp_path):
    wheel = tmp_path / "invalid-1.0-py3-none-any.whl"
    wheel.write_bytes(b"not a zip archive")
    result = CliRunner().invoke(
        app, ["obfuscate", str(wheel), "-o", str(tmp_path / "output")]
    )
    assert result.exit_code == 1
    assert "Error during obfuscation" in result.output
    assert not (tmp_path / "output").exists()


def test_rejects_wheel_without_python(wheel, strategy, runtime, tmp_path):
    with ZipFile(wheel) as archive:
        contents = {
            name: archive.read(name)
            for name in archive.namelist()
            if not name.endswith(".py")
        }
    with ZipFile(wheel, "w") as archive:
        for name, content in contents.items():
            archive.writestr(name, content)
    with pytest.raises(ValueError, match="No Python files"):
        WheelObfuscator(wheel, strategy, runtime, tmp_path / "output").run()
    runtime.build_wheel.assert_not_called()


def test_build_failure_preserves_existing_output(wheel, strategy, runtime, tmp_path):
    runtime.build_wheel.side_effect = RuntimeError("compiler failed")
    output = tmp_path / "out"
    output.mkdir()
    existing = output / "keep.txt"
    existing.write_text("keep")
    with pytest.raises(RuntimeError, match="compiler failed"):
        WheelObfuscator(wheel, strategy, runtime, output).run()
    assert list(output.iterdir()) == [existing]


def test_native_wheel_install_and_expiration(wheel, strategy, tmp_path):
    # Compile once, then check both normal execution and the same expiry extension.
    expiry = datetime.now(UTC) + timedelta(days=1)
    builder = CythonRuntimeBuilder(strategy, PoetryBundler(), [ExpiryExtension(expiry)])
    output = WheelObfuscator(wheel, strategy, builder, tmp_path / "out").run()
    with ZipFile(output) as archive:
        assert_record(archive)

    environment = tmp_path / "env"
    venv.EnvBuilder(with_pip=True, system_site_packages=True).create(environment)
    scripts = environment / ("Scripts" if os.name == "nt" else "bin")
    python = scripts / ("python.exe" if os.name == "nt" else "python")
    subprocess.run(
        [str(python), "-m", "pip", "install", "--no-deps", str(output)],
        check=True,
        capture_output=True,
        text=True,
    )
    env = os.environ.copy()
    # Reuse installed runtime dependencies without a network install.
    env["PYTHONPATH"] = os.pathsep.join(site.getsitepackages())
    check = subprocess.run(
        [
            str(python),
            "-c",
            "import wheel_example, standalone, namespace_example.module, extra_module; "
            "assert standalone.VALUE == 17; "
            "assert namespace_example.module.VALUE == 42; "
            "assert extra_module.VALUE == 23; wheel_example.main()",
        ],
        cwd=tmp_path,
        env=env,
        check=True,
        capture_output=True,
        text=True,
    )
    assert "protected hello" in check.stdout
    command = scripts / ("wheel-example.exe" if os.name == "nt" else "wheel-example")
    entry_point = subprocess.run(
        [str(command)],
        cwd=tmp_path,
        env=env,
        check=True,
        capture_output=True,
        text=True,
    )
    assert "protected hello" in entry_point.stdout
    expired = subprocess.run(
        [
            str(python),
            "-c",
            "import datetime\n"
            "class Future(datetime.datetime):\n"
            "    @classmethod\n"
            "    def now(cls, tz=None):\n"
            "        return cls(2099, 1, 1, tzinfo=tz)\n"
            "datetime.datetime = Future\n"
            "import wheel_example\n",
        ],
        cwd=tmp_path,
        env=env,
        capture_output=True,
        text=True,
    )
    assert expired.returncode == 1
    assert "Code expired on" in expired.stdout


@pytest.mark.skipif(shutil.which("uv") is None, reason="uv is not installed")
def test_uv_built_wheel(tmp_path, strategy, runtime):
    project = tmp_path / "project"
    project.mkdir()
    (project / "pyproject.toml").write_text(
        '[build-system]\nrequires = ["setuptools>=83"]\n'
        'build-backend = "setuptools.build_meta"\n'
        '[project]\nname = "uv-example"\nversion = "1.0.0"\n'
    )
    package = project / "src" / "uv_example"
    package.mkdir(parents=True)
    (package / "__init__.py").write_text("VALUE = 42\n")
    subprocess.run(
        [
            "uv",
            "build",
            "--wheel",
            "--no-build-isolation",
            "--python",
            sys.executable,
            str(project),
        ],
        check=True,
        capture_output=True,
        text=True,
    )
    (wheel,) = (project / "dist").glob("*.whl")
    output = WheelObfuscator(wheel, strategy, runtime, tmp_path / "out").run()
    with ZipFile(output) as archive:
        assert b"execute_secure_code(" in archive.read("uv_example/__init__.py")
