import base64
import csv
import hashlib
import io
import os
import shutil
from email import policy
from email.parser import BytesParser
from pathlib import Path, PurePosixPath
from tempfile import TemporaryDirectory
from zipfile import ZIP_DEFLATED, ZipFile

import rich

from codeenigma import __version__
from codeenigma.orchestrator import Orchestrator
from codeenigma.runtime.cython.builder import CythonRuntimeBuilder
from codeenigma.strategies import BaseObfuscationStrategy


class WheelObfuscator(Orchestrator):
    """Obfuscate an unpacked wheel without invoking its original build backend."""

    def __init__(
        self,
        module_path: Path,
        strategy: BaseObfuscationStrategy,
        runtime_builder: CythonRuntimeBuilder,
        output_dir: Path = Path("cedist"),
    ):
        super().__init__(module_path, strategy, runtime_builder, output_dir)
        self.runtime_builder = runtime_builder

    @staticmethod
    def _unpack(wheel: Path, destination: Path) -> None:
        seen = set()
        with ZipFile(wheel) as archive:
            for member in archive.infolist():
                name = member.orig_filename
                path = PurePosixPath(name)
                if (
                    not path.parts
                    or path.is_absolute()
                    or "\\" in name
                    or "\x00" in name
                    or any(
                        part in (".", "..") or ":" in part or part.endswith((" ", "."))
                        for part in path.parts
                    )
                ):
                    raise ValueError(f"Unsafe wheel member: {member.filename}")
                target = destination.joinpath(*path.parts)
                key = os.path.normcase(str(target))
                if key in seen:
                    raise ValueError(f"Duplicate wheel member: {member.filename}")
                seen.add(key)
                if member.is_dir():
                    target.mkdir(parents=True, exist_ok=True)
                else:
                    target.parent.mkdir(parents=True, exist_ok=True)
                    target.write_bytes(archive.read(member))
                    target.chmod((member.external_attr >> 16 & 0o777) or 0o644)

    @staticmethod
    def _read_metadata(path: Path):
        return BytesParser(policy=policy.default).parsebytes(path.read_bytes())

    def _validate(self, root: Path) -> Path:
        parts = self.module_path.stem.split("-")
        if len(parts) not in (5, 6) or parts[-2:] != ["none", "any"]:
            raise ValueError(
                "Input must be a platform-independent (*-none-any.whl) wheel"
            )
        dist_infos = list(root.glob("*.dist-info"))
        expected = f"{parts[0]}-{parts[1]}.dist-info"
        if len(dist_infos) != 1 or dist_infos[0].name != expected:
            raise ValueError("Wheel must contain one matching .dist-info directory")
        dist_info = dist_infos[0]
        for name in ("WHEEL", "METADATA", "RECORD"):
            if not (dist_info / name).is_file():
                raise ValueError(f"Wheel is missing {dist_info.name}/{name}")
        metadata = self._read_metadata(dist_info / "WHEEL")
        tags = metadata.get_all("Tag", [])
        if (
            metadata.get("Root-Is-Purelib", "").lower() != "true"
            or not tags
            or any(
                len(tag.split("-")) != 3 or tag.split("-")[1:] != ["none", "any"]
                for tag in tags
            )
        ):
            raise ValueError("Input wheel must contain only platform-independent code")
        if any(root.glob("**/codeenigma_runtime*")):
            raise ValueError("Input wheel already contains a codeenigma_runtime module")
        return dist_info

    def _embed_runtime(self, root: Path, runtime_wheel: Path, dist_info: Path) -> str:
        with TemporaryDirectory(prefix="codeenigma-runtime-") as directory:
            runtime = Path(directory)
            self._unpack(runtime_wheel, runtime)
            (runtime_info,) = runtime.glob("*.dist-info")
            wheel_metadata = self._read_metadata(runtime_info / "WHEEL")
            tags = wheel_metadata.get_all("Tag", [])
            if len(tags) != 1 or tags[0].endswith("-any"):
                raise ValueError("Runtime wheel must have one native platform tag")
            for item in runtime.iterdir():
                if item != runtime_info:
                    target = root / item.name
                    if target.exists():
                        raise ValueError(
                            f"Runtime conflicts with wheel content: {item.name}"
                        )
                    if item.is_dir():
                        shutil.copytree(item, target)
                    else:
                        shutil.copy2(item, target)
            metadata = self._read_metadata(dist_info / "METADATA")
            runtime_metadata = self._read_metadata(runtime_info / "METADATA")
            for requirement in runtime_metadata.get_all("Requires-Dist", []):
                if requirement not in metadata.get_all("Requires-Dist", []):
                    metadata["Requires-Dist"] = requirement
            # Core metadata headers must not be folded like email headers.
            (dist_info / "METADATA").write_bytes(
                metadata.as_bytes(
                    policy=policy.default.clone(max_line_length=0, utf8=True)
                )
            )
            return tags[0]

    def _pack(self, root: Path, dist_info: Path, tag: str) -> Path:
        metadata = self._read_metadata(dist_info / "WHEEL")
        for header in ("Tag", "Root-Is-Purelib", "Generator"):
            del metadata[header]
        metadata["Tag"] = tag
        metadata["Root-Is-Purelib"] = "false"
        metadata["Generator"] = f"codeenigma {__version__}"
        (dist_info / "WHEEL").write_bytes(
            metadata.as_bytes(policy=policy.default.clone(max_line_length=0, utf8=True))
        )
        for signature in ("RECORD.jws", "RECORD.p7s"):
            (dist_info / signature).unlink(missing_ok=True)

        record_path = dist_info / "RECORD"
        records = []
        filename = "-".join(self.module_path.stem.split("-")[:-3]) + f"-{tag}.whl"
        self.output_dir.mkdir(parents=True, exist_ok=True)
        output = self.output_dir / filename
        with ZipFile(output, "w", compression=ZIP_DEFLATED) as archive:
            for path in sorted(root.rglob("*")):
                if not path.is_file() or path == record_path:
                    continue
                name = path.relative_to(root).as_posix()
                content = path.read_bytes()
                digest = base64.urlsafe_b64encode(hashlib.sha256(content).digest())
                records.append(
                    (name, "sha256=" + digest.rstrip(b"=").decode(), len(content))
                )
                archive.write(path, name)
            record_name = record_path.relative_to(root).as_posix()
            records.append((record_name, "", ""))
            record = io.StringIO(newline="")
            csv.writer(record).writerows(records)
            archive.writestr(record_name, record.getvalue())
        return output

    def run(self) -> Path:
        with TemporaryDirectory(prefix="codeenigma-wheel-") as directory:
            workspace = Path(directory)
            root = workspace / "package"
            root.mkdir()
            self._unpack(self.module_path, root)
            dist_info = self._validate(root)
            sources = [
                path for path in root.rglob("*.py") if dist_info not in path.parents
            ]
            if not sources:
                raise ValueError("No Python files found to obfuscate in the wheel")
            rich.print(
                "[bold magenta][1/3] Obfuscating wheel contents...[/bold magenta]"
            )
            for source in sources:
                first_line = source.read_bytes().split(b"\n", 1)[0]
                self._create_obfuscation_file(source, source)
                if first_line.startswith(b"#!"):
                    source.write_bytes(first_line + b"\n" + source.read_bytes())
            # Cached bytecode would bypass the obfuscated Python files.
            for path in root.rglob("*"):
                if path.suffix in (".pyc", ".pyo"):
                    path.unlink()
            rich.print("[bold magenta][2/3] Compiling the runtime...[/bold magenta]")
            runtime_wheel = self.runtime_builder.build_wheel(workspace / "runtime")
            tag = self._embed_runtime(root, runtime_wheel, dist_info)
            rich.print("[bold magenta][3/3] Creating platform wheel...[/bold magenta]")
            output = self._pack(root, dist_info, tag)
        rich.print(f"[green]✓ Obfuscation completed successfully ({output})[/green]")
        return output
