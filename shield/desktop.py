"""Local desktop workspace. Only the native file dialogs grant access to paths."""

from __future__ import annotations

import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
from threading import Lock
from types import SimpleNamespace

from . import __version__, asset, delivery
from .mobile import PACKAGE_READ_ERRORS
from .output import pending_output
from .release import evaluate, load_policy
from .transfer import NO_CONSOLE, RECIPIENT, native_identity, resolve_tool, restore, seal


DEFAULT_POLICY = b'{"schema_version":1}\n'
CHOICES = {
    "resource": ("JSON (*.json)", {".json"}),
    "assetKey": ("Resource key (*.key)", {".key"}),
    "built": ("Mobile (*.apk;*.aab;*.ipa)", {".apk", ".aab", ".ipa"}),
    "package": ("Mobile (*.apk;*.aab;*.ipa)", {".apk", ".aab", ".ipa"}),
    "encrypted": ("Encrypted (*.age;*.shield)", {".age", ".shield"}),
    "policy": ("Policy (*.json)", {".json"}),
    "identity": ("Identity (*.key;*.txt)", None),
    "signer": ("Signing key (*.*)", None),
    "trusted": ("Publisher (*.pub)", {".pub"}),
}
UI = Path(__file__).with_name("ui")


def page() -> str:
    """Embed all assets in one local document, with no HTTP server."""
    html = (UI / "index.html").read_text(encoding="utf-8")
    for name in ("style.css", "app.js", "shield.svg"):
        html = html.replace("{{" + name + "}}", (UI / name).read_text(encoding="utf-8"))
    return html.replace("{{version}}", __version__)


def tool(name: str) -> str:
    """A packaged copy uses only the bundled age binaries."""
    executable = name
    if getattr(sys, "frozen", False) and name in ("age", "age-keygen"):
        executable = str(Path(sys.executable).parent / "age" / name)
    found = resolve_tool(executable)
    if not found:
        raise ValueError(f"未找到 {name}，请检查安装目录或系统环境。")
    return found


def dialog(kind: str, suggestion: str = "") -> Path | None:
    import webview

    window = webview.windows[0]
    if suggestion:
        result = window.create_file_dialog(webview.FileDialog.SAVE, save_filename=suggestion)
    else:
        types = (CHOICES[kind][0], "All files (*.*)")
        result = window.create_file_dialog(webview.FileDialog.OPEN, file_types=types)
    if not result:
        return None
    return Path(result if isinstance(result, str) else result[0])


def keygen(*args: str, data: bytes = b"") -> bytes:
    process = subprocess.run([tool("age-keygen"), *args], input=data, capture_output=True,
                             timeout=30, creationflags=NO_CONSOLE)
    if process.returncode:
        raise ValueError("生成或读取密钥失败，请检查 age 版本和密钥类型。")
    return process.stdout


def public_key(secret: bytes) -> str:
    value = keygen("-y", data=secret).decode("ascii").strip()
    if not RECIPIENT.fullmatch(value):
        raise ValueError("请选择仅包含一个 age 混合密钥的文件。")
    return value


class Workspace:
    """Keep state in memory. Only request() is public on the webview bridge."""

    def __init__(self, choose=dialog):
        self._choose = choose
        self._lock = Lock()
        self._files = {}
        self._reports = {}
        self._sequence = 0
        self._policy = self._default()

    @staticmethod
    def _default():
        with TemporaryDirectory() as directory:
            path = Path(directory) / "default.json"
            path.write_bytes(DEFAULT_POLICY)
            return load_policy(path)

    def request(self, action: str, fields: dict | None = None) -> dict:
        if not self._lock.acquire(blocking=False):
            return {"status": "error", "error": "正在处理上一项操作。"}
        try:
            if fields is not None and not isinstance(fields, dict):
                raise ValueError("无效请求")
            return self._dispatch(action, fields or {}) or {"status": "cancel"}
        except FileExistsError:
            return {"status": "error", "error": "文件已存在，原文件已保留。请换一个新文件名。"}
        except (subprocess.SubprocessError, *PACKAGE_READ_ERRORS) as error:
            return {"status": "error", "error": str(error)}
        finally:
            self._lock.release()

    def _file(self, role):
        if role not in self._files:
            raise ValueError("请先选择所需的文件。")
        return self._files[role]

    def _pick(self, role):
        if role not in CHOICES:
            raise ValueError("不支持此文件类型。")
        path = self._choose(role)
        if not path:
            return None
        extensions = CHOICES[role][1]
        if not path.is_file() or (extensions and path.suffix.lower() not in extensions):
            raise ValueError("请检查文件是否存在以及扩展名是否正确。")
        if role == "policy":
            self._policy = load_policy(path)
        self._files[role] = path
        return {"status": "chosen", "name": path.name, "bytes": path.stat().st_size}

    def _save(self, suggestion, extensions):
        path = self._choose("save", suggestion)
        if path and path.suffix.lower() not in extensions:
            raise ValueError(f"输出文件扩展名应为 {' / '.join(sorted(extensions))}")
        return path

    def _remember(self, report):
        self._sequence += 1
        record = {**report, "policy_sha256": self._policy.sha256, "id": self._sequence}
        self._reports[self._sequence] = record
        if len(self._reports) > 10:
            self._reports.pop(next(iter(self._reports)))
        return {**record, "findings": record.get("findings", [])[:100],
                "count": len(record.get("findings", [])), "artifact": Path(record["artifact"]).name}

    def _dispatch(self, action, fields):
        if action == "asset-key":
            path = self._save("resource.key", {".key"})
            if not path:
                return None
            asset.new_key(path)
            self._files["assetKey"] = path
            return {"status": "key-created", "name": path.name}
        if action in ("protect", "check-asset"):
            source, key = self._file("resource"), self._file("assetKey")
            if action == "check-asset":
                return {"status": "checked", "report": asset.verify(self._file("built"), source, key)}
            output = self._save("shield.vsa", {".vsa"})
            if output:
                return {**asset.protect(source, key, output), "output": str(output)}
            return None
        if action == "pick":
            return self._pick(fields.get("role"))
        if action == "reset":
            self._policy = self._default()
            self._files.pop("policy", None)
            return {"status": "default"}
        if action == "clear":
            self._reports.clear()
            return {"status": "cleared"}
        if action == "audit":
            return self._remember(evaluate(self._file("package"), self._policy))
        if action == "export":
            report = self._reports.get(fields.get("id"))
            if not report:
                raise ValueError("审计记录已清除。")
            output = self._save(Path(report["artifact"]).name + ".json", {".json"})
            if output:
                with pending_output(output) as stream:
                    stream.write((json.dumps(report, ensure_ascii=False, indent=2) + "\n").encode("utf-8"))
                return {"status": "saved", "output": str(output)}
            return None
        if action == "generate":
            output = self._save("recipient.key", {".key"})
            if not output:
                return None
            with pending_output(output) as stream:
                secret = keygen()
                public = public_key(secret)
                stream.write(secret)
            self._files["identity"] = output
            return {"status": "generated", "name": output.name, "public": public}
        if action == "public":
            return {"status": "derived", "public": public_key(native_identity(self._file("identity")))}
        if action in ("seal", "create"):
            return self._encrypt(fields, action == "create")
        if action in ("open", "verify"):
            return self._recover(fields, action == "verify")
        raise ValueError("未知操作。")

    def _signed(self, fields):
        build = fields.get("build", "").strip()
        if not delivery.BUILD_ID.fullmatch(build):
            raise ValueError("请输入 1 至 128 位构建编号，以英文字母或数字开头。")
        return SimpleNamespace(build_id=build), tool("ssh-keygen")

    def _encrypt(self, fields, signed):
        path = self._file("package")
        recipient = fields.get("recipient", "").strip()
        if not RECIPIENT.fullmatch(recipient):
            raise ValueError("请粘贴以 age1pq1 开头的收件人公钥。")
        if signed:
            args, ssh = self._signed(fields)
            args.sign_key = self._file("signer")
            args.source, args.age, args.recipient = path, tool("age"), [recipient]
        suffix = ".shield" if signed else ".age"
        output = self._save(path.name + suffix, {suffix})
        if not output:
            return None
        if signed:
            args.output = output
            with TemporaryDirectory() as directory:
                result = delivery.create(args, self._policy, ssh, Path(directory))
            if result["status"] != "created":
                return self._remember(result["audit"])
        else:
            report = evaluate(path, self._policy)
            if report["status"] != "pass":
                return self._remember(report)
            result = seal(tool("age"), path, output, [recipient], report["sha256"])
        return {**result, "output": str(output)}

    def _recover(self, fields, verify_only):
        path = self._file("encrypted")
        if path.suffix.lower() == ".shield":
            args, ssh = self._signed(fields)
            args.command = "verify" if verify_only else "open"
            args.source, args.trusted_key = path, self._file("trusted")
            with TemporaryDirectory() as directory:
                work = Path(directory)
                manifest = delivery.verify(args, self._policy, ssh, work)
                if verify_only:
                    return {"status": "verified", "manifest": manifest}
                extension = "." + manifest["format"].lower()
                return self._restore(work / "package.age", extension, manifest["package_sha256"])
        if verify_only:
            raise ValueError("只有 .shield 交付包包含发送方签名。")
        suffix = fields.get("format", "")
        if suffix not in (".apk", ".aab", ".ipa"):
            raise ValueError("请选择原始安装包格式。")
        return self._restore(path, suffix, fields.get("digest", "").strip() or None)

    def _restore(self, path, suffix, digest):
        identity = self._file("identity")
        output = self._save("restored" + suffix, {suffix})
        if not output:
            return None
        result = restore(tool("age"), path, output, identity, digest, policy=self._policy)
        if result["status"] == "blocked":
            return self._remember(result["audit"])
        return {**result, "output": str(output)}


def main():
    try:
        import webview
    except ImportError:
        raise SystemExit('Install desktop support with python -m pip install ".[desktop]"') from None
    webview.settings["ALLOW_FILE_URLS"] = False
    window = webview.create_window("Vemo Shield", html=page(), js_api=Workspace(), width=1120, height=790,
                                   min_size=(790, 590), background_color="#f7f9fc", text_select=True)
    if sys.platform == "win32":
        def disable_external_drop():
            window.native.webview.AllowExternalDrop = False
        window.events.before_show += disable_external_drop
    webview.start(gui="edgechromium" if sys.platform == "win32" else None, private_mode=True)


if __name__ == "__main__":
    main()
