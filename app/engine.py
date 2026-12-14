
from datetime import datetime
from bpi_delivery import verify_operator
from pathlib import Path
import ctypes
import base64
import http.client
import os
import re
import runpy
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.request
import uuid
import hashlib
import json
import shlex
from environment import WSLSetupMixin

CREATE_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0)
DEVICE_NAMES = {"netis-nx31": "Netis NX31", "bpi-r4-pro-8x": "BPI-R4 Pro 8X (8 GB DDR4)"}


def _file_sha256(path):
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _verified_checksum_file(path):
    fields = path.with_name(path.name + ".sha256").read_text(encoding="ascii").strip().split()
    return (len(fields) == 2 and fields[1] == path.name and path.stat().st_size > 0
            and fields[0] == _file_sha256(path))


class BuildEngine(WSLSetupMixin):
    def __init__(self, app_root: Path, log_callback, progress_callback, *, wifi_psk=None):
        if wifi_psk is not None and not re.fullmatch(r"[0-9a-f]{64}", wifi_psk):
            raise ValueError("Некорректный ключ Wi-Fi Netis.")
        self.root = app_root
        self.log = log_callback
        self.progress = progress_callback
        self.wifi_psk = wifi_psk
        self.result_directory = None

    @staticmethod
    def _decode_process_output(data, *, windows_fallback=False):
        """Decode Windows/WSL output without silently turning localized errors into mojibake."""
        if data is None:
            return ""
        if isinstance(data, str):
            return data.replace("\x00", "")
        if not data:
            return ""
        if data.startswith((b"\xff\xfe", b"\xfe\xff")):
            return data.decode("utf-16", errors="replace").replace("\x00", "")
        # wsl.exe --list/--status may emit UTF-16LE on some Windows builds.
        if data.count(b"\x00") >= max(1, len(data) // 12):
            for enc in ("utf-16-le", "utf-16"):
                try:
                    return data.decode(enc, errors="strict").replace("\x00", "").strip("\ufeff")
                except UnicodeDecodeError:
                    pass
        try:
            return data.decode("utf-8-sig", errors="strict").replace("\x00", "")
        except UnicodeDecodeError:
            pass
        # Linux commands run with C.UTF-8; replacing invalid sequences preserves
        # readable ASCII diagnostics instead of mis-decoding them as a Windows
        # code page. Native WSL status/install commands may use the active Windows
        # console code page, so try those fallbacks only at their call sites.
        if windows_fallback:
            for enc in ("mbcs", "cp866", "cp1251"):
                try:
                    return data.decode(enc, errors="strict").replace("\x00", "")
                except (UnicodeDecodeError, LookupError):
                    continue
        return data.decode("utf-8", errors="replace").replace("\x00", "")

    def _run_hidden(self, args, timeout=None):
        result = subprocess.run(args, capture_output=True, text=False,
                                timeout=timeout, creationflags=CREATE_NO_WINDOW)
        return subprocess.CompletedProcess(
            result.args, result.returncode,
            self._decode_process_output(result.stdout, windows_fallback=True),
            self._decode_process_output(result.stderr, windows_fallback=True)
        )

    @staticmethod
    def _normalize_process_returncode(code):
        """Render Windows DWORD exit codes in their signed 32-bit form."""
        if isinstance(code, int) and 0x80000000 <= code <= 0xFFFFFFFF:
            return code - 0x100000000
        return code

    def _save_wsl_diagnostic(self, raw_tail, label, truncated):
        """Save the last 8 MiB of a failed WSL command for later diagnosis."""
        try:
            folder = self.root / "logs" / "wsl-diagnostics"
            folder.mkdir(parents=True, exist_ok=True)
            safe_label = re.sub(r"[^A-Za-z0-9_-]+", "-", label).strip("-") or "command"
            stamp = time.strftime("%Y%m%d-%H%M%S")
            base = folder / f"{stamp}-{time.time_ns()}-{safe_label}"
            raw_path = Path(str(base) + ".raw")
            text_path = Path(str(base) + ".txt")
            raw_bytes = bytes(raw_tail)
            raw_path.write_bytes(raw_bytes)
            text_path.write_text(self._decode_process_output(raw_bytes), encoding="utf-8")
            if truncated:
                text_path.write_text(
                    "[Raw output truncated to its final 8 MiB. See the matching .raw file.]\n"
                    + text_path.read_text(encoding="utf-8"),
                    encoding="utf-8",
                )
            return text_path
        except OSError as exc:
            self.log(f"Не удалось сохранить диагностический вывод WSL: {exc}")
            return None

    REQUIRED_LINUX_PACKAGES = (
        # OpenWrt build-system dependencies plus the Netis ImageBuilder tools.
        "autoconf", "automake", "bc", "binutils", "bison", "build-essential",
        "cmake", "pkgconf",
        "bash", "busybox", "bzip2", "ca-certificates", "ccache", "clang", "coreutils",
        "curl", "debianutils", "device-tree-compiler", "diffutils", "findutils", "grep", "gzip",
        "ecj", "fastjar", "file", "flex", "g++", "g++-multilib", "gcc-multilib",
        "gawk", "gettext", "git", "gperf", "gpg", "gpgv", "openssl", "jq", "libelf-dev", "liblzma-dev",
        "libncurses-dev", "libssl-dev", "libtool", "libtool-bin", "libxml-parser-perl", "lld-19",
        "mercurial", "patch", "passwd", "perl", "python3", "python3-dev", "python3-pip",
        "python3-setuptools", "python3-venv", "python3-yaml", "rsync", "squashfs-tools", "subversion",
        "swig", "tar", "texinfo", "time", "unzip", "util-linux", "wget", "xsltproc",
        "xz-utils", "zlib1g-dev", "zstd",
    )

    BUILDER_USER = "openwrt-builder"
    BUILDER_HOME = "/home/openwrt-builder"
    WORK_DIR = "/home/openwrt-builder/OpenWrt-Builder-work"
    REQUIRED_TOOLS = (
        "awk", "basename", "bash", "bison", "busybox", "bzip2", "clang", "chmod", "chown",
        "cp", "curl", "date", "df", "diff", "egrep", "fdtget", "fdtput", "file", "find", "flex", "flock",
        "g++", "gcc", "getconf", "getopt", "git", "grep", "gzip", "hg", "id", "install", "jq", "ld.lld-19",
        "gpg", "gpgv", "make", "makeinfo", "md5sum", "mkdir", "mktemp", "openssl", "patch", "perl", "python3", "realpath",
        "cmake", "pkg-config", "rm", "rsync", "sed", "seq", "sha256sum", "sort", "stat", "svn", "swig",
        "tar", "tee", "time", "touch", "unsquashfs", "unzip", "useradd", "wc", "wget", "which",
        "xargs", "xsltproc", "zstd",
    )

    def _wsl_exe(self):
        candidate = shutil.which("wsl.exe") or shutil.which("wsl")
        if candidate:
            return candidate
        system_root = os.environ.get("SystemRoot", r"C:\Windows")
        for relative in (r"System32\wsl.exe", r"Sysnative\wsl.exe"):
            path = Path(system_root) / relative
            if path.is_file():
                return str(path)
        return None

    @staticmethod
    def _wsl_distro_version(output, distro_name="Ubuntu-24.04"):
        for line in output.replace("\x00", "").splitlines():
            fields = line.strip().lstrip("* ").split()
            if len(fields) >= 3 and fields[0].casefold() == distro_name.casefold():
                return fields[-1] if fields[-1] in ("1", "2") else None
        return None

    @staticmethod
    def _windows_is_admin():
        try:
            return bool(ctypes.windll.shell32.IsUserAnAdmin())
        except (AttributeError, OSError):
            return False

    @staticmethod
    def _windows_reboot_pending():
        try:
            import winreg
            keys = (
                r"SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending",
                r"SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired",
            )
            for key_path in keys:
                try:
                    with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, key_path):
                        return True
                except FileNotFoundError:
                    pass
        except (ImportError, OSError):
            return False
        return False

    @staticmethod
    def _windows_restart_required(result):
        """Recognize installer restart requests even when Windows sets no reboot marker."""
        if getattr(result, "returncode", None) in (1641, 3010):
            return True
        output = ((getattr(result, "stdout", "") or "") + " "
                  + (getattr(result, "stderr", "") or "")).casefold()
        return any(token in output for token in (
            "reboot", "restart", "перезагруз", "перезапуст",
            "restart your computer", "restart required",
        ))

    def _windows_preflight(self):
        if os.name != "nt" or not hasattr(sys, "getwindowsversion"):
            return False, "Сборка доступна только в Windows 10 (сборка 19041 или новее) либо Windows 11."
        version = sys.getwindowsversion()
        if version.major < 10 or (version.major == 10 and version.build < 19041):
            return False, f"Версия Windows {version.major}.{version.build} слишком старая для автоматической установки WSL 2. Нужна Windows 10 2004 (19041+) или Windows 11."
        architecture = (os.environ.get("PROCESSOR_ARCHITEW6432")
                        or os.environ.get("PROCESSOR_ARCHITECTURE")
                        or "unknown").casefold()
        if architecture not in ("amd64", "x86_64"):
            return False, (f"Образ ImageBuilder в этом комплекте рассчитан на Windows x64/WSL x86_64; "
                           f"обнаружена архитектура {architecture}.")
        system_drive = os.environ.get("SystemDrive", "C:") + "\\"
        try:
            free = shutil.disk_usage(system_drive).free
        except OSError as exc:
            return False, f"Не удалось проверить свободное место на {system_drive}: {exc}"
        minimum = 25 * 1024**3
        if free < minimum:
            return False, f"На системном диске свободно {free / 1024**3:.1f} GiB. Освободите минимум 25 GiB для WSL и сборки OpenWrt."
        self.log(f"[Windows] Проверка пройдена: Windows {version.major}.{version.build}, x64, свободно {free / 1024**3:.1f} GiB на системном диске.")
        return True, "Windows подходит для WSL 2 и ImageBuilder."

    @staticmethod
    def _powershell_exe():
        path = shutil.which("powershell.exe") or shutil.which("powershell")
        if path:
            return path
        system_root = os.environ.get("SystemRoot", r"C:\Windows")
        candidate = Path(system_root) / r"System32\WindowsPowerShell\v1.0\powershell.exe"
        return str(candidate) if candidate.is_file() else None

    @staticmethod
    def _ps_quote(value):
        return "'" + str(value).replace("'", "''") + "'"

    def _run_elevated_powershell(self, command, timeout=3600, label="windows-admin"):
        """Run a PowerShell command through a real UAC elevation prompt and capture output."""
        powershell = self._powershell_exe()
        if not powershell:
            return subprocess.CompletedProcess([], 127, "", "Не найден Windows PowerShell.")
        if self._windows_is_admin():
            self.log(f"[Windows] Выполняю {label} в уже повышенном процессе.")
            try:
                result = self._run_hidden(
                    [powershell, "-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", command],
                    timeout=timeout,
                )
            except Exception as exc:
                return subprocess.CompletedProcess([], 1, "", str(exc))
            for line in (result.stdout or "").splitlines():
                if line.strip():
                    self.log(line.strip())
            for line in (result.stderr or "").splitlines():
                if line.strip():
                    self.log(line.strip())
            return result
        self.log(f"[Windows] Для {label} потребуется подтверждение UAC администратора.")
        try:
            with tempfile.TemporaryDirectory(prefix="openwrt-builder-uac-") as temp_dir:
                stdout_path = Path(temp_dir) / "stdout.txt"
                stderr_path = Path(temp_dir) / "stderr.txt"
                encoded = base64.b64encode(command.encode("utf-16-le")).decode("ascii")
                wrapper = (
                    f"$exe={self._ps_quote(powershell)}; "
                    f"$out={self._ps_quote(stdout_path)}; $err={self._ps_quote(stderr_path)}; "
                    f"$encoded={self._ps_quote(encoded)}; "
                    "try { $proc=Start-Process -FilePath $exe "
                    "-ArgumentList @('-NoProfile','-ExecutionPolicy','Bypass','-EncodedCommand',$encoded) "
                    "-Verb RunAs -Wait -PassThru -RedirectStandardOutput $out -RedirectStandardError $err; "
                    "if ($null -eq $proc) { exit 1 }; exit $proc.ExitCode } "
                    "catch { [Console]::Error.WriteLine($_.Exception.Message); exit 1223 }"
                )
                result = self._run_hidden(
                    [powershell, "-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", wrapper],
                    timeout=timeout + 45,
                )
                stdout = self._decode_process_output(
                    stdout_path.read_bytes() if stdout_path.exists() else b"", windows_fallback=True
                )
                stderr = self._decode_process_output(
                    stderr_path.read_bytes() if stderr_path.exists() else b"", windows_fallback=True
                )
        except Exception as exc:
            return subprocess.CompletedProcess([], 1, "", str(exc))
        if stdout.strip():
            for line in stdout.splitlines():
                if line.strip():
                    self.log(line.strip())
        if stderr.strip():
            for line in stderr.splitlines():
                if line.strip():
                    self.log(line.strip())
        if result.returncode == 1223:
            stderr = (stderr + "\n" if stderr else "") + "Пользователь отменил подтверждение UAC."
        return subprocess.CompletedProcess(result.args, result.returncode, stdout, stderr)

    def _current_windows_user_sid(self):
        powershell = self._powershell_exe()
        if not powershell:
            return None
        command = "[Security.Principal.WindowsIdentity]::GetCurrent().User.Value"
        try:
            result = self._run_hidden([powershell, "-NoProfile", "-Command", command], timeout=20)
        except Exception:
            return None
        match = re.search(r"S-1-(?:\d+-)+\d+", result.stdout or "", re.IGNORECASE)
        return match.group(0) if result.returncode == 0 and match else None

    def _run_wsl_admin_same_user(self, exe, args, timeout=3600, label="wsl-install"):
        """Elevate WSL only when UAC keeps the same Windows account."""
        sid = self._current_windows_user_sid()
        if not sid:
            return subprocess.CompletedProcess([exe, *args], 126, "", "Не удалось проверить SID текущей учётной записи Windows.")
        argv = ",".join(self._ps_quote(arg) for arg in args)
        command = (
            f"$current=[Security.Principal.WindowsIdentity]::GetCurrent().User.Value; "
            f"if ($current -ne {self._ps_quote(sid)}) "
            "{ [Console]::Error.WriteLine('UAC_ACCOUNT_MISMATCH: elevated account differs from signed-in user'); exit 77 }; "
            f"$exe={self._ps_quote(exe)}; $wslArgs=@({argv}); "
            "& $exe @wslArgs; exit $LASTEXITCODE"
        )
        result = self._run_elevated_powershell(command, timeout=timeout, label=label)
        return subprocess.CompletedProcess([exe, *args], result.returncode, result.stdout, result.stderr)

    def _run_wsl_admin(self, exe, args, timeout=3600, label="wsl-admin"):
        if self._windows_is_admin():
            return self._run_hidden([exe, *args], timeout=timeout)
        with tempfile.TemporaryDirectory(prefix="openwrt-builder-wsl-") as temp_dir:
            stdout_path = Path(temp_dir) / "stdout.txt"
            stderr_path = Path(temp_dir) / "stderr.txt"
            arg_list = ",".join(self._ps_quote(arg) for arg in args)
            script = (
                f"$exe={self._ps_quote(exe)}; "
                f"$out={self._ps_quote(stdout_path)}; $err={self._ps_quote(stderr_path)}; "
                f"$proc=Start-Process -FilePath $exe -ArgumentList @({arg_list}) "
                "-Verb RunAs -Wait -PassThru -RedirectStandardOutput $out -RedirectStandardError $err; "
                "if ($null -eq $proc) { exit 1 }; exit $proc.ExitCode"
            )
            result = self._run_elevated_powershell(script, timeout=timeout, label=label)
            child_out = stdout_path.read_bytes() if stdout_path.exists() else b""
            child_err = stderr_path.read_bytes() if stderr_path.exists() else b""
            stdout = self._decode_process_output(child_out, windows_fallback=True)
            stderr = self._decode_process_output(child_err, windows_fallback=True)
            if stdout:
                for line in stdout.splitlines():
                    if line.strip():
                        self.log(line.strip())
            if stderr:
                for line in stderr.splitlines():
                    if line.strip():
                        self.log(line.strip())
            return subprocess.CompletedProcess([exe, *args], result.returncode, stdout, stderr or result.stderr)

    def _install_wsl_features_without_cli(self):
        result = self._enable_wsl_windows_features("включения WSL и Virtual Machine Platform")
        if result.returncode != 0:
            return False, "Не удалось включить компоненты Windows Subsystem for Linux и Virtual Machine Platform. Проверьте запрос UAC и журнал."
        return False, "Компоненты WSL и Virtual Machine Platform включены. Перезагрузите Windows, затем снова нажмите подготовку среды."

    def _enable_wsl_windows_features(self, label="включения WSL и Virtual Machine Platform"):
        command = (
            "$ErrorActionPreference='Stop'; "
            "Enable-WindowsOptionalFeature -Online -FeatureName Microsoft-Windows-Subsystem-Linux -All -NoRestart | Out-Null; "
            "Enable-WindowsOptionalFeature -Online -FeatureName VirtualMachinePlatform -All -NoRestart | Out-Null; "
            "Write-Output 'WSL Windows features enabled.'"
        )
        return self._run_elevated_powershell(command, timeout=1800, label=label)

    def _wsl_listing(self, exe):
        try:
            return self._run_hidden([exe, "--list", "--verbose"], timeout=45)
        except Exception as exc:
            return subprocess.CompletedProcess([exe, "--list", "--verbose"], 1, "", str(exc))

    def wsl_status(self):
        exe = self._wsl_exe()
        if not exe:
            return False, "WSL не найден. Нажмите подготовку среды: компоненты Windows будут включены через UAC."
        try:
            listing = self._wsl_listing(exe)
        except Exception as exc:
            return False, f"Не удалось проверить WSL: {exc}"
        if listing.returncode != 0:
            return False, "WSL установлен не полностью или требует перезагрузки. Нажмите подготовку среды."
        distro_version = self._wsl_distro_version(listing.stdout)
        if distro_version is None:
            return False, "Ubuntu-24.04 не установлена. Подготовка установит WSL 2 и Ubuntu автоматически."
        if distro_version != "2":
            return False, "Ubuntu-24.04 использует WSL 1; подготовка переведёт её в WSL 2."
        return True, "WSL 2 и Ubuntu 24.04 доступны. Linux-зависимости проверяются перед каждой сборкой."

    def diagnose_environment(self):
        """Read-only diagnostic; does not change Windows or WSL."""
        report = []
        if os.name == "nt" and hasattr(sys, "getwindowsversion"):
            version = sys.getwindowsversion()
            supported = version.major >= 10 and version.build >= 19041
            report.append(("Windows version", supported, f"{version.major}.{version.build}; required: Windows 10 build 19041+ or Windows 11"))
        else:
            report.append(("Windows version", False, "This builder requires Windows."))
        architecture = (os.environ.get("PROCESSOR_ARCHITEW6432")
                        or os.environ.get("PROCESSOR_ARCHITECTURE")
                        or "unknown").casefold()
        report.append(("Windows architecture", architecture in ("amd64", "x86_64"), architecture))
        system_drive = os.environ.get("SystemDrive", "C:") + "\\"
        try:
            free = shutil.disk_usage(system_drive).free
            report.append(("System disk space", free >= 25 * 1024**3,
                           f"{free / 1024**3:.1f} GiB free; recommended >=25 GiB"))
        except OSError as exc:
            report.append(("System disk space", False, str(exc)))
        exe = self._wsl_exe()
        report.append(("WSL executable", bool(exe), exe or "не найден"))
        if exe:
            for args, label in ((["--status"], "WSL status"), (["--version"], "WSL version")):
                try:
                    p = self._run_hidden([exe, *args], timeout=25)
                    report.append((label, p.returncode == 0, (p.stdout + p.stderr).strip()[:1200]))
                except Exception as exc:
                    report.append((label, False, str(exc)))
            try:
                p = self._wsl_listing(exe)
                details = (p.stdout + p.stderr).replace("\x00", "").strip()
                distro_version = self._wsl_distro_version(details)
                report.append(("Ubuntu-24.04 on WSL 2", distro_version == "2",
                               details or "Ubuntu-24.04 not installed"))
                if distro_version == "2":
                    verify = ("missing=''; for x in " + " ".join(self.REQUIRED_TOOLS) +
                              "; do command -v \"$x\" >/dev/null 2>&1 || missing=\"$missing $x\"; done; "
                              f"id -u {self.BUILDER_USER} >/dev/null 2>&1 || missing=\"$missing {self.BUILDER_USER}\"; "
                              f"test -w {shlex.quote(self.WORK_DIR)} || missing=\"$missing writable-workdir\"; "
                              "if [ -z \"$missing\" ]; then echo REQUIRED_LINUX_TOOLS_READY; else echo \"MISSING=$missing\"; fi; "
                              "echo REQUIRED_LINUX_TOOLS_READY; df -h /home")
                    code, output = self._stream_wsl_command(exe, "Ubuntu-24.04", verify,
                                                            timeout=90, label="diagnose-linux", user="root")
                    missing = next((line for line in output if line.startswith("MISSING=")), None)
                    report.append(("Linux build dependencies", code == 0 and missing is None,
                                   missing or " | ".join(output[-8:]) or "Linux check returned no output"))
            except Exception as exc:
                report.append(("Linux distributions", False, str(exc)))
        powershell = self._powershell_exe()
        if powershell:
            command = (
                "$names=@('Microsoft-Windows-Subsystem-Linux','VirtualMachinePlatform'); "
                "foreach ($name in $names) { "
                "$feature=Get-WindowsOptionalFeature -Online -FeatureName $name -ErrorAction Stop; "
                "Write-Output ($feature.FeatureName + '=' + $feature.State) }"
            )
            try:
                result = self._run_hidden([powershell, "-NoProfile", "-Command", command], timeout=45)
                lines = [line.strip() for line in result.stdout.splitlines() if line.strip()]
                enabled = result.returncode == 0 and len(lines) >= 2 and all(line.endswith("=Enabled") for line in lines)
                report.append(("Windows WSL components", enabled,
                               "; ".join(lines) if lines else "State unavailable without elevation; preparation can enable both components."))
            except Exception as exc:
                report.append(("Windows WSL components", False, f"State unavailable: {exc}"))
        if self._windows_reboot_pending():
            report.append(("Windows reboot", False, "Windows reports that a restart is pending."))
        else:
            report.append(("Windows reboot", True, "No pending reboot marker found."))
        return report

    def _stream_wsl_command(self, exe, ubuntu, command, timeout=7200, label="command", user="root"):
        """Run a Linux command and stream decoded output."""
        env = os.environ.copy()
        env["PYTHONIOENCODING"] = "utf-8"
        env["LANG"] = "C.UTF-8"
        env["LC_ALL"] = "C.UTF-8"
        # Pass the script over stdin instead of as a `bash -c` argv. WSL's
        # Windows-to-Linux argv forwarding can strip shell variables such as
        # `$x` and `$SRC` from that argument, silently breaking verification
        # and leaving the build source path empty.
        argv = [exe, "-d", ubuntu, "-u", user, "--", "bash", "-l", "-s"]
        proc = subprocess.Popen(
            argv,
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=False,
            env=env, creationflags=CREATE_NO_WINDOW, bufsize=0
        )
        try:
            proc.stdin.write(command.encode("utf-8"))
            proc.stdin.close()
        except (BrokenPipeError, OSError):
            # Preserve and report the command's actual WSL output/exit code if
            # the shell terminated before it could consume the complete script.
            try:
                proc.stdin.close()
            except OSError:
                pass
        lines = []
        raw_tail = bytearray()
        raw_limit = 8 * 1024 * 1024
        raw_truncated = False
        try:
            for raw in proc.stdout:
                raw_tail.extend(raw)
                if len(raw_tail) > raw_limit:
                    del raw_tail[:len(raw_tail) - raw_limit]
                    raw_truncated = True
                line = self._decode_process_output(raw).rstrip("\r\n")
                if line:
                    lines.append(line)
                    self.log(line)
            code = proc.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()
            self.log(f"ERROR: WSL command timed out after {timeout} seconds.")
            diagnostic = self._save_wsl_diagnostic(raw_tail, label, raw_truncated)
            if diagnostic:
                self.log(f"RAW_WSL_LOG={diagnostic}")
            return 124, lines + [f"WSL_TIMEOUT={timeout}"]

        code = self._normalize_process_returncode(code)
        self.log(f"WSL_PROCESS_EXIT_CODE={code}")

        diagnostic = None
        if code != 0:
            diagnostic = self._save_wsl_diagnostic(raw_tail, label, raw_truncated)
            if diagnostic:
                self.log(f"RAW_WSL_LOG={diagnostic}")
        return code, lines

    def _wsl_path(self, exe, ubuntu, windows_path):
        """Convert an absolute Windows path to an absolute WSL path using wslpath -u -a."""
        # Use forward slashes in the Windows path. wsl.exe may strip backslashes
        # while forwarding argv, but C:/... remains unambiguous to wslpath.
        windows_input = str(windows_path).replace("\\", "/")
        result = subprocess.run(
            [exe, "-d", ubuntu, "-u", "root", "--exec", "wslpath", "-u", "-a", windows_input],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=False,
            creationflags=CREATE_NO_WINDOW, timeout=45
        )
        stdout = self._decode_process_output(result.stdout).strip()
        stderr = self._decode_process_output(result.stderr).strip()
        code = self._normalize_process_returncode(result.returncode)
        if code != 0 or not stdout:
            detail = stderr or stdout or "wslpath не вернул путь."
            raise RuntimeError(f"Не удалось преобразовать Windows-путь в WSL (код {code}): {detail}")
        return stdout


    RELEASE_INDEX = "https://downloads.openwrt.org/releases/"
    RELEASE_PATTERN = re.compile(r"""href=['"](25\.12\.\d+)/?['"]""")

    def published_stable_versions(self):
        """Return published stable releases in the supported 25.12 series."""
        req = urllib.request.Request(self.RELEASE_INDEX, headers={"User-Agent": "OpenWRT-Builder/1.0"})
        with urllib.request.urlopen(req, timeout=25) as response:
            page = response.read().decode("utf-8", "replace")
        return sorted(
            set(self.RELEASE_PATTERN.findall(page)),
            key=lambda version: int(version.rsplit(".", 1)[1]),
            reverse=True,
        )

    def available_stable_versions(self):
        """Return published 25.12 stable releases that contain the NX31 ImageBuilder."""
        available = []
        for version in self.published_stable_versions():
            base = f"{self.RELEASE_INDEX}{version}/targets/mediatek/filogic/"
            sums_req = urllib.request.Request(base + "sha256sums",
                                              headers={"User-Agent": "OpenWRT-Builder/1.0"})
            try:
                with urllib.request.urlopen(sums_req, timeout=15) as response:
                    sums = response.read().decode("utf-8", "replace")
            except Exception:
                continue
            archive = f"openwrt-imagebuilder-{version}-mediatek-filogic.Linux-x86_64.tar.zst"
            if re.search(r"^[0-9a-fA-F]{64}\s+\*?" + re.escape(archive) + r"\s*$", sums, re.M):
                available.append(version)
        return available

    def selected_version(self):
        conf = self.root / "engine" / "netis-nx31-buildkit" / "versions.conf"
        text = conf.read_text(encoding="utf-8")
        match = re.search(r"""^OPENWRT_VERSION=['"]?([^'"\n]+)""", text, re.M)
        return match.group(1) if match else "25.12.6"

    def set_version(self, version):
        if not re.fullmatch(r"25\.12\.\d+", version):
            raise ValueError("Выберите опубликованный Stable-релиз OpenWrt 25.12.x.")
        available = self.available_stable_versions()
        if version not in available:
            raise ValueError(f"Для OpenWrt {version} не найден официальный ImageBuilder mediatek/filogic.")
        conf = self.root / "engine" / "netis-nx31-buildkit" / "versions.conf"
        text = conf.read_text(encoding="utf-8")
        updated, count = re.subn(r"^OPENWRT_VERSION=.*$",
                                 f"OPENWRT_VERSION='{version}'", text, count=1, flags=re.M)
        if not count:
            raise ValueError("В versions.conf отсутствует OPENWRT_VERSION.")
        conf.write_text(updated, encoding="utf-8", newline="")

        return version

    def _archive_legacy_output_files(self, kit="netis-nx31-buildkit", prefix="netis-nx31"):
        """Move pre-Stage14.3 firmware artifacts from output root into a safe archive."""
        output = self.root / "engine" / kit / "output"
        if not output.is_dir():
            return []
        archive = output / "_legacy-root-files"
        patterns = (
            f"{prefix}-openwrt-*.itb",
            f"{prefix}-openwrt-*.itb.sha256",
            "openwrt-*-netis_nx31.manifest",
        )
        moved = []
        for pattern in patterns:
            for source in output.glob(pattern):
                if not source.is_file():
                    continue
                archive.mkdir(parents=True, exist_ok=True)
                destination = archive / source.name
                if destination.exists():
                    stem, suffix = source.stem, source.suffix
                    index = 1
                    while (archive / f"{stem}_{index}{suffix}").exists():
                        index += 1
                    destination = archive / f"{stem}_{index}{suffix}"
                shutil.move(str(source), str(destination))
                moved.append(destination)
        return moved

    @staticmethod
    def _verified_run_image(output, expected_version, flavor):
        name = f"netis-nx31-openwrt-{expected_version}-podkop-amneziawg{flavor}-squashfs-sysupgrade.itb"
        image = output / name
        checksum = output / f"{name}.sha256"
        try:
            expected = checksum.read_text(encoding="utf-8").split()[0].lower()
            if not re.fullmatch(r"[0-9a-f]{64}", expected):
                return None
            if image.stat().st_size and _file_sha256(image) == expected:
                return image
        except (OSError, ValueError, IndexError):
            pass
        return None

    @staticmethod
    def _verified_bpi_output(output):
        prefix = "bpi-r4-pro-8x-openwrt-25.12.6"
        required = {f"{prefix}-sdcard.img.gz", f"{prefix}-squashfs-sysupgrade.itb"}
        seen = set()
        try:
            for line in (output / "sha256sums").read_text(encoding="utf-8").splitlines():
                match = re.fullmatch(r"([0-9a-f]{64})  ([A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)*)", line)
                if not match:
                    return False
                expected, name = match.groups()
                parts = name.split("/")
                if name in seen or any(part in (".", "..") for part in parts):
                    return False
                artifact = output.joinpath(*parts)
                if not artifact.resolve().is_relative_to(output.resolve()) or artifact.is_symlink():
                    return False
                if not artifact.is_file() or (name in required and artifact.stat().st_size == 0):
                    return False
                if _file_sha256(artifact) != expected:
                    return False
                seen.add(name)
        except (OSError, ValueError):
            return False
        return required <= seen

    def _verified_result(self, directory, version, flavor, device_id):
        if device_id == "bpi-r4-pro-8x":
            return version == "25.12.6" and not flavor and self._verified_bpi_output(directory)
        return bool(self._verified_run_image(directory, version, flavor))

    def build_nx31(self):
        return self._run_build("netis-nx31", "imagebuilder", 24 * 3600)

    @staticmethod
    def _verified_filogic_packages(directory, package_format, *, require_windows_command=False):
        series = {"ipk": "24.10", "apk": "25.12"}
        formats = series if package_format == "both" else (package_format,)
        web = directory / "LuCI"
        if not (web / "README-RU.md").is_file() or not (directory / "install-nx-connect.sh").is_file():
            return False
        try:
            if not _verified_checksum_file(directory / "install-my-nx-connect.sh"):
                return False
            command = directory / "nx-connect.cmd"
            if require_windows_command or command.exists() or command.with_suffix(".cmd.sha256").exists():
                if not _verified_checksum_file(command):
                    return False
        except (OSError, UnicodeError):
            return False
        for fmt in formats:
            archives = list(directory.glob(f"NX-BPI-Connect-*-{fmt.upper()}.tar.gz"))
            if len(archives) != 1:
                return False
            archive = archives[0]
            release = re.fullmatch(rf"NX-BPI-Connect-({re.escape(series[fmt])}\.\d+)-{fmt.upper()}\.tar\.gz", archive.name)
            if not release:
                return False
            try:
                for artifact in (archive, web / f"NX-Connect-LuCI-{release[1]}.{fmt}"):
                    if not _verified_checksum_file(artifact):
                        return False
                feed = directory / "Repository/releases" / release[1] / "aarch64_cortex-a53"
                required = ("Packages.gz", "Packages.sig", "nx-packages.pub") if fmt == "ipk" else ("packages.adb", "nx-local-apk.pem")
                if any(not (feed / name).is_file() for name in required) or len(list(feed.glob(f"*.{fmt}"))) != 3:
                    return False
                if fmt == "apk":
                    keys = list(web.glob("*.pem"))
                    if len(keys) != 1 or not keys[0].read_bytes().startswith(b"-----BEGIN PUBLIC KEY-----\n"):
                        return False
                    if keys[0].name != "nx-connect-" + _file_sha256(keys[0])[:16] + ".pem":
                        return False
            except (OSError, UnicodeError):
                return False
        return True

    @property
    def filogic_output(self):
        return self.root / "output" / "nx-connect"

    def latest_filogic_directory(self, package_format, discovery_profile):
        try:
            profile_id = _file_sha256(discovery_profile)[:16]
            candidates = sorted(self.filogic_output.glob(f"nx-connect-{package_format}-{profile_id}-*"), reverse=True)
            return next((directory for directory in candidates
                         if self._verified_filogic_packages(directory, package_format)), None)
        except OSError:
            return None

    def build_filogic_packages(self, package_format, discovery_profile):
        """Build signed install archives for the selected local controller in WSL."""
        self.result_directory = None
        if package_format not in ("ipk", "apk", "both"):
            return False, "Неизвестный формат пакетов NX Connect."
        if discovery_profile is None or not Path(discovery_profile).is_file():
            return False, "Выберите локальный открытый профиль BPI для NX Connect."
        runner = self.root / "tools" / "build-filogic-release.sh"
        if not runner.is_file():
            return False, f"Отсутствует сценарий сборки пакетов {runner.name}."
        try:
            validator = runpy.run_path(str(self.root / "engine/netis-nx31-buildkit/validate-enrollment-profile.py"))
            limit = validator["MAX_PROFILE_SIZE"]
            with Path(discovery_profile).open("rb") as stream:
                data = stream.read(limit + 1)
            if not data or len(data) > limit:
                return False, "Некорректный размер профиля BPI."
            validator["validate_profile"](data, datetime.now().astimezone(), discovery=True)
            profile_id = hashlib.sha256(data).hexdigest()[:16]
            self.progress(5)
            ok, message = self.prepare_wsl()
            if not ok:
                return False, message
            exe = self._wsl_exe()
            if not exe:
                return False, "После подготовки не найден wsl.exe."
            self.filogic_output.mkdir(parents=True, exist_ok=True)
            stamp = datetime.now().strftime("%Y-%m-%d_%H-%M-%S")
            dirname = f"nx-connect-{package_format}-{profile_id}-{stamp}-{uuid.uuid4().hex[:8]}"
            output = self.filogic_output / dirname
            with tempfile.TemporaryDirectory(prefix=".pending-", dir=self.filogic_output) as temporary:
                pending = Path(temporary) / "result"
                pending.mkdir()
                profile = Path(temporary) / "discovery.json"
                profile.write_bytes(data)
                linux_runner, linux_profile, linux_output = (
                    self._wsl_path(exe, "Ubuntu-24.04", path.resolve()) for path in (runner, profile, pending)
                )
                command = shlex.join(["bash", linux_runner, package_format, linux_profile, linux_output])
                self.progress(10)
                self.log("Сборка NX Connect для OpenWrt Filogic. Проверка выпусков, SDK и зависимостей.")
                code, lines = self._stream_wsl_command(
                    exe, "Ubuntu-24.04", "exec " + command + "\n", timeout=6 * 3600,
                    label=f"nx-connect-{package_format}", user=self.BUILDER_USER,
                )
                if code:
                    journal = self.root / "logs" / "builds" / f"{dirname}.log"
                    journal.parent.mkdir(parents=True, exist_ok=True)
                    journal.write_text("\n".join(lines) + "\n", encoding="utf-8")
                    detail = next((line for line in reversed(lines)
                                   if line.startswith(("ERROR:", "FAIL:", "NX Connect release check failed:"))),
                                  lines[-1] if lines else "")
                    return False, f"Сборка NX Connect завершилась с кодом {code}. {detail}\nЖурнал — {journal}"
                self.progress(95)
                if not self._verified_filogic_packages(pending, package_format, require_windows_command=True):
                    return False, "Проверка комплекта NX Connect для LuCI и SSH завершилась ошибкой. Проверьте файлы и контрольные суммы."
                (pending / "build.log").write_text("\n".join(lines) + "\n", encoding="utf-8")
                pending.rename(output)
            self.result_directory = output
            self.progress(100)
            return True, f"Пакеты NX Connect и зависимости сохранены в {output}"
        except (OSError, RuntimeError, ValueError, subprocess.TimeoutExpired) as exc:
            return False, f"Не удалось собрать пакеты NX Connect. {exc}"

    def build_from_source_nx31(self):
        return self._run_build("netis-nx31", "source", 36 * 3600)

    def build_from_source_bpi_r4_pro_8x(self):
        return self._run_build("bpi-r4-pro-8x", "source", 36 * 3600)

    def build_nx_controller(self, device_id, *, full_cpu=False, discovery_profile=None, operator_bundle=None):
        mode = "nx-discovery-source" if device_id == "netis-nx31" and discovery_profile is not None else "nx-source"
        return self._run_build(device_id, mode, 36 * 3600, full_cpu=full_cpu, discovery_profile=discovery_profile, operator_bundle=operator_bundle)

    @staticmethod
    def _write_nx_source_lock(directory, device_id, version, newest_version, *, discovery=False, pairing_sha256=None, install_sha=None):
        discovery_line = "Embedded NX discovery profile: controller public parameters"
        required_packages = {"kmod-wireguard", "wireguard-tools", "nx-wireguard-openwrt"}
        if device_id == "netis-nx31":
            report_path = "Reports/source-build-info.txt"
            manifest_path = "Reports/openwrt-mediatek-filogic-netis_nx31.manifest"
            checksums_path = "Reports/sha256sums"
            target_line = "Target/profile: mediatek/filogic/netis_nx31"
            version_line = f"OpenWrt tag: v{version}"
            evidence_paths = ("Reports/build-config.txt", "Reports/packages-source-resolved.manifest")
            cronet_directory = "Reports/"
            required_packages.update(("nx-agent", "luci-app-nx-agent", "luci-ssl"))
            extra_report_lines = {
                "Root filesystem packages: local signed source-built APK repository only",
                "Embedded settings archive: none",
            }
        else:
            report_path = "build-info.txt"
            manifest_path = "packages-installed-selectors.manifest"
            checksums_path = "sha256sums"
            target_line = "Profile: bananapi_bpi-r4-pro-8x"
            version_line = f"OpenWrt {version} source build"
            evidence_paths = ("build-config.txt", "board-source-lock.json", "package-origin.tsv")
            cronet_directory = ""
            required_packages.update(("nx-controller", "luci-app-nx-controller", "nx-backup", "luci-proto-wireguard"))
            extra_report_lines = set()

        report_bytes = (directory / report_path).read_bytes()
        report_lines = set(report_bytes.decode("utf-8").splitlines())
        if not {"Source profile: nx-controller", target_line, version_line, *extra_report_lines} <= report_lines:
            raise ValueError("Отчёт не подтверждает параметры полной исходной сборки NX Controller.")
        if ((discovery_line in report_lines) != discovery
                or "Embedded NX enrollment profile: per-device" in report_lines):
            raise ValueError("Отчёт не подтверждает выбранный режим обнаружения устройств.")
        expected_seed = {f"NX installation seed SHA-256: {install_sha}"} if install_sha else set()
        if {line for line in report_lines if line.startswith("NX installation seed SHA-256:")} != expected_seed:
            raise ValueError("Комплект выдачи NX Connect в образе не совпадает с выбранным.")
        expected_pairing = [f"NX pairing profile SHA-256: {pairing_sha256}"] if pairing_sha256 else []
        if [line for line in report_lines if line.startswith("NX pairing profile SHA-256:")] != expected_pairing:
            raise ValueError("Профиль BPI в прошивке не совпадает с профилем сборщика.")
        manifest_bytes = (directory / manifest_path).read_bytes()
        packages = {}
        for line in manifest_bytes.decode("utf-8").splitlines():
            name, separator, package_version = line.partition(" - ")
            if not name or not separator or not package_version or name in packages:
                raise ValueError(f"Некорректная запись манифеста пакетов: {line!r}")
            packages[name] = package_version
        missing = required_packages - packages.keys()
        if missing:
            raise ValueError("В образе отсутствуют пакеты: " + ", ".join(sorted(missing)))
        if device_id == "bpi-r4-pro-8x":
            header, *rows = (directory / "package-origin.tsv").read_text(encoding="utf-8").splitlines()
            if header != "package\tversion\torigin":
                raise ValueError("Неизвестный формат отчёта происхождения пакетов BPI.")
            origins = set(rows)
            if any(f"{name}\t{packages[name]}\tlocal-source-build-index" not in origins for name in required_packages):
                raise ValueError("Отчёт не подтверждает сборку обязательных пакетов BPI из исходников.")
        if "podkop-engine-full" in packages:
            cronet_source = cronet_directory + "cronet-source.json"
            cronet_link = cronet_directory + "cronet-link.json"
            source_report = json.loads((directory / cronet_source).read_text(encoding="utf-8"))
            link_report = json.loads((directory / cronet_link).read_text(encoding="utf-8"))
            library_hash = source_report.get("sha256", {}).get("libcronet.a", "")
            if not re.fullmatch(r"[a-f0-9]{64}", library_hash) or link_report.get("library_sha256") != library_hash:
                raise ValueError("Отчёты Cronet не подтверждают одну и ту же собранную библиотеку.")
            evidence_paths += (cronet_source, cronet_link)

        lock = {
            "schema_version": 1,
            "profile": "nx-controller",
            "device": device_id,
            "openwrt_version": version,
            "latest_published_25_12": newest_version,
            "vendor_version_lock": device_id == "bpi-r4-pro-8x",
            "build_report": report_path,
            "build_report_sha256": hashlib.sha256(report_bytes).hexdigest(),
            "package_manifest": manifest_path,
            "package_manifest_sha256": hashlib.sha256(manifest_bytes).hexdigest(),
            "artifact_checksums": checksums_path,
            "evidence_sha256": {
                path: hashlib.sha256((directory / path).read_bytes()).hexdigest()
                for path in (*evidence_paths, checksums_path)
            },
            "installed_packages": packages,
        }
        if install_sha:
            lock["installation_seed_sha256"] = install_sha
        if discovery:
            lock["public_discovery_profile"] = True
        if pairing_sha256:
            lock["pairing_profile_sha256"] = pairing_sha256
        with (directory / "nx-source-lock.json").open("x", encoding="utf-8", newline="\n") as stream:
            json.dump(lock, stream, indent=2, sort_keys=True)
            stream.write("\n")

    def latest_result_directory(self, device_id="netis-nx31", *, operator_bundle=None):
        """Find the latest intact result for the selected device."""
        if device_id not in DEVICE_NAMES:
            return None
        output = self.root / "engine" / f"{device_id}-buildkit" / "output"
        try:
            install_sha = None
            if operator_bundle is not None:
                install_sha, _ = verify_operator(Path(operator_bundle), self.root / "catalog/bpi-public-discovery.json")
            candidates = sorted(
                (p for p in output.iterdir() if p.is_dir() and p.name.startswith("openwrt-")),
                key=lambda p: p.stat().st_mtime_ns,
                reverse=True,
            )
        except (OSError, ValueError, KeyError):
            return None
        for directory in candidates:
            source_lock = directory / "nx-source-lock.json"
            if device_id == "bpi-r4-pro-8x" and (install_sha is not None or source_lock.exists()):
                try:
                    saved = json.loads(source_lock.read_text(encoding="utf-8"))
                except (OSError, ValueError):
                    continue
                if not isinstance(saved, dict) or saved.get("installation_seed_sha256") != install_sha:
                    continue
            match = re.fullmatch(
                r"openwrt-(25\.12\.\d+)((?:-with-backup|-nx-discovery)?(?:-private-wifi)?)_.+",
                directory.name,
            )
            if not match:
                continue
            flavor = match[2] or ""
            if re.search(r"_nx-(?:discovery-)?source_[0-9a-f]{12}$", directory.name):
                if not (directory / "nx-source-lock.json").is_file():
                    continue
            if self._verified_result(directory, match[1], flavor, device_id):
                return directory
        return None

    def _run_build(self, device_id, mode, timeout, *, full_cpu=False, discovery_profile=None, operator_bundle=None):
        self.result_directory = None
        root = self.root.resolve()
        kit = root / "engine" / f"{device_id}-buildkit"
        device_name = DEVICE_NAMES[device_id]
        runner = kit / "run-gui-build.sh"
        if not runner.is_file():
            return False, f"Для {device_name} отсутствует сценарий сборки {runner}"

        discovery = mode == "nx-discovery-source"
        private_wifi = self.wifi_psk is not None
        if private_wifi and device_id != "netis-nx31":
            return False, "Пароль Wi-Fi задан для Netis NX31."
        if discovery and (device_id != "netis-nx31" or discovery_profile is None):
            return False, "Для обнаружения устройств выберите Netis NX31 и публичный JSON-профиль BPI."
        try:
            pairing_sha256 = _file_sha256(discovery_profile) if discovery_profile is not None else None
        except OSError as exc:
            return False, f"Не удалось прочитать профиль BPI: {exc}"
        install_sha = None
        if operator_bundle is not None:
            if device_id != "bpi-r4-pro-8x" or mode != "nx-source" or discovery_profile is None:
                return False, "Для комплекта выдачи выберите BPI в режиме NX Controller с профилем."
            try:
                install_sha, _ = verify_operator(Path(operator_bundle), Path(discovery_profile))
            except (OSError, ValueError, KeyError) as exc:
                return False, f"Ошибка комплекта выдачи NX Connect: {exc}"
        nx_source = mode in ("nx-source", "nx-discovery-source")
        newest_version = None
        if nx_source:
            try:
                published_versions = self.published_stable_versions()
            except OSError as exc:
                return False, f"Не удалось проверить стабильные выпуски OpenWrt: {exc}"
            if not published_versions:
                return False, "Не найдены опубликованные стабильные выпуски OpenWrt 25.12.x."
            newest_version = published_versions[0]
            if device_id == "bpi-r4-pro-8x" and "25.12.6" not in published_versions:
                return False, "Закреплённая базовая версия OpenWrt 25.12.6 отсутствует в списке стабильных выпусков."
        version = "25.12.6"
        if device_id == "netis-nx31":
            if nx_source:
                try:
                    resolver = runpy.run_path(str(kit / "resolve-build-releases.py"))
                    selectors = resolver["read_selectors"](kit / "packages.txt")
                    version = resolver["compatible_openwrt"](published_versions, selectors, self.log)
                except (OSError, ValueError, KeyError, TypeError, http.client.HTTPException) as exc:
                    return False, f"Не удалось подобрать стабильный OpenWrt для Netis NX31: {exc}"
            else:
                version = self.selected_version()
        if not re.fullmatch(r"25\.12\.\d+", version):
            return False, f"Некорректная версия OpenWrt: {version!r}."

        started = datetime.now().astimezone()
        backup = kit / "backup" / "backup-OpenWrt.tar.gz"
        flavor = "-with-backup" if device_id == "netis-nx31" and not nx_source and backup.is_file() and backup.stat().st_size else ""
        image_flavor = "-nx-discovery" if discovery else flavor
        if private_wifi:
            image_flavor += "-private-wifi"
        mode_name = mode if nx_source or mode == "source" else "fast"
        mode_prefix = "" if mode == "imagebuilder" else "source_"
        run_id = uuid.uuid4().hex
        run_name = f"openwrt-{version}{flavor}_{mode_prefix}{run_id}"
        pending = kit / "work" / "pending-results" / run_name
        log_path = root / "logs" / "builds" / f"{run_name}.log"

        live_log = self.log
        try:
            log_path.parent.mkdir(parents=True, exist_ok=True)
            with log_path.open("x", encoding="utf-8", newline="\n", buffering=1) as journal:
                def record(line):
                    journal.write(f"{line}\n")
                    live_log(line)

                self.log = record
                self.log(f"Начало сборки {started.isoformat(timespec='seconds')}")
                mode_label = {
                    "imagebuilder": "быстрая (ImageBuilder)",
                    "source": "из исходников",
                    "nx-source": "NX Controller, сборка из исходников",
                    "nx-discovery-source": "NX Controller, с подтверждением новых Netis",
                }[mode]
                self.log(f"OpenWrt {version}, {device_name}. Режим {mode_label}.")
                if nx_source and version != newest_version:
                    reason = "версия из комплекта платы" if device_id == "bpi-r4-pro-8x" else "совместимость с AmneziaWG"
                    self.log(f"Последний стабильный OpenWrt {newest_version}. Выбран OpenWrt {version} ({reason}).")
                if device_id == "netis-nx31":
                    self.log("Тип образа: с резервной копией настроек." if flavor else "Тип образа: без резервной копии.")
                    if private_wifi:
                        self.log("Личный образ Netis с заданным паролем Wi-Fi.")
                if nx_source:
                    error = self._stage_build(
                        device_id, mode, timeout, runner, run_name, version, full_cpu,
                        discovery_profile=discovery_profile, operator_bundle=operator_bundle, install_sha=install_sha,
                    )
                else:
                    error = self._stage_build(device_id, mode, timeout, runner, run_name)
                if error is None and not self._verified_result(pending, version, image_flavor, device_id):
                    error = f"Не удалось подтвердить SHA-256 образа текущей сборки: {pending}."
                if error is None:
                    try:
                        install_script = pending / "reset-and-restore.sh"
                        shutil.copyfile(root / "engine/reset-and-restore.sh", install_script)
                        sums_path = "Reports/sha256sums" if device_id == "netis-nx31" else "sha256sums"
                        with (pending / sums_path).open("a", encoding="utf-8", newline="\n") as sums:
                            sums.write(f"{_file_sha256(install_script)}  {install_script.name}\n")
                    except OSError as exc:
                        error = f"Не удалось добавить сценарий установки со сбросом: {exc}"
                if error is None and nx_source:
                    try:
                        self._write_nx_source_lock(
                            pending, device_id, version, newest_version, discovery=discovery,
                            pairing_sha256=pairing_sha256, install_sha=install_sha,
                        )
                    except (OSError, ValueError) as exc:
                        error = f"Не удалось подтвердить результат сборки NX Controller: {exc}"
                if error is not None:
                    self.log(error)
                    self.progress(0)
                    return False, f"{error}\nПолный журнал — {log_path}"

                completed = datetime.now().astimezone()
                stamp = completed.strftime("%Y-%m-%d_%H-%M-%S")
                output = kit / "output" / f"openwrt-{version}{image_flavor}_{stamp}_{mode_name}_{run_id[:12]}"
                self.log("SHA-256 образа текущей сборки подтверждена.")
                self.log(f"Время завершения {completed.isoformat(timespec='seconds')}")
                self.log(f"Папка результата — {output}")
        except OSError as exc:
            self.progress(0)
            return False, f"Сборку не удалось завершить. {exc}\nЖурнал — {log_path}"
        finally:
            self.log = live_log

        try:
            output.parent.mkdir(parents=True, exist_ok=True)
            if output.exists():
                raise FileExistsError(output)
            log_path = log_path.rename(pending / "build.log")
            pending.rename(output)
        except OSError as exc:
            self.progress(0)
            return False, f"Не удалось сохранить результат сборки. {exc}\nЖурнал — {log_path}"

        self.result_directory = output
        self.progress(100)
        return True, f"OpenWrt {version} собрана. Образ, SHA-256 и полный журнал сохранены в {output}"

    def _stage_build(self, device_id, mode, timeout, runner, run_name, source_version=None, full_cpu=False,
                     *, discovery_profile=None, operator_bundle=None, install_sha=None):
        if mode == "imagebuilder":
            try:
                archived = self._archive_legacy_output_files()
            except OSError as exc:
                return f"Не удалось архивировать старые файлы output: {exc}"
            if archived:
                self.log(f"Старые файлы из корня output перенесены в _legacy-root-files: {len(archived)}.")

        self.progress(5)
        env_ok, env_message = self.prepare_wsl()
        if not env_ok:
            return env_message
        exe = self._wsl_exe()
        if not exe:
            return "После подготовки не найден wsl.exe."
        try:
            linux_runner = self._wsl_path(exe, "Ubuntu-24.04", runner)
            discovery_arg = ""
            pairing_env = ""
            if discovery_profile is not None:
                linux_profile = self._wsl_path(exe, "Ubuntu-24.04", discovery_profile)
                if device_id == "bpi-r4-pro-8x":
                    pairing_env = f"NX_PAIRING_PROFILE={shlex.quote(linux_profile)} "
                    if operator_bundle is not None:
                        folder = self._wsl_path(exe, "Ubuntu-24.04", Path(operator_bundle) / "installation")
                        pairing_env += f"NX_INSTALLATION_DIR={shlex.quote(folder)} NX_INSTALLATION_SHA={install_sha} "
                else:
                    discovery_arg = f" {shlex.quote(linux_profile)}"
        except (RuntimeError, OSError, ValueError, subprocess.TimeoutExpired) as exc:
            return str(exc)

        if mode in ("nx-source", "nx-discovery-source"):
            cpu_option = "NX_CONTROLLER_FULL_CPU=1 " if full_cpu and device_id == "netis-nx31" else ""
            command = (
                f"exec env {cpu_option}{pairing_env}NX_CONTROLLER_SOURCE=1 "
                f"NX_CONTROLLER_OPENWRT_VERSION={shlex.quote(source_version)} "
                f"bash {shlex.quote(linux_runner)} source {shlex.quote(run_name)}{discovery_arg}\n"
            )
        else:
            command = f"exec bash {shlex.quote(linux_runner)} {mode} {run_name}\n"
        if device_id == "bpi-r4-pro-8x":
            wan_mac = os.environ.get("NX_BPI_WAN_MAC", "")
            command = f"export NX_BPI_WAN_MAC={shlex.quote(wan_mac)}\n" + command
        if self.wifi_psk is not None:
            command = (
                "set +x\nset -e\numask 077\n"
                'wifi_work="$(mktemp -d "$HOME/.nx-wifi.XXXXXXXXXX")"\n'
                """trap 'rm -f -- "$wifi_work/psk"; rmdir -- "$wifi_work"' EXIT\n"""
                "trap 'exit 1' HUP INT TERM\n"
                'export NETIS_WIFI_PSK_FILE="$wifi_work/psk"\n'
                f"printf '%s\\n' {self.wifi_psk} > \"$NETIS_WIFI_PSK_FILE\"\n"
                + command.removeprefix("exec ")
            )
        else:
            command = "unset NETIS_WIFI_PSK_FILE\n" + command
        code, lines = self._stream_wsl_command(
            exe, "Ubuntu-24.04", command, timeout=timeout,
            label=f"{device_id}-{mode}-build", user=self.BUILDER_USER,
        )
        if f"BUILDER_RUN_COMPLETE={run_name}" not in lines:
            detail = next((line for line in reversed(lines) if line.startswith(("ERROR:", "FAIL:"))), "")
            detail = f" {detail}" if detail else ""
            return f"Сборка не завершилась (код WSL {code}).{detail}"
        if code != 0:
            self.log(f"WSL вернул код {code} после завершения сборки и копирования результата.")
        return None
