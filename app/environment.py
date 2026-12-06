from pathlib import Path
import shlex


class WSLSetupMixin:
    """First-run WSL 2 installation and repeatable OpenWrt dependency checks."""

    def prepare_wsl(self):
        windows_ok, windows_message = self._windows_preflight()
        if not windows_ok:
            return False, windows_message

        self.log("Этап 1/6: проверка компонентов Windows и WSL 2.")
        exe = self._wsl_exe()
        if not exe:
            return self._install_wsl_features_without_cli()

        listing = self._wsl_listing(exe)
        distro_version = self._wsl_distro_version(listing.stdout) if listing.returncode == 0 else None
        if distro_version is None:
            self.log("Ubuntu 24.04/WSL не обнаружена. Устанавливаю WSL 2 и Ubuntu 24.04; Windows может запросить UAC и перезагрузку.")
            install_args = ["--install", "--no-launch", "--distribution", "Ubuntu-24.04"]
            # Register Ubuntu in the signed-in Windows user's WSL profile.
            # Elevating this command could install the distro into a different
            # administrator account on managed PCs.
            install = self._run_hidden([exe, *install_args], timeout=3600)
            if self._windows_restart_required(install):
                return False, "Установщик WSL запросил перезагрузку Windows. Перезагрузите компьютер, затем снова нажмите «Подготовить среду» или «Собрать» для продолжения."
            if install.returncode != 0:
                details = (install.stderr or install.stdout or "").casefold()
                needs_elevation = any(word in details for word in (
                    "requires elevation", "run an elevated", "run as administrator",
                    "administrator privileges", "administrative privileges", "elevation",
                    "access is denied", "access denied", "accessdenied", "e_accessdenied",
                    "optional component is not enabled", "optional component is required",
                    "optional_component", "wsl_optional_component", "feature is not enabled",
                    "virtual machine platform", "доступ запрещ", "требуются права администратора",
                    "запустите от имени администратора", "необходимо включить компонент",
                ))
                if needs_elevation:
                    self.log("Установщик требует прав администратора. Повторяю установку через UAC с проверкой, что WSL останется в профиле текущего Windows-пользователя.")
                    elevated = self._run_wsl_admin_same_user(
                        exe, install_args, timeout=3600,
                        label="установки WSL и Ubuntu 24.04 для текущего пользователя",
                    )
                    if self._windows_restart_required(elevated):
                        return False, "Установщик WSL запросил перезагрузку Windows. Перезагрузите компьютер, затем снова нажмите «Подготовить среду» или «Собрать» для продолжения."
                    if elevated.returncode == 0:
                        install = elevated
                    elif elevated.returncode == 77:
                        needs_components = any(word in details for word in (
                            "optional component", "optional_component", "wsl_optional_component",
                            "feature is not enabled", "virtual machine platform", "необходимо включить компонент"
                        ))
                        if needs_components:
                            enabled = self._enable_wsl_windows_features()
                            if enabled.returncode == 0:
                                return False, "Компоненты WSL и Virtual Machine Platform включены. Перезагрузите Windows, затем повторите подготовку для установки Ubuntu в текущую учётную запись."
                        return False, ("UAC использовал другую Windows-учётную запись. WSL-дистрибутивы устанавливаются отдельно для каждого пользователя, "
                                       "поэтому Ubuntu не устанавливалась в чужой профиль. Запустите Builder из учётной записи Windows, в которой будет выполняться сборка, "
                                       "и подтвердите UAC для этой же учётной записи.")
                    elif elevated.returncode == 1223:
                        return False, "Запрос UAC отменён. Подтвердите права администратора, чтобы установить системные компоненты WSL."
                    else:
                        details = (elevated.stderr or elevated.stdout or "").casefold()
                        if any(word in details for word in (
                            "optional component", "optional_component", "wsl_optional_component",
                            "feature is not enabled", "virtual machine platform", "необходимо включить компонент"
                        )):
                            enabled = self._enable_wsl_windows_features()
                            if enabled.returncode == 0:
                                return False, "Компоненты WSL и Virtual Machine Platform включены. Перезагрузите Windows, затем повторите подготовку."
                        install = elevated
                elif not self._windows_reboot_pending():
                    self.log("Обычная установка не завершилась; пробую загрузить дистрибутив через web-download.")
                    install = self._run_hidden(
                        [exe, "--install", "--web-download", "--no-launch", "--distribution", "Ubuntu-24.04"],
                        timeout=3600)
            if install.returncode != 0:
                if self._windows_reboot_pending():
                    return False, "Компоненты Windows включены не полностью. Перезагрузите компьютер и снова нажмите «Подготовить среду»."
                details = (install.stderr or install.stdout or "Установка WSL не вернула подробности.").strip()
                return False, ("Не удалось установить WSL/Ubuntu. Проверьте подтверждение UAC, подключение к интернету "
                               "и включённую аппаратную виртуализацию. Подробности: " + details[-1200:])
            if self._windows_reboot_pending() or self._windows_restart_required(install):
                return False, "Компоненты WSL 2 и Virtual Machine Platform включены. Перезагрузите Windows, затем снова нажмите «Подготовить среду» или «Собрать» для продолжения."
            listing = self._wsl_listing(exe)
            distro_version = self._wsl_distro_version(listing.stdout) if listing.returncode == 0 else None
            if distro_version is None:
                return False, "Установка завершилась, но Ubuntu-24.04 пока не появилась в списке WSL. Если команда сообщила о перезагрузке, перезагрузите Windows и повторите подготовку."

        self.log("WSL и Ubuntu 24.04 найдены. Проверяю версию WSL и режим версии 2.")
        version_probe = self._run_hidden([exe, "--version"], timeout=30)
        if version_probe.returncode != 0:
            self.log("Обновляю встроенную версию WSL, так как `wsl --version` недоступна.")
            update = self._run_hidden([exe, "--update"], timeout=1800)
            if update.returncode != 0:
                update = self._run_wsl_admin(exe, ["--update"], timeout=1800, label="обновления WSL")
            if update.returncode == 0:
                for line in update.stdout.splitlines():
                    if line.strip():
                        self.log("[WSL] " + line.strip())
            else:
                self.log("[WSL] Не удалось обновить WSL сейчас; проверяю фактический запуск дистрибутива.")
        else:
            first_line = next((line.strip() for line in version_probe.stdout.splitlines() if line.strip()), "")
            self.log("[WSL] " + (first_line or "Актуальный пакет WSL доступен."))

        default_version = self._run_hidden([exe, "--set-default-version", "2"], timeout=180)
        if default_version.returncode != 0:
            self.log("[WSL] Настройка версии по умолчанию вернула ошибку; сверяю версию Ubuntu напрямую.")

        listing = self._wsl_listing(exe)
        distro_version = self._wsl_distro_version(listing.stdout) if listing.returncode == 0 else None
        if distro_version == "1":
            self.log("Преобразую Ubuntu-24.04 из WSL 1 в WSL 2.")
            conversion = self._run_hidden([exe, "--set-version", "Ubuntu-24.04", "2"], timeout=3600)
            if conversion.returncode != 0:
                details = (conversion.stderr or conversion.stdout or "").strip()
                enabled = self._enable_wsl_windows_features("проверки компонентов Windows для WSL 2")
                if enabled.returncode == 0:
                    return False, "Не удалось преобразовать Ubuntu-24.04 в WSL 2. Компоненты WSL и Virtual Machine Platform включены или уже активны; перезагрузите Windows. Если проблема сохранится, включите аппаратную виртуализацию в BIOS/UEFI. " + details[-700:]
                return False, "Не удалось преобразовать Ubuntu-24.04 в WSL 2. Проверьте Virtual Machine Platform, виртуализацию в BIOS/UEFI и запрос UAC. " + details[-700:]
            listing = self._wsl_listing(exe)
            distro_version = self._wsl_distro_version(listing.stdout) if listing.returncode == 0 else None
        if distro_version != "2":
            return False, "Ubuntu-24.04 не запущена в WSL 2. Убедитесь, что включена Virtual Machine Platform, перезагрузите Windows и повторите подготовку."
        if self._windows_reboot_pending():
            return False, "Windows сообщает о незавершённой перезагрузке. Перезагрузите компьютер, затем повторите подготовку."

        self.log("Этап 2/6: запуск Ubuntu и создание непривилегированного пользователя сборки.")
        try:
            bootstrap = self._run_hidden(
                [exe, "-d", "Ubuntu-24.04", "-u", "root", "--", "/bin/bash", "-lc", "id -u"],
                timeout=900,
            )
        except Exception as exc:
            return False, f"Не удалось запустить Ubuntu 24.04 в WSL: {exc}"
        if bootstrap.returncode != 0:
            return False, ("Ubuntu установлена, но первый запуск не завершился. Откройте Ubuntu 24.04 из меню Пуск, "
                           "завершите первоначальную настройку и повторите подготовку.")

        self.log("Этап 3/6: проверка полного набора Linux-зависимостей и пользователя сборки.")
        packages = " ".join(shlex.quote(item) for item in self.REQUIRED_LINUX_PACKAGES)
        tools = " ".join(shlex.quote(item) for item in self.REQUIRED_TOOLS)
        bootstrap_cmd = r"""set -Eeuo pipefail
export LANG=C.UTF-8 LC_ALL=C.UTF-8
test "$(. /etc/os-release; printf '%s' "$VERSION_ID")" = "24.04" || { echo "WRONG_UBUNTU_VERSION"; exit 31; }
if ! id -u __BUILDER__ >/dev/null 2>&1; then useradd --create-home --shell /bin/bash __BUILDER__; fi
install -d -o __BUILDER__ -g __BUILDER__ __WORK__
chown __BUILDER__:__BUILDER__ __BUILDER_HOME__
chmod 0755 __BUILDER_HOME__
conf=/etc/wsl.conf
touch "$conf"
tmp_conf=$(mktemp)
awk -v builder='__BUILDER__' '
BEGIN { section=""; have_user=0; have_default=0 }
/^\[[^]]+\]$/ {
    if (section == "user" && !have_default) print "default=" builder
    section=tolower($0); gsub(/[\[\]]/, "", section)
    if (section == "user") have_user=1
    print; next
}
section == "user" && $0 ~ /^default[[:space:]]*=/ { print "default=" builder; have_default=1; next }
{ print }
END {
    if (section == "user" && !have_default) print "default=" builder
    if (!have_user) print "\n[user]\ndefault=" builder
}' "$conf" > "$tmp_conf"
cat "$tmp_conf" > "$conf"; rm -f "$tmp_conf"; chmod 0644 "$conf"
free_kib=$(df -Pk /home | awk 'NR == 2 {print $4}')
if [ -z "$free_kib" ] || [ "$free_kib" -lt 26214400 ]; then echo "INSUFFICIENT_WSL_DISK_KIB=$free_kib"; exit 0; fi
missing_tools=""
for tool in __TOOLS__; do command -v "$tool" >/dev/null 2>&1 || missing_tools="$missing_tools $tool"; done
missing_packages=""
for package in __PACKAGES__; do
    status=$(dpkg-query -W -f='${db:Status-Status}' "$package" 2>/dev/null || true)
    [ "$status" = installed ] || missing_packages="$missing_packages $package"
done
printf 'MISSING_TOOLS=%s\n' "$missing_tools"
printf 'MISSING_PACKAGES=%s\n' "$missing_packages"
if [ -z "$missing_tools" ] && [ -z "$missing_packages" ]; then echo OPENWRT_LINUX_ENV_ALREADY_READY; fi
"""
        replacements = {
            "__BUILDER__": self.BUILDER_USER,
            "__BUILDER_HOME__": shlex.quote(self.BUILDER_HOME),
            "__WORK__": shlex.quote(self.WORK_DIR),
            "__TOOLS__": tools,
            "__PACKAGES__": packages,
        }
        for marker, value in replacements.items():
            bootstrap_cmd = bootstrap_cmd.replace(marker, value)
        code, precheck = self._stream_wsl_command(exe, "Ubuntu-24.04", bootstrap_cmd,
                                                  timeout=180, label="environment-precheck")
        if code != 0:
            return False, "Не удалось проверить Ubuntu 24.04. Последние сообщения: " + (" | ".join(precheck[-8:]) or "нет вывода")
        insufficient = next((line for line in precheck if line.startswith("INSUFFICIENT_WSL_DISK_KIB=")), None)
        if insufficient:
            free_kib = insufficient.split("=", 1)[1]
            free_gib = int(free_kib or 0) / 1024 / 1024
            return False, f"В файловой системе Ubuntu свободно {free_gib:.1f} GiB. Освободите минимум 25 GiB для сборки."
        already_ready = any(line.strip() == "OPENWRT_LINUX_ENV_ALREADY_READY" for line in precheck)
        if already_ready:
            self.log("Пользователь сборки, рабочий каталог, пакеты и инструменты уже готовы.")
        else:
            self.log("Этап 4/6: исправление APT/DPKG и установка недостающих компонентов Ubuntu.")
            repair_cmd = """set -u
export DEBIAN_FRONTEND=noninteractive LANG=C.UTF-8 LC_ALL=C.UTF-8
(dpkg --configure -a) || { echo 'REPAIR: dpkg configure failed; trying dependency repair.'; apt-get -f install -y; dpkg --configure -a; }
apt-get -f install -y
"""
            repair_code, repair_output = self._stream_wsl_command(exe, "Ubuntu-24.04", repair_cmd,
                                                                   timeout=3600, label="apt-repair")
            if repair_code != 0:
                self.log("APT/DPKG восстановление сообщило ошибку; продолжаю с повторной проверкой зависимостей.")
            update_cmd = """set -Eeuo pipefail
export DEBIAN_FRONTEND=noninteractive LANG=C.UTF-8 LC_ALL=C.UTF-8
last_rc=1
for attempt in 1 2 3; do
    echo "APT_UPDATE_ATTEMPT=$attempt"
    if apt-get -o Acquire::Retries=3 -o DPkg::Lock::Timeout=120 update; then
        echo APT_UPDATE_STATUS=OK
        exit 0
    else
        last_rc=$?
    fi
    sleep 2
done
echo APT_UPDATE_STATUS=FAILED
echo "APT_UPDATE_EXIT_CODE=$last_rc"
exit "$last_rc"
"""
            update_code, update_output = self._stream_wsl_command(exe, "Ubuntu-24.04", update_cmd,
                                                                   timeout=1800, label="apt-update")
            if update_code != 0:
                details = " | ".join(update_output[-12:]) or "APT не вернул диагностических сообщений."
                return False, f"Не удалось обновить индексы APT (код {update_code}). Проверьте интернет и часы Windows. Подробности: {details}"
            install_cmd = r"""set -Eeuo pipefail
export DEBIAN_FRONTEND=noninteractive LANG=C.UTF-8 LC_ALL=C.UTF-8
packages=(__PACKAGES__)
if ! apt-get -o Acquire::Retries=3 -o DPkg::Lock::Timeout=120 install -y --no-install-recommends "${packages[@]}"; then
    echo 'REPAIR: retry package installation after dpkg and dependency repair.'
    dpkg --configure -a || true
    apt-get -f install -y
    apt-get -o Acquire::Retries=3 -o DPkg::Lock::Timeout=120 install -y --fix-missing --no-install-recommends "${packages[@]}"
fi
echo OPENWRT_PACKAGES_INSTALLED
""".replace("__PACKAGES__", packages)
            code, output = self._stream_wsl_command(exe, "Ubuntu-24.04", install_cmd,
                                                    timeout=7200, label="dependency-install")
            if code != 0:
                return False, "Не удалось установить зависимости Ubuntu. Последние сообщения: " + (" | ".join(output[-10:]) or "нет вывода")

        self.log("Этап 5/6: независимая проверка WSL-пользователя, инструментов, архитектуры, диска и case-sensitive рабочего каталога.")
        verify_cmd = r"""set -Eeuo pipefail
missing=""
for tool in __TOOLS__; do command -v "$tool" >/dev/null 2>&1 || missing="$missing $tool"; done
for package in __PACKAGES__; do
    status=$(dpkg-query -W -f='${db:Status-Status}' "$package" 2>/dev/null || true)
    [ "$status" = installed ] || missing="$missing package:$package"
done
if [ -n "$missing" ]; then echo "FINAL_MISSING=$missing"; exit 22; fi
id -u __BUILDER__ >/dev/null
test "$(id -u __BUILDER__)" != 0
test -d __WORK__
su -s /bin/bash __BUILDER__ -c 'test -w __WORK__'
arch=$(uname -m)
if [ "$arch" != x86_64 ]; then echo "UNSUPPORTED_WSL_ARCH=$arch"; exit 23; fi
case_dir=$(mktemp -d __WORK__/.case-check.XXXXXX)
touch "$case_dir/CaseTest"
if [ -e "$case_dir/casetest" ]; then rm -rf "$case_dir"; echo CASE_SENSITIVE_FS=NO; exit 24; fi
rm -rf "$case_dir"
free_kib=$(df -Pk /home | awk 'NR == 2 {print $4}')
if [ -z "$free_kib" ] || [ "$free_kib" -lt 26214400 ]; then echo "INSUFFICIENT_WSL_DISK_KIB=$free_kib"; exit 25; fi
printf 'WSL_ARCH=%s\n' "$arch"
printf 'WSL_DISTRIBUTION=Ubuntu-24.04\n'
printf 'WSL_USER=__BUILDER__\n'
printf 'WORKDIR=__WORK__\n'
printf 'FREE_SPACE_KIB=%s\n' "$free_kib"
for tool in __TOOLS__; do printf 'TOOL_%s=%s\n' "$tool" "$(command -v "$tool")"; done
echo OPENWRT_BUILDER_ENV_READY
"""
        verify_replacements = {
            "__BUILDER__": self.BUILDER_USER,
            "__WORK__": self.WORK_DIR,
            "__TOOLS__": tools,
            "__PACKAGES__": packages,
        }
        for marker, value in verify_replacements.items():
            verify_cmd = verify_cmd.replace(marker, value)
        code, output = self._stream_wsl_command(exe, "Ubuntu-24.04", verify_cmd,
                                                timeout=180, label="environment-verify")
        if code != 0:
            details = " | ".join(output[-10:]) or "нет вывода"
            return False, "Установка завершилась, но итоговая проверка не пройдена. Последние сообщения: " + details
        self.log("Этап 6/6: готовность подтверждена. Сборка будет идти от openwrt-builder без прав root.")
        return True, "Среда готова: Windows совместима, WSL 2/Ubuntu 24.04 доступны, Windows-компоненты активны, Linux-зависимости установлены, пользователь сборки и case-sensitive рабочий каталог проверены."
