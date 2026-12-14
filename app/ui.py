
from pathlib import Path
import json
import os
import re
from tempfile import NamedTemporaryFile

from PySide6.QtCore import Qt, QThread, Signal
from PySide6.QtWidgets import (
    QApplication, QComboBox, QFileDialog, QFormLayout, QFrame, QHBoxLayout,
    QLabel, QLineEdit, QListWidget, QListWidgetItem, QMainWindow, QMessageBox,
    QPlainTextEdit, QProgressBar, QPushButton, QScrollArea, QSizePolicy,
    QStatusBar, QTabWidget, QVBoxLayout, QWidget,
)

from bpi_delivery import local_operator, verify_operator
from engine import BuildEngine
from nx_console_command import show_router_console_command
from netis_wifi import read_wifi_psk

STYLE = """
QWidget {
    background: #f4f6f8;
    color: #202a35;
    font-family: "Segoe UI";
    font-size: 10pt;
}
QLabel { background: transparent; }
QFrame#Header { background: #212d3a; }
QLabel#Brand {
    color: #f9fafb;
    font-size: 13pt;
    font-weight: 600;
}
QTabWidget::pane { border: 0; border-top: 1px solid #d5dde4; }
QTabWidget::tab-bar { left: 14px; }
QTabBar::tab {
    background: #f4f6f8;
    color: #4e5d6b;
    padding: 8px 14px;
    border-bottom: 2px solid transparent;
}
QTabBar::tab:hover { background: #e8edf2; color: #202a35; }
QTabBar::tab:selected { color: #21578a; border-bottom: 2px solid #285f91; }
QLabel#PageTitle {
    font-size: 15pt;
    font-weight: 600;
}
QLabel#SectionTitle { font-weight: 600; }
QLabel#Muted, QLabel#MutedSmall { color: #53616e; }
QLabel#MutedSmall { font-size: 9pt; }
QFrame#Card {
    background: #ffffff;
    border: 1px solid #d5dde4;
    border-radius: 6px;
}
QLineEdit, QPlainTextEdit, QListWidget, QComboBox {
    background: #ffffff;
    color: #202a35;
    border: 1px solid #c8d2dc;
    border-radius: 4px;
    padding: 5px 7px;
    selection-background-color: #d8e8f6;
    selection-color: #194776;
}
QLineEdit:focus, QPlainTextEdit:focus, QListWidget:focus, QComboBox:focus {
    border: 1px solid #3574ae;
}
QComboBox::drop-down {
    subcontrol-origin: padding;
    subcontrol-position: top right;
    width: 22px;
    border: none;
}
QPushButton {
    background: #edf1f5;
    color: #273748;
    border: 1px solid #cdd7e0;
    border-radius: 4px;
    padding: 5px 10px;
    font-weight: 600;
}
QPushButton:hover { background: #e3eaf1; }
QPushButton:focus { border-color: #3574ae; }
QPushButton#Primary {
    background: #285f91;
    color: #ffffff;
    border: 1px solid #285f91;
}
QPushButton#Primary:hover { background: #224f77; border-color: #224f77; }
QPushButton:disabled, QPushButton#Primary:disabled {
    background: #e9edf1;
    color: #72808d;
    border-color: #dbe2e8;
}
QProgressBar {
    border: 0;
    background: #e4ebf1;
    border-radius: 4px;
    text-align: center;
    color: #203749;
}
QProgressBar::chunk { background: #a4c5e0; border-radius: 4px; }
QListWidget::item { padding: 3px 5px; }
QListWidget::item:selected { background: #d8e8f6; color: #194776; }
QListWidget::item:disabled { color: #697684; }
QPlainTextEdit { font-family: Consolas; font-size: 9pt; }
QStatusBar { background: #ffffff; color: #4e5d6b; border-top: 1px solid #d5dde4; }
"""

PACKAGE_SELECTOR = re.compile(r"-?[A-Za-z0-9][A-Za-z0-9+_.-]*")
CORE_PACKAGES = ("base-files", "kernel", "libc")
PODKOP_ENGINES = ("podkop-engine", "podkop-engine-full")


class BuildThread(QThread):
    log_line = Signal(str)
    progress = Signal(int)
    finished_result = Signal(bool, str, str)

    def __init__(self, root, version, build_mode="imagebuilder", device_id="netis-nx31", discovery_profile=None,
                 *, wifi_psk=None, package_format="both", operator_bundle=None):
        super().__init__()
        self.root = root
        self.version = version
        self.build_mode = build_mode
        self.device_id = device_id
        self.discovery_profile = discovery_profile
        self.wifi_psk = wifi_psk
        self.package_format = package_format
        self.operator_bundle = operator_bundle

    def run(self):
        result_directory = ""
        try:
            engine = BuildEngine(self.root, self.log_line.emit, self.progress.emit, wifi_psk=self.wifi_psk)
            if self.build_mode == "nx-connect":
                ok, message = engine.build_filogic_packages(self.package_format, self.discovery_profile)
            elif self.build_mode in ("nx-source", "nx-discovery-source"):
                options = {"operator_bundle": self.operator_bundle} if self.operator_bundle is not None else {}
                ok, message = engine.build_nx_controller(self.device_id, discovery_profile=self.discovery_profile, **options)
            elif self.device_id == "bpi-r4-pro-8x":
                ok, message = engine.build_from_source_bpi_r4_pro_8x()
            else:
                engine.set_version(self.version)
                if self.build_mode == "source":
                    ok, message = engine.build_from_source_nx31()
                else:
                    ok, message = engine.build_nx31()
            if ok and engine.result_directory is not None:
                result_directory = str(engine.result_directory)
        except (OSError, ValueError) as exc:
            self.log_line.emit(f"Ошибка сборки: {exc}")
            ok, message = False, str(exc)
        except Exception as exc:
            self.log_line.emit(f"Критическая ошибка сборки: {type(exc).__name__}: {exc}")
            ok, message = False, "Внутренняя ошибка приложения. Подробности записаны в журнал."
        self.finished_result.emit(ok, message, result_directory)

class SetupThread(QThread):
    log_line = Signal(str)
    finished_result = Signal(bool, str)

    def __init__(self, root):
        super().__init__()
        self.root = root

    def run(self):
        try:
            engine = BuildEngine(self.root, self.log_line.emit, lambda value: None)
            ok, message = engine.prepare_wsl()
        except Exception as exc:
            self.log_line.emit(f"Критическая ошибка подготовки среды: {type(exc).__name__}: {exc}")
            ok, message = False, "Не удалось подготовить среду. Подробности находятся в журнале."
        self.finished_result.emit(ok, message)


class MainWindow(QMainWindow):
    def __init__(self, root):
        super().__init__()
        self.root = root
        catalog_path = root / "catalog" / "devices.json"
        devices = json.loads(catalog_path.read_text(encoding="utf-8"))["devices"]
        self.devices = {device["engine"]: device for device in devices}
        self.device = self.devices["netis-nx31"]
        self.latest_output = None
        self.job = None
        self.setWindowTitle("OpenWrt Builder")
        available = self.screen().availableGeometry()
        self.setMinimumSize(min(560, available.width()), min(430, available.height()))
        self.resize(min(740, available.width()), min(586, available.height()))
        self.setStyleSheet(STYLE)
        self._build_ui()
        engine = BuildEngine(self.root, self._append_log, self.progress.setValue)
        try:
            current_version = engine.selected_version()
            if self.version_combo.findText(current_version) < 0:
                self.version_combo.addItem(current_version)
            self.version_combo.setCurrentText(current_version)
        except (OSError, ValueError) as exc:
            self._append_log(f"Не удалось прочитать выбранную версию OpenWrt: {exc}")
        self._select_device()
        self._check_environment()

    def _build_ui(self):
        central = QWidget()
        self.setCentralWidget(central)
        outer = QVBoxLayout(central)
        outer.setContentsMargins(0, 0, 0, 0)
        outer.setSpacing(0)

        header = QFrame()
        header.setObjectName("Header")
        header_layout = QHBoxLayout(header)
        header_layout.setContentsMargins(20, 9, 20, 9)
        brand = QLabel("OpenWrt Builder")
        brand.setObjectName("Brand")
        self.device_combo = QComboBox()
        self.device_combo.setAccessibleName("Устройство")
        self.device_combo.setToolTip("Выбрать устройство для сборки")
        for device_id, device in self.devices.items():
            self.device_combo.addItem(f'{device["vendor"]} {device["model"]}', device_id)
        self.device_combo.setCurrentIndex(self.device_combo.findData(self.device["engine"]))
        self.device_combo.currentIndexChanged.connect(self._select_device)
        header_layout.addWidget(brand, 1)
        header_layout.addWidget(self.device_combo)
        outer.addWidget(header)

        self.pages = QTabWidget()
        outer.addWidget(self.pages, 1)
        self.page_map = {
            "Сборка": self._build_page(),
            "Пакеты": self._packages_page(),
            "Среда": self._environment_page(),
            "Журнал": self._log_page(),
        }
        for name, page in self.page_map.items():
            self.pages.addTab(page, name)
        self.status = QStatusBar()
        self.status.setSizeGripEnabled(False)
        self.setStatusBar(self.status)
        self.status.showMessage("Готово")

    def _select_device(self, *_):
        device_id = self.device_combo.currentData()
        previous_mode = self.build_method.currentData() if device_id == self.device["engine"] else None
        self.device = self.devices[device_id]
        is_netis = device_id == "netis-nx31"
        self.kit = self.root / "engine" / f'{self.device["engine"]}-buildkit'
        self.backup_store = self.kit / "backup" / "backup-OpenWrt.tar.gz"
        self.package_path = self.kit / "packages.txt"
        fixed_version = self.device.get("fixed_version")
        has_backup = self.device.get("supports_backup", True)
        signals_blocked = self.build_method.blockSignals(True)
        try:
            self.build_method.clear()
            if is_netis:
                self.build_method.addItem("NX Controller · с обнаружением Netis", "nx-discovery-source")
                self.build_method.addItem("NX Connect · пакеты для OpenWrt Filogic", "nx-connect")
            if not fixed_version:
                self.build_method.addItem("ImageBuilder", "imagebuilder")
            self.build_method.addItem("Из исходников", "source")
            self.build_method.addItem("NX Controller · из исходников", "nx-source")
            previous_index = self.build_method.findData(previous_mode)
            default_mode = "nx-discovery-source" if is_netis else "nx-source"
            self.build_method.setCurrentIndex(
                previous_index if previous_index >= 0 else self.build_method.findData(default_mode)
            )
        finally:
            self.build_method.blockSignals(signals_blocked)
        self.build_form.setRowVisible(self.backup_row, has_backup)
        self.backup_hint.setVisible(has_backup)
        self.package_hint.setText(
            "Версии Podkop и AmneziaWG проверяются перед сборкой."
            if fixed_version else
            "Версии пакетов проверяются перед каждой сборкой."
        )
        self.build_state.hide()
        self.progress.setValue(0)
        self.package_status.clear()
        self.package_input.clear()
        self.package_search.clear()
        self._build_method_changed()
        self._update_backup_field()
        self._refresh_package_list()

    def _latest_result_directory(self):
        engine = BuildEngine(self.root, self._append_log, lambda _: None)
        if self.build_method.currentData() == "nx-connect":
            return engine.latest_filogic_directory(self.package_format.currentData(), Path(self.connect_profile.text()))
        if self.device["engine"] == "netis-nx31":
            return engine.latest_result_directory()
        if self.device["engine"] == "bpi-r4-pro-8x" and self.build_method.currentData() == "nx-source" and self.operator_path.text():
            return engine.latest_result_directory(self.device["engine"], operator_bundle=Path(self.operator_path.text()))
        return engine.latest_result_directory(device_id=self.device["engine"])

    @staticmethod
    def _text(text="", style="Muted"):
        label = QLabel(text)
        label.setObjectName(style)
        label.setTextFormat(Qt.PlainText)
        label.setWordWrap(True)
        label.setSizePolicy(QSizePolicy.Ignored, QSizePolicy.Preferred)
        return label

    def _page_shell(self, title):
        widget = QWidget()
        layout = QVBoxLayout(widget)
        layout.setContentsMargins(18, 12, 18, 12)
        layout.setSpacing(8)
        layout.addWidget(self._text(title, "PageTitle"))
        return widget, layout

    @staticmethod
    def _scroll(content):
        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        scroll.setFrameShape(QFrame.NoFrame)
        scroll.setWidget(content)
        return scroll

    def _card(self, parent_layout, title=None, stretch=0):
        card = QFrame()
        card.setObjectName("Card")
        layout = QVBoxLayout(card)
        layout.setContentsMargins(12, 10, 12, 10)
        layout.setSpacing(7)
        if title:
            layout.addWidget(self._text(title, "SectionTitle"))
        parent_layout.addWidget(card, stretch)
        return layout

    def _environment_page(self):
        page, layout = self._page_shell("Среда сборки")
        checks = self._card(layout)
        checks.addWidget(self._text(
            "Перед сборкой проверяются компоненты Windows, WSL 2 и зависимости Ubuntu."
        ))
        self.env_label = self._text("Проверка WSL…")
        checks.addWidget(self.env_label)
        actions = QHBoxLayout()
        self.setup_btn = QPushButton("Подготовить среду")
        self.setup_btn.setObjectName("Primary")
        self.setup_btn.clicked.connect(self._setup_environment)
        actions.addWidget(self.setup_btn)
        self.diagnose_btn = QPushButton("Диагностика")
        self.diagnose_btn.clicked.connect(self._diagnose_environment)
        actions.addWidget(self.diagnose_btn)
        actions.addStretch()
        checks.addLayout(actions)
        self.setup_progress = QProgressBar()
        self.setup_progress.setValue(0)
        self.setup_progress.setFormat("Ожидание")
        checks.addWidget(self.setup_progress)
        self.setup_status = self._text()
        self.setup_status.hide()
        checks.addWidget(self.setup_status)

        report = self._card(layout, stretch=1)
        report_actions = QHBoxLayout()
        report_actions.addWidget(self._text("Отчёт о подготовке", "SectionTitle"), 1)
        copy_setup_report = QPushButton("Копировать отчёт")
        copy_setup_report.clicked.connect(self._copy_setup_report)
        report_actions.addWidget(copy_setup_report)
        report.addLayout(report_actions)
        self.setup_report = QPlainTextEdit()
        self.setup_report.setReadOnly(True)
        self.setup_report.setPlaceholderText("Здесь появятся результаты проверки и подготовки.")
        self.setup_report.setMinimumHeight(105)
        self.setup_report.setLineWrapMode(QPlainTextEdit.WidgetWidth)
        report.addWidget(self.setup_report, 1)
        return self._scroll(page)

    def _packages_page(self):
        page, layout = self._page_shell("Состав прошивки")
        editor = self._card(layout, stretch=1)
        self.package_hint = self._text()
        editor.addWidget(self.package_hint)

        self.package_search = QLineEdit()
        self.package_search.setPlaceholderText("Найти пакет в списке")
        self.package_search.setClearButtonEnabled(True)
        self.package_search.textChanged.connect(self._filter_packages)
        editor.addWidget(self.package_search)
        self.packages = QListWidget()
        self.packages.setUniformItemSizes(True)
        self.packages.itemSelectionChanged.connect(self._update_package_buttons)
        editor.addWidget(self.packages, 1)

        self.package_input = QLineEdit()
        self.package_input.setMinimumWidth(0)
        self.package_input.setPlaceholderText("Имя пакета или -имя для исключения")
        self.package_input.returnPressed.connect(self._add_package)
        self.package_input.textChanged.connect(self._update_package_buttons)
        self.add_package = QPushButton("Добавить")
        self.add_package.clicked.connect(self._add_package)
        row = QHBoxLayout()
        row.addWidget(self.package_input, 1)
        row.addWidget(self.add_package)
        editor.addLayout(row)

        self.exclude_package = QPushButton("Исключить")
        self.exclude_package.clicked.connect(self._exclude_package)
        self.reset_packages = QPushButton("Вернуть исходный состав")
        self.reset_packages.clicked.connect(self._reset_packages)
        actions = QHBoxLayout()
        actions.addWidget(self.exclude_package)
        actions.addStretch()
        actions.addWidget(self.reset_packages)
        editor.addLayout(actions)
        self.package_status = self._text(style="MutedSmall")
        editor.addWidget(self.package_status)
        return page

    def _build_page(self):
        page, layout = self._page_shell("Сборка прошивки")
        settings = self._card(layout)
        form = QFormLayout()
        form.setFieldGrowthPolicy(QFormLayout.AllNonFixedFieldsGrow)
        form.setHorizontalSpacing(12)
        form.setVerticalSpacing(6)

        self.build_method = QComboBox()
        form.addRow("Режим", self.build_method)

        self.package_format = QComboBox()
        self.package_format.addItem("IPK и APK", "both")
        self.package_format.addItem("IPK · OpenWrt 24.10.x", "ipk")
        self.package_format.addItem("APK · OpenWrt 25.12.x", "apk")
        form.addRow("Формат", self.package_format)
        self.package_format.currentIndexChanged.connect(self._build_method_changed)

        self.connect_profile = QLineEdit()
        self.connect_profile.setReadOnly(True)
        self.connect_profile.setPlaceholderText("Выберите открытый профиль обнаружения BPI")
        default_profile = self.root / "catalog" / "bpi-public-discovery.json"
        if default_profile.is_file():
            self.connect_profile.setText(str(default_profile))
        self.profile_browse = QPushButton("Выбрать…")
        self.profile_browse.clicked.connect(self._choose_connect_profile)
        self.profile_row = QHBoxLayout()
        self.profile_row.addWidget(self.connect_profile, 1)
        self.profile_row.addWidget(self.profile_browse)
        form.addRow("Профиль BPI", self.profile_row)

        self.operator_path = QLineEdit()
        self.operator_path.setReadOnly(True)
        self.operator_path.setPlaceholderText("Выберите папку с router-command.txt и installation")
        selected = local_operator()
        if selected:
            self.operator_path.setText(str(selected))
        self.operator_browse = QPushButton("Выбрать…")
        self.operator_browse.clicked.connect(self._choose_operator_bundle)
        self.copy_operator = QPushButton("Скопировать команду")
        self.copy_operator.clicked.connect(self._copy_operator_command)
        self.copy_operator.setEnabled(bool(selected))
        self.clear_operator = QPushButton("Убрать")
        self.clear_operator.setEnabled(bool(selected))
        self.clear_operator.clicked.connect(self._clear_operator_bundle)
        self.operator_row = QHBoxLayout()
        self.operator_row.addWidget(self.operator_path, 1)
        self.operator_row.addWidget(self.operator_browse)
        self.operator_row.addWidget(self.copy_operator)
        self.operator_row.addWidget(self.clear_operator)
        form.addRow("Выдача NX Connect", self.operator_row)

        version_row = QHBoxLayout()
        version_row.setSpacing(6)
        self.version_combo = QComboBox()
        self.version_combo.addItem("25.12.6")
        self.refresh_versions_btn = QPushButton("Обновить")
        self.refresh_versions_btn.setToolTip("Загрузить список стабильных выпусков OpenWrt")
        self.refresh_versions_btn.clicked.connect(self._refresh_versions)
        version_row.addWidget(self.version_combo, 1)
        version_row.addWidget(self.refresh_versions_btn)
        self.fixed_version = self._text()
        version_row.addWidget(self.fixed_version, 1)
        form.addRow("OpenWrt", version_row)

        self.backup_path = QLineEdit()
        self.backup_path.setReadOnly(True)
        self.backup_path.setMinimumWidth(0)
        self.backup_path.setPlaceholderText("Не выбрана")
        self.backup_browse = QPushButton("Выбрать…")
        self.backup_browse.clicked.connect(self._choose_backup_archive)
        self.backup_clear = QPushButton("Убрать")
        self.backup_clear.clicked.connect(self._clear_backup_archive)
        self.backup_row = QHBoxLayout()
        self.backup_row.setSpacing(6)
        self.backup_row.addWidget(self.backup_path, 1)
        self.backup_row.addWidget(self.backup_browse)
        self.backup_row.addWidget(self.backup_clear)
        form.addRow("Резервная копия", self.backup_row)
        self.build_form = form
        settings.addLayout(form)
        self.backup_hint = self._text(
            "Архив настроек необязателен. IPv6 отключается на интерфейсах и мостах с архивом и без него.",
            "MutedSmall",
        )
        self.install_hint = self._text(style="MutedSmall")
        settings.addWidget(self.backup_hint)
        settings.addWidget(self.install_hint)

        self.build_method_hint = self._text(style="MutedSmall")
        settings.addWidget(self.build_method_hint)
        self.build_button = QPushButton("Собрать прошивку")
        self.build_button.setObjectName("Primary")
        self.build_button.clicked.connect(self._start_build)
        self.progress = QProgressBar()
        self.progress.setValue(0)
        progress_row = QHBoxLayout()
        progress_row.addWidget(self.build_button)
        progress_row.addWidget(self.progress, 1)
        settings.addLayout(progress_row)
        self.build_state = self._text()
        self.build_state.hide()
        settings.addWidget(self.build_state)
        self.build_method.currentIndexChanged.connect(self._build_method_changed)

        result = self._card(layout, "Результат")
        self.latest_output_label = self._text()
        self.latest_output_label.setTextInteractionFlags(Qt.TextSelectableByMouse)
        result.addWidget(self.latest_output_label)
        self.open_output = QPushButton("Открыть результат")
        self.open_output.clicked.connect(self._open_output)
        self.console_command = QPushButton("Команда для консоли роутера")
        self.console_command.hide()
        self.console_command.clicked.connect(self._show_console_command)
        open_all = QPushButton("Все сборки")
        open_all.clicked.connect(self._open_all_output)
        output_row = QHBoxLayout()
        output_row.addWidget(self.open_output)
        output_row.addWidget(self.console_command)
        output_row.addWidget(open_all)
        output_row.addStretch()
        result.addLayout(output_row)
        layout.addStretch()
        return self._scroll(page)

    def _log_page(self):
        page, layout = self._page_shell("Журнал")
        row = QHBoxLayout()
        copy = QPushButton("Копировать журнал")
        copy.setShortcut("Ctrl+Shift+C")
        copy.clicked.connect(self._copy_log)
        clear = QPushButton("Очистить журнал")
        row.addWidget(copy)
        row.addWidget(clear)
        row.addStretch()
        layout.addLayout(row)
        self.log_view = QPlainTextEdit()
        self.log_view.setReadOnly(True)
        self.log_view.setPlaceholderText("Здесь появятся сообщения подготовки среды и сборки.")
        layout.addWidget(self.log_view, 1)
        clear.clicked.connect(self.log_view.clear)
        return page

    def _copy_log(self):
        text = self.log_view.toPlainText() if hasattr(self, "log_view") else ""
        if not text.strip():
            self.status.showMessage("Журнал пуст — копировать нечего", 5000)
            return
        QApplication.clipboard().setText(text)
        self.status.showMessage(f"Журнал скопирован в буфер обмена ({len(text)} символов)", 5000)

    def _copy_setup_report(self):
        text = self.setup_report.toPlainText() if hasattr(self, "setup_report") else ""
        if not text.strip():
            self.status.showMessage("Отчёт подготовки пуст — копировать нечего", 5000)
            return
        QApplication.clipboard().setText(text)
        self.status.showMessage(f"Отчёт подготовки скопирован ({len(text)} символов)", 5000)

    def show_page(self, name):
        self.pages.setCurrentWidget(self.page_map[name])

    def _refresh_versions(self):
        if self.job is not None or self.device.get("fixed_version"):
            return
        self.refresh_versions_btn.setEnabled(False)
        self.refresh_versions_btn.setText("Проверка…")
        try:
            engine = BuildEngine(self.root, self._append_log, lambda _: None)
            versions = engine.available_stable_versions()
            if not versions:
                raise RuntimeError("В официальном каталоге не найдено подходящих Stable-релизов для mediatek/filogic.")
            current = self.version_combo.currentText().strip()
            self.version_combo.clear()
            self.version_combo.addItems(versions)
            if current in versions:
                self.version_combo.setCurrentText(current)
            self._append_log("Список Stable-релизов обновлён: " + ", ".join(versions))
        except Exception as exc:
            self._append_log(f"Не удалось обновить список Stable-релизов: {type(exc).__name__}: {exc}")
            QMessageBox.warning(self, "Список версий", f"Не удалось получить список версий с официального каталога OpenWrt.\n\n{exc}")
        finally:
            self.refresh_versions_btn.setEnabled(True)
            self.refresh_versions_btn.setText("Обновить")

    @staticmethod
    def _selector(line):
        return line.partition("#")[0].strip()

    def _refresh_package_list(self, selected=None):
        self.packages.clear()
        for name in CORE_PACKAGES:
            item = QListWidgetItem(f"{name}  ·  обязательный")
            item.setFlags(item.flags() & ~Qt.ItemIsSelectable)
            self.packages.addItem(item)
        try:
            rows = self.package_path.read_text(encoding="utf-8").splitlines()
        except (OSError, UnicodeError) as exc:
            self.package_status.setText(f"Не удалось прочитать список пакетов: {exc}")
            self._update_package_buttons()
            return
        selectors = [self._selector(line) for line in rows]
        for selector in sorted(set(selectors) - set(CORE_PACKAGES) - {""}, key=lambda s: (s.lstrip("-"), s)):
            excluded = selector.startswith("-")
            name = selector[1:] if excluded else selector
            item = QListWidgetItem(f"{name}  ·  исключён" if excluded else name)
            item.setData(Qt.UserRole, selector)
            self.packages.addItem(item)
            if selector == selected:
                self.packages.setCurrentItem(item)
        self._filter_packages(self.package_search.text())

    def _filter_packages(self, query):
        query = query.strip().casefold()
        for index in range(self.packages.count()):
            item = self.packages.item(index)
            hidden = query not in item.text().casefold()
            if hidden and item.isSelected():
                self.packages.setCurrentRow(-1)
            item.setHidden(hidden)
        self._update_package_buttons()

    def _update_package_buttons(self, *_):
        selected = self.packages.selectedItems()
        selector = selected[0].data(Qt.UserRole) if selected else None
        editable = self.job is None
        self.package_input.setEnabled(editable)
        self.add_package.setEnabled(editable and bool(self.package_input.text().strip()))
        self.exclude_package.setEnabled(editable and bool(selector))
        self.exclude_package.setText("Отменить исключение" if selector and selector.startswith("-") else "Исключить")
        self.reset_packages.setEnabled(editable)

    def _write_packages(self, content):
        temporary = None
        try:
            with NamedTemporaryFile(
                "w", encoding="utf-8", newline="\n", dir=self.package_path.parent, delete=False,
            ) as stream:
                temporary = Path(stream.name)
                stream.write(content)
            os.replace(temporary, self.package_path)
        except OSError as exc:
            self.package_status.setText(f"Не удалось сохранить список пакетов: {exc}")
            return False
        finally:
            if temporary is not None:
                try:
                    temporary.unlink(missing_ok=True)
                except OSError:
                    pass
        return True

    def _change_package(self, name, selector):
        try:
            lines = self.package_path.read_text(encoding="utf-8").splitlines()
        except (OSError, UnicodeError) as exc:
            self.package_status.setText(f"Не удалось прочитать список пакетов: {exc}")
            return False
        out = []
        replacement = selector
        for line in lines:
            current = self._selector(line)
            if selector in PODKOP_ENGINES and current in PODKOP_ENGINES and current != selector:
                _, marker, comment = line.partition("#")
                if marker:
                    out.append(marker + comment)
                continue
            if current.lstrip("-") != name:
                out.append(line)
                continue
            _, marker, comment = line.partition("#")
            suffix = marker + comment
            if replacement:
                out.append(f"{replacement} {suffix}" if suffix else replacement)
                replacement = None
            elif suffix:
                out.append(suffix)
        if replacement:
            out.append(replacement)
        content = "\n".join(out).rstrip()
        if self._write_packages(content + "\n" if content else ""):
            if selector and self.package_search.text().strip().casefold() not in name.casefold():
                self.package_search.clear()
            self._refresh_package_list(selector)
            return True
        return False

    def _add_package(self):
        if self.job is not None:
            return
        selector = self.package_input.text().strip()
        if not PACKAGE_SELECTOR.fullmatch(selector):
            self.package_status.setText("Введите имя пакета латиницей. Допустимы цифры и знаки + _ . -")
            return
        name = selector.lstrip("-")
        if name in CORE_PACKAGES:
            self.package_status.setText(f"{name} входит в обязательный состав OpenWrt.")
            return
        if self._change_package(name, selector):
            self.package_input.clear()
            action = "исключён" if selector.startswith("-") else "добавлен"
            self.package_status.setText(f"{name} {action}. Состав сохранён.")

    def _exclude_package(self):
        if self.job is not None:
            return
        selected = self.packages.selectedItems()
        selector = selected[0].data(Qt.UserRole) if selected else None
        if not selector:
            return
        name = selector.lstrip("-")
        exclusion = not selector.startswith("-") and PACKAGE_SELECTOR.fullmatch(selector)
        if self._change_package(name, f"-{name}" if exclusion else None):
            action = "исключён" if exclusion else "убран из списка исключений"
            self.package_status.setText(f"{name} {action}. Состав сохранён.")

    def _reset_packages(self):
        if self.job is not None:
            return
        original = self.package_path.with_name("packages-default.txt")
        try:
            content = original.read_text(encoding="utf-8")
        except (OSError, UnicodeError) as exc:
            self.package_status.setText(f"Не удалось прочитать исходный состав: {exc}")
            return
        if self._write_packages(content):
            self._refresh_package_list()
            self.package_status.setText("Исходный состав восстановлен.")

    def _check_environment(self):
        engine = BuildEngine(self.root, self._append_log, self.progress.setValue)
        ok, msg = engine.wsl_status()
        self.env_label.setText(("✓ " if ok else "⚠ ") + msg)
        self.env_label.setStyleSheet("color:#13845e" if ok else "color:#a36b12")
        self.status.showMessage(msg)

    def _set_job(self, job):
        self.job = job
        for control in (
            self.device_combo, self.build_button, self.build_method, self.version_combo, self.refresh_versions_btn,
            self.backup_browse, self.setup_btn, self.diagnose_btn, self.profile_browse, self.package_format,
        ):
            control.setEnabled(job is None)
        self._update_backup_field()
        self._update_package_buttons()

    def closeEvent(self, event):
        workers = (getattr(self, "build_thread", None), getattr(self, "setup_thread", None))
        if self.job is not None or any(thread and thread.isRunning() for thread in workers):
            self.status.showMessage("Дождитесь завершения текущей операции.", 5000)
            event.ignore()
        else:
            super().closeEvent(event)

    def _diagnose_environment(self):
        try:
            engine = BuildEngine(self.root, self._append_log, lambda _: None)
            rows = engine.diagnose_environment()
            self.setup_report.clear()
            for name, ok, detail in rows:
                status = "OK" if ok else "ТРЕБУЕТ ВНИМАНИЯ"
                line = f"{status} — {name}: {detail}"
                self.setup_report.appendPlainText(line)
                self._append_log(f"[Диагностика] {line}")
            self.status.showMessage("Диагностика завершена. Результаты в отчёте.", 5000)
        except Exception as exc:
            QMessageBox.warning(self, "Диагностика", str(exc))

    def _setup_environment(self):
        if self.job is not None:
            return
        self._set_job("setup")
        self.setup_btn.setText("Подготовка среды…")
        self.setup_status.setText("Проверка компонентов Windows и WSL…")
        self.setup_status.setStyleSheet("font-weight:600;color:#245ea8")
        self.setup_status.show()
        self.setup_progress.setRange(0, 0)
        self.setup_progress.setFormat("Выполняется подготовка…")
        self.setup_report.clear()
        self.setup_report.appendPlainText("ОТЧЁТ ПОДГОТОВКИ OPENWRT BUILDER")
        self.setup_report.appendPlainText("Начало: проверка WSL → восстановление APT/DPKG → обновление индексов → установка пакетов → контроль.")
        self.setup_report.appendPlainText("-" * 72)
        self.setup_thread = SetupThread(self.root)
        self.setup_thread.log_line.connect(self._setup_log_line)
        self.setup_thread.finished_result.connect(self._setup_finished)
        self.setup_thread.start()

    def _setup_log_line(self, line):
        self._append_log(line)
        self.setup_report.appendPlainText(line)
        if line.strip():
            self.setup_status.setText(line.strip()[:180])

    def _setup_finished(self, ok, message):
        self._set_job(None)
        self.setup_btn.setText("Подготовить среду")
        self.setup_progress.setRange(0, 100)
        self.setup_progress.setValue(100 if ok else 0)
        self.setup_progress.setFormat("Готово" if ok else "Завершено с ошибкой")
        self.setup_status.setText(("Успешно: " if ok else "Ошибка: ") + message)
        self.setup_status.setStyleSheet(
            "font-weight:600;color:#13845e" if ok else "font-weight:600;color:#b54735"
        )
        self.setup_report.appendPlainText("-" * 72)
        self.setup_report.appendPlainText("ИТОГОВЫЙ СТАТУС: " + ("УСПЕШНО" if ok else "ОШИБКА"))
        self.setup_report.appendPlainText("РЕЗЮМЕ: " + message)
        self._append_log("[Подготовка среды] " + ("УСПЕШНО: " if ok else "ОШИБКА: ") + message)
        self._check_environment()
        if not ok:
            QMessageBox.warning(self, "Ошибка подготовки", message)

    def _append_log(self, text):
        self.log_view.appendPlainText(text)
        self.status.showMessage(text[:160])

    def _update_backup_field(self):
        available = self.device.get("supports_backup", True) and self.backup_store.is_file()
        self.backup_path.setText(self.backup_store.name if available else "")
        self.backup_path.setToolTip(str(self.backup_store) if available else "")
        self.backup_clear.setEnabled(available and self.job is None)

    def _choose_backup_archive(self):
        if self.job is not None or not self.device.get("supports_backup", True):
            return
        path, _ = QFileDialog.getOpenFileName(
            self, "Выбрать резервную копию OpenWrt", "",
            "Архивы OpenWrt (*.tar.gz *.tgz *.dpapi);;Все файлы (*.*)"
        )
        if not path:
            return
        try:
            from backup_archive import sanitize

            self.backup_store.parent.mkdir(parents=True, exist_ok=True)
            count, total, skipped = sanitize(path, str(self.backup_store))
            self._update_backup_field()
            self._append_log(
                "Архив резервной копии добавлен для Netis NX31: "
                f"{count} объектов, {total} байт; исключено сценариев /etc/uci-defaults: {skipped}."
            )
            QMessageBox.information(self, "Архив добавлен", "Резервная копия подготовлена для выбранного режима сборки.")
        except Exception as exc:
            QMessageBox.warning(self, "Некорректный архив", str(exc))

    def _clear_backup_archive(self):
        if self.job is not None or not self.device.get("supports_backup", True):
            return
        try:
            self.backup_store.unlink(missing_ok=True)
            self._update_backup_field()
            self._append_log("Архив резервной копии удалён из настроек сборки Netis NX31.")
        except OSError as exc:
            QMessageBox.warning(self, "Ошибка", f"Не удалось убрать архив: {exc}")

    def _choose_connect_profile(self):
        path, _ = QFileDialog.getOpenFileName(self, "Открытый профиль обнаружения BPI",
                                              self.connect_profile.text(), "Профиль BPI (*.json)")
        if path:
            self.connect_profile.setText(path)
            self._set_latest_output(self._latest_result_directory())

    def _choose_operator_bundle(self):
        selected = QFileDialog.getExistingDirectory(self, "Папка оператора NX Connect", self.operator_path.text())
        if selected:
            try:
                verify_operator(Path(selected), self.root / "catalog" / "bpi-public-discovery.json")
            except (OSError, ValueError, KeyError) as exc:
                QMessageBox.warning(self, "Комплект выдачи NX Connect", str(exc))
                return
            self.operator_path.setText(selected)
            self.copy_operator.setEnabled(True)
            self.clear_operator.setEnabled(True)
            self._build_method_changed()

    def _clear_operator_bundle(self):
        self.operator_path.clear()
        self.copy_operator.setEnabled(False)
        self.clear_operator.setEnabled(False)
        self._build_method_changed()

    def _copy_operator_command(self):
        try:
            _, line = verify_operator(Path(self.operator_path.text()), self.root / "catalog" / "bpi-public-discovery.json")
        except (OSError, ValueError, KeyError) as exc:
            QMessageBox.warning(self, "Комплект выдачи NX Connect", str(exc))
            return
        QApplication.clipboard().setText(line)
        self.status.showMessage("Команда для root@OpenWrt скопирована.", 5000)

    def _start_build(self):
        if self.job is not None:
            return
        mode = self.build_method.currentData()
        discovery_profile = None
        device_id = self.device["engine"]
        wifi_psk = None
        if device_id == "netis-nx31" and mode != "nx-connect":
            try:
                wifi_psk = read_wifi_psk(self.root)
            except ValueError as exc:
                QMessageBox.warning(self, "Wi-Fi Netis", str(exc))
                return
        if mode == "nx-connect":
            discovery_profile = Path(self.connect_profile.text())
            if not discovery_profile.is_file():
                QMessageBox.warning(self, "Профиль BPI", "Выберите локальный открытый профиль обнаружения BPI.")
                return
        elif mode == "nx-discovery-source" or (mode == "nx-source" and device_id == "bpi-r4-pro-8x"):
            discovery_profile = self.root / "catalog" / "bpi-public-discovery.json"
            if not discovery_profile.is_file():
                QMessageBox.warning(self, "Профиль BPI", "Встроенный профиль отсутствует. Распакуйте сборщик целиком.")
                return
        self._set_job("build")
        self.build_state.setText("Сборка выполняется…")
        self.build_state.show()
        self.progress.setValue(0)
        self.setup_report.clear()
        self.setup_report.appendPlainText("ПРОВЕРКА ОКРУЖЕНИЯ ПЕРЕД СБОРКОЙ")
        self.setup_report.appendPlainText("Проверка Windows, WSL 2, Ubuntu 24.04 и зависимостей.")
        fixed_version = self.device.get("fixed_version")
        self.build_thread = BuildThread(
            self.root,
            fixed_version or self.version_combo.currentText(),
            mode,
            device_id,
            discovery_profile,
            wifi_psk=wifi_psk,
            package_format=self.package_format.currentData(),
            operator_bundle=(Path(self.operator_path.text()) if mode == "nx-source" and device_id == "bpi-r4-pro-8x"
                             and self.operator_path.text() else None),
        )
        self.build_thread.log_line.connect(self._build_log_line)
        self.build_thread.progress.connect(self.progress.setValue)
        self.build_thread.finished_result.connect(self._build_finished)
        self.build_thread.start()
        self.show_page("Журнал")

    def _build_method_changed(self, *_):
        fixed_version = self.device.get("fixed_version")
        mode = self.build_method.currentData()
        install_hint = self.device.get("install_hint", "")
        nx_source = mode in ("nx-source", "nx-discovery-source")
        packages = mode == "nx-connect"
        self.build_form.setRowVisible(self.package_format, packages)
        self.build_form.setRowVisible(self.profile_row, packages)
        self.build_form.setRowVisible(self.operator_row, self.device["engine"] == "bpi-r4-pro-8x" and mode == "nx-source")
        auto_version = packages or (nx_source and not fixed_version)
        self.version_combo.setVisible(not fixed_version and not auto_version)
        self.refresh_versions_btn.setVisible(not fixed_version and not auto_version)
        self.fixed_version.setText("Последний совместимый выпуск для каждого формата" if packages
                                   else fixed_version or ("Последняя совместимая 25.12.x" if auto_version else ""))
        self.fixed_version.setVisible(bool(fixed_version or auto_version))
        has_backup = self.device.get("supports_backup", True) and not (nx_source or packages)
        self.build_form.setRowVisible(self.backup_row, has_backup)
        self.backup_hint.setVisible(has_backup)
        if packages:
            self.build_method_hint.setText(
                "Сборщик проверит выпуски OpenWrt и добавит в архив зависимости для ядра выбранной версии."
            )
            install_hint = "Чтобы установить клиент по SSH, запустите в Windows nx-connect.cmd с адресом роутера. Для установки через браузер откройте папку LuCI."
            self.build_button.setText("Собрать пакеты NX Connect")
        elif mode == "nx-discovery-source":
            self.build_method_hint.setText(
                "Профиль BPI встроен. Один образ подходит для всех Netis NX31, подключаемых к этому BPI."
            )
            install_hint = (
                "Установите образ без сохранения старых настроек. Подключите WAN Netis к интернету. "
                "На BPI откройте «Заявки» → «Новые устройства» и нажмите «Разрешить». "
                "После допуска Netis получит сертификат LuCI."
            )
            self.build_button.setText("Собрать образ с обнаружением")
        elif mode == "nx-source":
            self.build_method_hint.setText(
                "Сборка из исходников для обновления настроенного Netis. "
                "Для автоматической заявки на BPI выберите режим с обнаружением Netis."
                if self.device["engine"] == "netis-nx31" else
                ("Личный образ включает выдачу NX Connect. Вставьте скопированную команду в root@OpenWrt на Netis."
                 if self.operator_path.text() else "Выберите комплект выдачи, чтобы BPI раздавал установщик NX Connect.")
            )
            self.build_button.setText("Собрать профиль NX Controller")
        elif fixed_version:
            self.build_method_hint.setText("Компиляция OpenWrt и пакетов в Ubuntu 24.04 через WSL.")
            self.build_button.setText("Собрать из исходников")
        elif mode == "source":
            self.build_method_hint.setText(
                "Компиляция OpenWrt и пакетов в WSL. Первая сборка может занять несколько часов. "
                "Требуется от 50 ГиБ свободного места в WSL."
            )
            self.build_button.setText("Собрать из исходников")
        else:
            self.build_method_hint.setText(
                "Образ создаётся из готовых пакетов OpenWrt. Для работы туннеля NX выберите режим NX Controller."
            )
            self.build_button.setText("Собрать прошивку")
        self.install_hint.setText(install_hint)
        self.install_hint.setVisible(bool(install_hint))
        self._set_latest_output(self._latest_result_directory())

    def _build_log_line(self, line):
        self._append_log(line)
        if (line.startswith(("[Windows]", "[WSL]", "Этап ", "Проверяю компоненты Windows", "WSL и Ubuntu"))
                or "OPENWRT_" in line or line.startswith(("MISSING_", "FINAL_MISSING", "INSUFFICIENT_WSL", "WSL_SOURCE_", "SOURCE_BUILD_"))):
            self.setup_report.appendPlainText(line)

    def _build_finished(self, ok, message, result_directory):
        self._set_job(None)
        self.build_state.setText(message)
        self.status.showMessage(message)
        self.setup_report.appendPlainText("ИТОГ СБОРКИ: " + ("УСПЕШНО" if ok else "ОШИБКА"))
        self.setup_report.appendPlainText(message)
        if ok:
            if result_directory:
                self._set_latest_output(Path(result_directory))
            self.show_page("Сборка")
            QMessageBox.information(self, "Сборка завершена", f"{message}\n\n{self.install_hint.text()}")
        else:
            QMessageBox.warning(self, "Ошибка сборки", message)
        self._check_environment()

    def _set_latest_output(self, directory):
        self.latest_output = directory
        self.latest_output_label.setText(
            f"Последняя успешная сборка: {directory.name}" if directory else "Сохранённых сборок пока нет."
        )
        self.latest_output_label.setToolTip(str(directory) if directory else "")
        self.open_output.setEnabled(directory is not None)
        self.console_command.setVisible(
            self.build_method.currentData() == "nx-connect" and directory is not None
            and (directory / "install-my-nx-connect.sh").is_file()
            and (directory / "install-my-nx-connect.sh.sha256").is_file()
        )

    def _show_console_command(self):
        if self.latest_output is not None and self.build_method.currentData() == "nx-connect":
            show_router_console_command(self, self.latest_output)

    def _open_output(self):
        if self.latest_output is not None and self.latest_output.is_dir():
            self._open_result_directory(self.latest_output)
            return
        self._set_latest_output(self._latest_result_directory())
        if self.latest_output is not None:
            self._open_result_directory(self.latest_output)
        else:
            self.status.showMessage("Папка с готовой прошивкой не найдена.")

    def _open_all_output(self):
        output = self.root / "output" / "nx-connect" if self.build_method.currentData() == "nx-connect" else self.kit / "output"
        self._open_result_directory(output, create=True)

    def _open_result_directory(self, path, *, create=False):
        try:
            if create:
                path.mkdir(parents=True, exist_ok=True)
            os.startfile(str(path))
        except (AttributeError, OSError) as exc:
            QMessageBox.warning(self, "Не удалось открыть папку", f"Путь к результатам сборки:\n{path}\n\n{exc}")
