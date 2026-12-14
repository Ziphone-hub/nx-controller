import re
import shlex
from urllib.parse import unquote, urlsplit

from engine import _file_sha256


def launcher_digest(directory):
    script = directory / "install-my-nx-connect.sh"
    checksum = script.with_name(script.name + ".sha256")
    digest = _file_sha256(script)
    if not script.stat().st_size or checksum.read_text(encoding="ascii").split() != [digest, script.name]:
        raise ValueError("Контрольная сумма персонального установщика не совпадает с файлом сборки.")
    return digest


def router_console_command(url, digest):
    if not re.fullmatch(r"[a-f0-9]{64}", digest):
        raise ValueError("Некорректная контрольная сумма SHA-256.")
    error = "Введите HTTPS-адрес файла без логина, пароля, параметров и фрагмента."
    # Validate raw input before urlsplit normalizes tabs and newlines.
    if (not url or any(not c.isprintable() or c.isspace() for c in url)
            or any(c in url for c in ("?", "#", "\\")) or not unquote(url).isprintable()):
        raise ValueError(error)
    try:
        parsed = urlsplit(url)
        if (parsed.scheme != "https" or not parsed.hostname or parsed.port == 0
                or parsed.username is not None or not parsed.path or parsed.path.endswith("/")
                or not re.fullmatch(r"(?:[a-zA-Z0-9.-]+|\[[a-fA-F0-9:.]+\])(?::[0-9]+)?", parsed.netloc)):
            raise ValueError(error)
    except ValueError:
        raise ValueError(error) from None
    return (
        '(umask 077; f=$(mktemp /tmp/nx-connect.XXXXXXXX) || exit 1; '
        """trap 'rm -f "$f"' 0; trap 'exit 1' HUP INT TERM; """
        f'wget -O "$f" {shlex.quote(url)} && '
        f"""printf '%s  %s\\n' {digest} "$f" | sha256sum -c - && sh "$f")"""
    )


def show_router_console_command(parent, directory):
    from PySide6.QtWidgets import (
        QApplication, QDialog, QHBoxLayout, QLabel, QLineEdit, QMessageBox,
        QPlainTextEdit, QPushButton, QVBoxLayout,
    )

    try:
        digest = launcher_digest(directory)
    except (OSError, UnicodeError, ValueError) as exc:
        QMessageBox.warning(parent, "Проверка установщика", str(exc))
        return

    dialog = QDialog(parent)
    dialog.setWindowTitle("Команда для консоли роутера")
    dialog.resize(640, 290)
    layout = QVBoxLayout(dialog)
    layout.addWidget(QLabel("HTTPS-адрес файла install-my-nx-connect.sh на вашем сервере"))
    address = QLineEdit()
    address.setObjectName("installerUrl")
    address.setPlaceholderText("https://packages.example.org/nx/install-my-nx-connect.sh")
    layout.addWidget(address)
    validation = QLabel()
    validation.setWordWrap(True)
    layout.addWidget(validation)
    layout.addWidget(QLabel("Команда для выполнения в SSH-консоли от root"))
    output = QPlainTextEdit()
    output.setObjectName("routerCommand")
    output.setReadOnly(True)
    layout.addWidget(output)
    actions = QHBoxLayout()
    actions.addStretch()
    copy = QPushButton("Скопировать команду")
    copy.setObjectName("copyCommand")
    close = QPushButton("Закрыть")
    actions.addWidget(copy)
    actions.addWidget(close)
    layout.addLayout(actions)
    copy.setEnabled(False)
    copy.setDefault(True)
    close.setAutoDefault(False)

    def update(value):
        text = ""
        problem = ""
        if value:
            try:
                text = router_console_command(value, digest)
            except ValueError as exc:
                problem = str(exc)
        output.setPlainText(text)
        validation.setText(problem)
        validation.setVisible(bool(problem))
        copy.setEnabled(bool(text))

    def copy_and_close():
        QApplication.clipboard().setText(output.toPlainText())
        dialog.accept()

    address.textChanged.connect(update)
    copy.clicked.connect(copy_and_close)
    close.clicked.connect(dialog.reject)
    validation.hide()
    dialog.exec()
    dialog.deleteLater()
