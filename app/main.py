
import sys
from pathlib import Path
from PySide6.QtWidgets import QApplication
from ui import MainWindow

def main():
    app = QApplication(sys.argv)
    app.setApplicationName("OpenWRT Builder")
    app.setOrganizationName("OpenWRT Builder")
    app.setStyle("Fusion")
    if getattr(sys, "frozen", False):
        exe_dir = Path(sys.executable).resolve().parent
        # PyInstaller 6 stores bundled data files in _internal by default.
        # Older/alternative layouts may keep them beside the EXE.
        internal_dir = exe_dir / "_internal"
        if (internal_dir / "catalog" / "devices.json").is_file():
            root = internal_dir
        else:
            root = exe_dir
    else:
        root = Path(__file__).resolve().parents[1]
    w = MainWindow(root)
    w.show()
    sys.exit(app.exec())

if __name__ == "__main__":
    main()
