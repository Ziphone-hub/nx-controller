
from dataclasses import dataclass
from pathlib import Path
import json

@dataclass
class Device:
    vendor: str
    model: str
    target: str
    subtarget: str
    profile: str
    architecture: str
    status: str
    engine: str

    @property
    def title(self):
        return f"{self.vendor} {self.model}"

class DeviceCatalog:
    """
    Data-driven catalog. A catalog provider can add records without changing
    the UI. Only records with status='validated' and a matching engine can build.
    """
    def __init__(self, root: Path):
        self.root = root
        self.path = root / "catalog" / "devices.json"
        self.devices = []
        self.load()

    def load(self):
        raw = json.loads(self.path.read_text(encoding="utf-8"))
        self.devices = [Device(**x) for x in raw["devices"]]

    def search(self, query=""):
        q = query.casefold().strip()
        return [d for d in self.devices if not q or q in d.title.casefold()
                or q in d.target.casefold() or q in d.subtarget.casefold()
                or q in d.profile.casefold()]

    def get(self, vendor, model):
        return next((d for d in self.devices
                     if d.vendor == vendor and d.model == model), None)
