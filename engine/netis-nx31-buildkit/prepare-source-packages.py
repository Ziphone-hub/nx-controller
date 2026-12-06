"""Adapt the tagged Podkop recipes for the OpenWrt source build."""

import re
import sys
from pathlib import Path


def prepare_podkop(feed: Path, engine: str) -> None:
    if engine not in {"podkop-engine", "podkop-engine-full"}:
        raise ValueError(f"Unknown Podkop engine package: {engine}")
    recipe = feed / "podkop" / "Makefile"
    content = recipe.read_text(encoding="utf-8")
    content, replacements = re.subn(
        r"(^[ \t]*DEPENDS[ \t]*:?=[^\n]*?)\+sing-box(?=\s|$)",
        rf"\g<1>+{engine}",
        content,
        flags=re.MULTILINE,
    )
    if replacements != 1:
        raise ValueError("Podkop recipe does not contain the expected sing-box dependency")
    recipe.write_text(content, encoding="utf-8")


def prepare_luci(feed: Path) -> None:
    recipe = feed / "luci-app-podkop" / "Makefile"
    content = recipe.read_text(encoding="utf-8")
    # The official LuCI buildroot includes standard htdocs/root install logic
    # and registers each package itself. Preserve Podkop's version marker
    # substitution in the Build/Prepare hook provided by that same include.
    include = "include $(TOPDIR)/feeds/luci/luci.mk"
    before, marker, after = content.partition(include)
    if not marker or "$(eval $(call BuildPackage,$(PKG_NAME)))" not in after:
        raise ValueError("LuCI Podkop recipe does not match the expected upstream format")
    hook = (
        "define Build/Prepare/luci-app-podkop\n"
        "\t$(SED) 's/__COMPILED_VERSION_VARIABLE__/$(PKG_VERSION)/g' "
        "$(PKG_BUILD_DIR)/htdocs/luci-static/resources/view/podkop/main.js\n"
        "endef\n\n"
    )
    # OpenWrt's scanner uses this signature to find packages in Makefiles.
    signature = "\n\n# call BuildPackage - OpenWrt buildroot signature\n"
    recipe.write_text(before + hook + include + signature, encoding="utf-8")


if __name__ == "__main__":
    try:
        feed = Path(sys.argv[1])
        prepare_podkop(feed, sys.argv[2])
        prepare_luci(feed)
    except (OSError, ValueError) as exc:
        sys.exit(f"ERROR: {exc}")
