"""Map custom panel images in app/config/custom_assets to their /static/ URLs.

The image kinds are login backgrounds, Open Graph embed images, and full and
square site logos.
"""

import os

CUSTOM_ASSETS_DIR = os.path.join("app", "config", "custom_assets")

LOGIN = "login"
EMBED = "embed"
LOGO_FULL = "logos/full"
LOGO_SQUARE = "logos/square"

# Each custom asset folder, mapped to the path under /static/ it is served at.
STATIC_URL_PATHS = {
    LOGIN: "assets/images/auth/custom",
    EMBED: "assets/images/embed",
    LOGO_FULL: "assets/images/logos/full",
    LOGO_SQUARE: "assets/images/logos/square",
}


def custom_asset_dir(project_root, kind):
    """Build the storage path for a custom image kind.

    Args:
        project_root (str): Absolute path to the Crafty project directory.
        kind (str): One of ``login``, ``embed``, ``logos/full``, or ``logos/square``.

    Returns:
        str: Absolute path to the kind's directory under app/config/custom_assets.
    """
    return os.path.join(project_root, CUSTOM_ASSETS_DIR, *kind.split("/"))


def legacy_asset_dir(project_root, kind):
    """Build the legacy storage path for a custom image kind.

    Args:
        project_root (str): Absolute path to the Crafty project directory.
        kind (str): One of ``login``, ``embed``, ``logos/full``, or ``logos/square``.

    Returns:
        str: Path to the kind's directory under app/frontend/static.

    Raises:
        KeyError: If the image kind has no static URL mapping.
    """
    return os.path.join(
        project_root, "app", "frontend", "static", *STATIC_URL_PATHS[kind].split("/")
    )


def match_static_path(path):
    """Identify the custom image kind and filename in a static path.

    Args:
        path (str): Path relative to the static root, with OS or slash separators.

    Returns:
        tuple[str, str] or None: The image kind and path within its URL directory,
        or ``None`` if the path matches no custom image directory.
    """
    path = path.replace(os.sep, "/")
    for kind, url_path in STATIC_URL_PATHS.items():
        if path.startswith(url_path + "/"):
            return kind, path[len(url_path) + 1 :]
    return None
