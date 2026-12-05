import os
from typing import Optional, Union

try:
    import tornado.web

except ModuleNotFoundError as e:
    from app.classes.helpers.helpers import helper

    helper.auto_installer_fix(e)

from app.classes.helpers.custom_assets import custom_asset_dir, match_static_path


class CustomStaticHandler(tornado.web.StaticFileHandler):
    def initialize(
        self,
        path: str,
        default_filename: Optional[str] = None,
        allowed_symlink_directory: Union[str, list[str], None] = None,
        project_root: Optional[str] = None,
    ) -> None:
        """Configure static file serving and optional custom image storage.

        Args:
            path (str): Static file root directory.
            default_filename (Optional[str]): File to serve for directory requests.
            allowed_symlink_directory (Union[str, list[str], None]): One or more
                directories permitted for symlink targets, passed unchanged to
                Tornado. With ``None``, targets must be under the static root.
            project_root (Optional[str]): Crafty project directory from Tornado's
                ``static_handler_args``. ``None`` disables custom image mapping.
        """
        super().initialize(path, default_filename, allowed_symlink_directory)
        self.project_root = project_root

    def validate_absolute_path(self, root: str, absolute_path: str) -> Optional[str]:
        """Validate a static file path with Tornado.

        For mapped custom image URLs, validate the file against its kind's
        directory under app/config/custom_assets to prevent directory traversal.
        Set ``Service-Worker-Allowed`` to ``/`` for requests whose path contains
        ``service-worker.js``. Send a JSON 404 response for a missing file.

        Args:
            root (str): Root directory for the requested static file.
            absolute_path (str): Absolute path to the requested static file.

        Returns:
            Optional[str]: The path accepted by Tornado, or ``None`` if the
            response has already been handled.

        Raises:
            tornado.web.HTTPError: If Tornado rejects the path with an error
                other than a 404.
        """
        # This is for the mobile app service worker
        if self.request.path.find("service-worker.js") != -1:
            self.set_header("Service-Worker-Allowed", "/")
        custom = match_static_path(self.path) if self.project_root else None
        if custom:
            kind, name = custom
            root = os.path.abspath(custom_asset_dir(self.project_root, kind))
            absolute_path = os.path.abspath(os.path.join(root, name))
        try:
            return super().validate_absolute_path(root, absolute_path)
        except tornado.web.HTTPError as error:
            if "HTTP 404: Not Found" in str(error):
                self.set_status(404)
                self.finish(
                    {
                        "error": "NOT_FOUND",
                        "info": "The requested resource was not found on the server",
                    }
                )
            else:
                raise
