import logging
from app.classes.shared.auth_tracker import ANTI_LOCKOUT_REQUEST
from app.classes.web.base_api_handler import BaseApiHandler

logger = logging.getLogger(__name__)
auth_log = logging.getLogger("auth")


class ApiCraftyLockoutHandler(BaseApiHandler):
    def get(self):
        remote_ip = self.get_remote_ip()
        auth_log.warning(f"Anti-Lockout request from {remote_ip}")
        self.controller.auth_tracker.record_auth_event(remote_ip, ANTI_LOCKOUT_REQUEST)

        if self.controller.users.get_id_by_name("anti-lockout-user"):
            return self.finish_json(
                425, {"status": "error", "data": "Lockout recovery already in progress"}
            )
        self.controller.users.start_anti_lockout()
        lockout_msg = (
            "Lockout account has been activated for 1 hour."
            " Please find temporary credentials in the terminal"
        )
        return self.finish_json(
            200,
            {
                "status": "ok",
                "data": lockout_msg,
            },
        )
