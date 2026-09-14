import logging
from app.classes.web.base_api_handler import BaseApiHandler
from app.classes.helpers.helpers import Helpers

logger = logging.getLogger(__name__)


class ApiAuthInvalidateTokensHandler(BaseApiHandler):
    def post(self):
        auth_data = self.authenticate_user()
        if not auth_data:
            return

        logger.debug(f"Invalidate tokens for user {auth_data[4]['user_id']}")
        self.controller.users.raw_update_user(
            auth_data[4]["user_id"], {"valid_tokens_from": Helpers.get_utc_now()}
        )
        # API key tokens have their own per-key cutoff, and this endpoint
        # exists to invalidate everything, so stamp those too.
        self.controller.users.revoke_all_user_api_keys(auth_data[4]["user_id"])

        self.finish_json(200, {"status": "ok"})
