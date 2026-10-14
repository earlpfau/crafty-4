import logging
import time
from datetime import datetime
from typing import Optional, Dict, Any, Tuple
import jwt
from jwt import PyJWTError

from peewee import DoesNotExist

from app.classes.models.users import HelperUsers, ApiKeys
from app.classes.controllers.management_controller import ManagementController

logger = logging.getLogger(__name__)


class Authentication:
    def __init__(self, helper):
        self.helper = helper
        try:
            self.secret = ManagementController.get_crafty_api_key()
            if self.secret == "":
                self.secret = self.helper.random_string_generator(64)
                ManagementController.set_crafty_api_key(str(self.secret))
        except:
            self.secret = self.helper.random_string_generator(64)
            ManagementController.set_crafty_api_key(str(self.secret))

    def generate(self, user_id, extra=None):
        if extra is None:
            extra = {}
        jwt_encoded = jwt.encode(
            {"user_id": user_id, "iat": int(time.time()), **extra},
            self.secret,
            algorithm="HS256",
        )
        return jwt_encoded

    def read(self, token):
        return jwt.decode(token, self.secret, algorithms=["HS256"])

    def check_no_iat(self, token) -> Optional[Dict[str, Any]]:
        try:
            return jwt.decode(str(token), self.secret, algorithms=["HS256"])
        except PyJWTError as error:
            logger.debug("Error while checking JWT token: ", exc_info=error)
            return None

    def check(
        self,
        token,
    ) -> Optional[Tuple[Optional[ApiKeys], Dict[str, Any], Dict[str, Any]]]:
        try:
            data = jwt.decode(str(token), self.secret, algorithms=["HS256"])
        except PyJWTError as error:
            logger.debug("Error while checking JWT token: ", exc_info=error)
            return None
        iat: int = data["iat"]
        key: Optional[ApiKeys] = None
        if "token_id" in data:
            key_id = data["token_id"]
            try:
                key = HelperUsers.get_user_api_key(key_id)
            except DoesNotExist:
                # Deleting a key is one of the two ways to revoke its tokens
                # (the other is stamping its cutoff, checked below), so a
                # token naming a key that's gone is no longer valid.
                logger.debug(f"Token references deleted API key {key_id}")
                return None
            if key is None:
                return None
        user_id: str = data["user_id"]
        user = HelperUsers.get_user(user_id)
        if key is not None:
            # An API key token is judged against its own key's cutoff, not the
            # user's session cutoff, so a password change can revoke one key
            # and leave another working. NULL means never revoked.
            key_valid_from = self._as_datetime(key.valid_tokens_from)
            if key_valid_from is not None and int(key_valid_from.timestamp()) >= iat:
                return None
            # Success!
            return key, data, user
        # TODO: Have a cache or something so we don't constantly
        # have to query the database
        valid_tokens_from_dt = self._as_datetime(user.get("valid_tokens_from"))
        if int(valid_tokens_from_dt.timestamp()) < iat:
            # Success!
            return key, data, user
        return None

    @staticmethod
    def _as_datetime(value) -> Optional[datetime]:
        """Depending on the driver these columns come back as a string or as
        a datetime, so normalize before comparing."""
        try:
            return datetime.strptime(value, "%Y-%m-%d %H:%M:%S.%f%z")
        except TypeError:
            return value

    def check_err(
        self,
        token,
    ) -> Tuple[Optional[ApiKeys], Dict[str, Any], Dict[str, Any]]:
        # Without this function there would be runtime exceptions like the following:
        # "None" object is not iterable

        output = self.check(token)
        if output is None:
            raise ValueError("Invalid token")
        return output

    def check_bool(self, token) -> bool:
        return self.check(token) is not None
