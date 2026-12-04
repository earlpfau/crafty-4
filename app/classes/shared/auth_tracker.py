"""Track authentication events and IP cooldowns in memory."""

import json
import logging
import os
import threading
import time
import typing as t

logger = logging.getLogger(__name__)

LOGIN_FAILURE = "login"
ANTI_LOCKOUT_REQUEST = "anti-lockout"

FAILURE_WINDOW = 180  # seconds of failed logins that count towards the limit
COOLDOWN_LENGTH = 300  # seconds a remote IP is blocked once it hits the limit


class AuthTracker:
    """Store authentication events and cooldowns by remote IP under a lock.

    Event timestamps and cooldown deadlines are Unix epoch values. Pruning
    removes events outside the window and expired cooldowns. The application
    loads the tracker at startup and saves it to logs/auth_tracker.log every
    five minutes on the scheduler thread.

    Args:
        path: File used to load and save entries.
        window: Event retention window in seconds, defaulting to 180.
    """

    def __init__(self, path: str, window: float = FAILURE_WINDOW):
        self.path = path
        self.window = window
        self._lock = threading.Lock()
        self._entries: t.Dict[str, dict] = {}

    def load_from_file(self) -> None:
        """Load and prune entries from the tracker file.

        Missing, empty, or invalid JSON files produce an empty tracker. Invalid
        JSON is logged. Nonnumeric timestamps and cooldown deadlines are dropped.

        Raises:
            OSError: If the file cannot be read for a reason other than absence.
        """
        try:
            with open(self.path, "r", encoding="utf-8") as f:
                raw = f.read()
        except FileNotFoundError:
            raw = ""
        data = {}
        if raw.strip():
            try:
                data = json.loads(raw)
            except json.JSONDecodeError:
                logger.warning(
                    f"Could not read {self.path}, starting with an empty auth tracker"
                )
        with self._lock:
            self._entries = self._parse_saved_entries(data)
            self._prune_expired(time.time())

    @staticmethod
    def _parse_saved_category(record: t.Any) -> t.Optional[dict]:
        if not isinstance(record, dict):
            return None
        times = record.get("times") or []
        names = record.get("names") or []
        kept = [
            (stamp, names[i] if i < len(names) else None)
            for i, stamp in enumerate(times)
            if isinstance(stamp, (int, float))
        ]
        if not kept:
            return None
        return {
            "times": [stamp for stamp, _ in kept],
            "names": [name for _, name in kept],
        }

    @classmethod
    def _parse_saved_ip_entry(cls, entry: t.Any) -> dict:
        if not isinstance(entry, dict):
            return {}
        clean = {}
        for category in (LOGIN_FAILURE, ANTI_LOCKOUT_REQUEST):
            record = cls._parse_saved_category(entry.get(category))
            if record:
                clean[category] = record
        cooldown = entry.get("cooldown_until")
        if isinstance(cooldown, (int, float)):
            clean["cooldown_until"] = cooldown
        return clean

    @classmethod
    def _parse_saved_entries(cls, data: t.Any) -> t.Dict[str, dict]:
        # Older versions stored times as "%d/%m/%Y %H:%M:%S" strings. They are
        # past any window by now, so keep only the numeric timestamps.
        if not isinstance(data, dict):
            return {}
        entries = {}
        for ip, entry in data.items():
            clean = cls._parse_saved_ip_entry(entry)
            if clean:
                entries[str(ip)] = clean
        return entries

    def record_auth_event(
        self, remote_ip: str, category: str, username: t.Optional[str] = None
    ) -> None:
        """Record an authentication event for a remote IP.

        Args:
            remote_ip: Client IP address.
            category: Event category, LOGIN_FAILURE or ANTI_LOCKOUT_REQUEST.
            username: Associated username, if available.
        """
        now = time.time()
        with self._lock:
            entry = self._entries.setdefault(str(remote_ip), {})
            record = entry.setdefault(category, {"times": [], "names": []})
            record["times"].append(now)
            record["names"].append(username)
            self._prune_expired_for_ip(entry, now)

    def recent_login_failures(self, remote_ip: str) -> int:
        """Count login failures within the event window.

        Args:
            remote_ip: Client IP address.

        Returns:
            int: Number of recent LOGIN_FAILURE records.
        """
        cutoff = time.time() - self.window
        with self._lock:
            times = (
                self._entries.get(str(remote_ip), {})
                .get(LOGIN_FAILURE, {})
                .get("times", [])
            )
            return sum(1 for stamp in times if stamp >= cutoff)

    def cooldown_seconds_left(self, remote_ip: str) -> float:
        """Get the remaining cooldown for a remote IP.

        Args:
            remote_ip: Client IP address.

        Returns:
            float: Seconds remaining, or 0.0 if no cooldown is active.
        """
        with self._lock:
            until = self._entries.get(str(remote_ip), {}).get("cooldown_until", 0)
        return max(0.0, until - time.time())

    def start_cooldown(self, remote_ip: str, seconds: float = COOLDOWN_LENGTH) -> None:
        """Set the cooldown deadline for a remote IP.

        Args:
            remote_ip: Client IP address.
            seconds: Cooldown duration in seconds, defaulting to 300.
        """
        with self._lock:
            entry = self._entries.setdefault(str(remote_ip), {})
            entry["cooldown_until"] = time.time() + seconds

    def copy_tracked_entries(self) -> t.Dict[str, dict]:
        """Copy the current entries.

        Returns:
            dict[str, dict]: Deep copy of entries keyed by remote IP.
        """
        with self._lock:
            return json.loads(json.dumps(self._entries))

    def _prune_expired_for_ip(self, entry: dict, now: float) -> None:
        cutoff = now - self.window
        for category in (LOGIN_FAILURE, ANTI_LOCKOUT_REQUEST):
            record = entry.get(category)
            if not record:
                continue
            kept = [
                (stamp, name)
                for stamp, name in zip(record["times"], record["names"])
                if stamp >= cutoff
            ]
            if kept:
                record["times"] = [stamp for stamp, _ in kept]
                record["names"] = [name for _, name in kept]
            else:
                del entry[category]
        if entry.get("cooldown_until", now) < now:
            del entry["cooldown_until"]

    def _prune_expired(self, now: float) -> None:
        for entry in self._entries.values():
            self._prune_expired_for_ip(entry, now)
        self._entries = {ip: entry for ip, entry in self._entries.items() if entry}

    def save_to_file(self) -> None:
        """Prune entries and save them through a temporary file.

        The temporary file is next to the tracker file and replaces it after
        the write succeeds.

        Raises:
            OSError: If writing or replacing the file fails.
        """
        with self._lock:
            self._prune_expired(time.time())
            payload = json.dumps(self._entries, indent=4)
        # Write a temporary file and swap it in, so a failed write can't leave
        # a truncated tracker behind.
        temp_path = f"{self.path}.tmp"
        with open(temp_path, "w", encoding="utf-8") as f:
            f.write(payload)
        os.replace(temp_path, self.path)
