"""Lk Systems module."""

from __future__ import annotations

import asyncio
import base64
from datetime import datetime, timedelta, timezone
import json
import logging
import re
from typing import TypedDict


from aiohttp import ClientError, ClientResponseError, ClientSession, ClientTimeout
from dateutil.relativedelta import relativedelta

_LOGGER = logging.getLogger(__name__)

# Header names (case-insensitive) whose values must never be logged verbatim.
_SENSITIVE_HEADERS = {"authorization", "ocp-apim-subscription-key"}
_REDACTED = "***REDACTED***"
_JWT_PATTERN = r"eyJ[\w-]+\.[\w-]+\.[\w-]*"
_MAX_LOGGED_BODY_LENGTH = 500


def _redact_headers(headers: dict) -> dict:
    """Return a copy of headers with sensitive values replaced for logging."""
    if not headers:
        return headers
    return {
        key: _REDACTED if key.lower() in _SENSITIVE_HEADERS else value
        for key, value in headers.items()
    }


def _redact_secrets(text: str, secrets: list[str]) -> str:
    """Return text with every secret, as is or JSON-escaped, and JWT replaced."""
    spellings = {
        spelling
        for secret in secrets
        if secret
        for spelling in (secret, json.dumps(secret, ensure_ascii=False)[1:-1])
    }
    # Longest first, so a secret containing another is matched whole.
    patterns = [re.escape(s) for s in sorted(spellings, key=len, reverse=True)]
    return re.sub(
        "|".join([*patterns, _JWT_PATTERN]), _REDACTED, text, flags=re.IGNORECASE
    )


def _loggable_body(body: str, secrets: list[str]) -> str:
    """Return a response body as one short line, without secrets."""
    try:
        # A JSON encoder may escape any character of a secret, so settle on
        # one known encoding before searching for it.
        body = json.dumps(json.loads(body), ensure_ascii=False)
    except ValueError:
        pass
    return " ".join(_redact_secrets(body, secrets).split())[:_MAX_LOGGED_BODY_LENGTH]


# aiohttp defaults to a 300s total timeout when none is set. That lets one
# slow/unresponsive LK API call stall an entire coordinator update for up to
# 5 minutes before it even fails - fail fast instead.
REQUEST_TIMEOUT = ClientTimeout(total=20)

# LK's cloud API rate-limiting (429) during a burst of activity is routine,
# not a genuine error - retry with backoff rather than failing immediately.
RATE_LIMIT_STATUS = 429
RATE_LIMIT_MAX_RETRIES = 3
RATE_LIMIT_DEFAULT_BACKOFF = 5.0  # seconds, used when no Retry-After header
RATE_LIMIT_MIN_BACKOFF = 1.0  # seconds; see _rate_limit_backoff() for why

# A connection-level failure (a dropped connection, DNS blip, or a request
# that never got a response at all before REQUEST_TIMEOUT fired) is usually
# as transient as a 429 - retry it the same way rather than failing the
# whole call on one bad attempt. Deliberately separate from a genuine HTTP
# error response (ClientResponseError, e.g. a real 401): that must keep
# failing immediately, never retried as if it might resolve itself.
TRANSIENT_ERROR_MAX_RETRIES = 3
TRANSIENT_ERROR_BACKOFF_SECONDS = 2.0

_GET_SUCCESS_STATUSES = frozenset({200})
# The API spec lists 204 No Content as a success response for every
# control POST, alongside 200.
_POST_SUCCESS_STATUSES = frozenset({200, 201, 204})


def _rate_limit_backoff(response) -> float:
    """Return the delay to wait before retrying a 429 response.

    Honors the Retry-After header (seconds) when LK's API provides one,
    falling back to a default backoff otherwise. Never returns less than
    RATE_LIMIT_MIN_BACKOFF - a Retry-After of 0 would otherwise collapse
    the retry into an immediate one, indistinguishable from not backing
    off at all.
    """
    retry_after = response.headers.get("Retry-After")
    if retry_after is not None:
        try:
            return max(float(retry_after), RATE_LIMIT_MIN_BACKOFF)
        except ValueError:
            pass
    return RATE_LIMIT_DEFAULT_BACKOFF


# A 429's Retry-After is server truth, not any one caller's to own - every
# LKSystemsManager instance in the process constructs its own session, so
# this cooldown deadline is deliberately module-level rather than an
# instance attribute. Module-level (not per-user) is also the right shape
# for what LK Systems confirmed directly: the limit is keyed by source IP,
# not by subscription key, so one process's shared state accurately
# mirrors the server's own per-IP tracking rather than approximating it.
# Keyed per endpoint path rather than one global bucket: LK also confirmed
# not every endpoint carries the same limit, matching every 429 observed so
# far landing on one specific endpoint, none on others - a single global
# cooldown would block unrelated endpoints for no reason.
_rate_limited_until: dict[str, datetime] = {}


def _rate_limit_wait_remaining(endpoint: str) -> float:
    """Return seconds still left on endpoint's shared cooldown, or 0."""
    deadline = _rate_limited_until.get(endpoint)
    if deadline is None:
        return 0.0
    return max((deadline - datetime.now(timezone.utc)).total_seconds(), 0.0)


def rate_limit_cooldown_remaining() -> float:
    """Return seconds until every endpoint's shared cooldown has run out, or 0."""
    return max(
        (_rate_limit_wait_remaining(endpoint) for endpoint in _rate_limited_until),
        default=0.0,
    )


def _record_rate_limited(endpoint: str, backoff_seconds: float) -> None:
    """Record a fresh 429's Retry-After as endpoint's shared cooldown."""
    _rate_limited_until[endpoint] = datetime.now(timezone.utc) + timedelta(
        seconds=backoff_seconds
    )


def _clear_rate_limit(endpoint: str) -> None:
    """Clear endpoint's shared cooldown after a successful request."""
    _rate_limited_until.pop(endpoint, None)


def _retry_delay_for_response(response, attempt: int) -> float | None:
    """Return the backoff delay if response is a retryable 429, else None."""
    if response.status == RATE_LIMIT_STATUS and attempt < RATE_LIMIT_MAX_RETRIES:
        return _rate_limit_backoff(response)
    return None


def iter_realestate_machines(structures):
    """Yield every (realestate, machine) pair across a list of realestate
    structures - the shape get_user_structure() and get_devices()'s own
    live fetch both return."""
    for realestate in structures or []:
        if isinstance(realestate, dict):
            for machine in realestate.get("realestateMachines", []):
                yield realestate, machine


def _device_from_machine(machine, cache_updated):
    """Build a device entry from one realestateMachines item, or None for
    a Cubic Secure machine - those are handled through their own dedicated
    endpoints rather than as a generic device."""
    if (
        machine.get("deviceType") == "cubicsecure"
        and machine.get("deviceRole") == "cubicsecure"
    ):
        return None

    device_data = {
        "deviceTitle": machine,
        "mac": machine.get("identity"),
        "cacheUpdated": cache_updated,
    }
    if machine.get("deviceGroup") == "arc":
        device_data["deviceGroup"] = "arc"
        device_data["deviceType"] = machine.get("deviceType")
        device_data["deviceRole"] = machine.get("deviceRole")
        if "zone" in machine:
            device_data["zone"] = machine["zone"]
    return device_data


class LKSystemsError(Exception):
    """Exception raised for LK Systems related errors."""

    pass


class InvalidAuth(LKSystemsError):
    """Raised when LK Systems rejects the login credentials themselves (a
    401 on the login request).

    Deliberately not raised for any other login-flow failure - a
    connection error, a timeout, or the follow-up userid lookup failing -
    none of those prove the password is wrong, so login() returns False
    for them instead, leaving it to the caller to treat as transient.
    """


class RateLimited(LKSystemsError):
    """Raised when LK Systems rate-limits the login request itself (a 429
    on the login request).

    Distinct from InvalidAuth: a 429 says nothing about whether the
    credentials are correct, only that LK Systems is temporarily refusing
    the request. login() does not retry on it - it surfaces immediately
    so a caller can tell "try again shortly" apart from "the password is
    wrong".
    """


class LKLeakThresholds(TypedDict):
    """Leak thresholds structure"""

    threshold: float
    closeDelay: int
    notificationDelay: int


class LKPressureThresholds(TypedDict):
    """Pressure thresholds structure"""

    sensitivity: float
    duration: int
    closeDelay: int
    notificationDelay: int


class LKThresholds(TypedDict):
    """Thresholds structure"""

    pressure: LKPressureThresholds
    leakMedium: LKLeakThresholds
    leakLarge: LKLeakThresholds


def thresholds_with_overrides(
    current: LKThresholds | dict, category: str, overrides: dict
) -> dict:
    """Return a full thresholds payload with one category's fields
    overridden, carrying every other current value over unchanged.

    cubic_secure_set_thresholds() only accepts the complete object at
    once - there's no per-field patch endpoint - so every caller building
    a change from just one or two fields (a number entity, the
    set_thresholds service) needs this same carry-forward, not a fresh
    copy of it. Never mutates `current` itself.
    """
    updated = {key: dict(value) for key, value in current.items()}
    updated.setdefault(category, {}).update(overrides)
    return updated


class LKSystemsManager:
    """LKSystems manager."""

    BASE_URL = "https://link2.lk.nu/"

    def __init__(self, username, password) -> None:
        """Initialize the LK systems manager."""
        if username is None or password is None:
            raise ValueError("Username and password must be provided.")
        self.session = None
        self.username = username
        self.password = password
        self.userid = None
        self.jwt_token = None
        self.refresh_token = None
        self._cubic_secure_measurement = None
        self._cubic_detector_measurement = None
        self._user_structure = None
        self._cubic_secure_configuration = None
        self._cubic_detector_configuration = None
        self._cubic_secure_pressure_test_reports = None
        self._cubic_secure_structure = None
        self._cubic_secure_pressure_test_schedule = None
        self._devices = None
        self._hub_devices = None
        self._device_measurements = {}
        self._device_configurations = {}
        # Set whenever a 429 is observed by _request_with_retry() (whether
        # eventually retried successfully or not), reset to None at the
        # start of every call - lets a caller learn "that failed because
        # of rate limiting, retry after N seconds" without changing what
        # any existing call returns.
        self.last_rate_limit_retry_after: float | None = None

    async def __aenter__(self):
        """Asynchronous enter."""
        self.session = ClientSession(timeout=REQUEST_TIMEOUT)
        return self

    async def __aexit__(self, exc_type, exc_value, traceback):
        """Asynchronous exit."""
        await self.session.close()

    async def handle_client_error(self, endpoint, headers, error):
        """Handle ClientError and log relevant information."""
        if (
            isinstance(error, ClientResponseError)
            and error.status == RATE_LIMIT_STATUS
        ):
            # Routine, expected condition on LK's end, not a genuine error -
            # log at warning rather than error. Callers going through
            # _get()/_post() have already retried with backoff by the time
            # this fires; other call sites that make their own raw request
            # (e.g. set_device_temperature()) land here on the first 429.
            _LOGGER.warning(
                "Rate limited (429) by LK Systems API. URL: %s",
                self.BASE_URL + endpoint,
            )
            return False

        _LOGGER.error(
            "An error occurred during the request. URL: %s, Headers: %s. "
            "Error: %s: %s",
            self.BASE_URL + endpoint,
            _redact_headers(headers),
            type(error).__name__,
            error,
        )
        return False

    def _get_headers(self):
        """Define common headers."""

        return {
            "content-type": "application/json",
            "api-version": "1",
            "Accept": "application/json, application/xml, text/plain, text/html, *.*",
            "User-Agent": "MyLk",
            "ocp-apim-subscription-key": "d2d308826cd14e7d92660b28bc7d859c",
        }

    async def _log_and_sleep(self, delay: float, message: str, *args) -> None:
        """Log a warning and wait out delay - the shared shape behind both
        a reactive 429 backoff and a pre-emptive shared-cooldown wait."""
        _LOGGER.warning(message, *args)
        await asyncio.sleep(delay)

    async def _sleep_before_retry(self, endpoint: str, delay: float, attempt: int) -> None:
        """Log and wait out a 429's backoff before the next retry attempt."""
        await self._log_and_sleep(
            delay,
            "Rate limited (429) by LK Systems API, retrying %s in %.1fs (attempt %d/%d)",
            self.BASE_URL + endpoint,
            delay,
            attempt + 1,
            RATE_LIMIT_MAX_RETRIES,
        )

    async def _wait_out_shared_cooldown(self, endpoint: str, url: str) -> None:
        """Wait out any cooldown an earlier 429 already recorded for endpoint.

        Checked pre-emptively before firing a request, so a caller that
        already knows it's cooling down doesn't spend a request to find
        that out again.
        """
        remaining = _rate_limit_wait_remaining(endpoint)
        if remaining <= 0:
            return
        await self._log_and_sleep(
            remaining,
            "Endpoint %s is under a shared rate-limit cooldown from an "
            "earlier request, waiting %.1fs before requesting",
            url,
            remaining,
        )

    async def _request_with_retry(
        self,
        endpoint: str,
        send_request,
        success_statuses: frozenset[int],
        parse_response,
        max_wait: float | None,
    ):
        """Shared GET/POST retry loop: honors the endpoint's shared 429
        cooldown pre-emptively, retries a fresh 429 with backoff up to
        RATE_LIMIT_MAX_RETRIES, and records/clears that shared cooldown
        from what this call itself observes.

        When max_wait is given, the whole call - any pre-emptive wait plus
        any retries - is capped to that many seconds; running out of budget
        is treated like any other failed fetch and never touches the shared
        cooldown, which is real server-side state for whoever asks next.
        """
        url = self.BASE_URL + endpoint
        self.last_rate_limit_retry_after = None

        async def attempt() -> tuple[bool, dict | None]:
            await self._wait_out_shared_cooldown(endpoint, url)
            headers = {}
            retry_attempt = 0
            while True:
                try:
                    headers = {
                        **self._get_headers(),
                        "authorization": f"Bearer {self.jwt_token}",
                    }

                    async with send_request(headers) as response:
                        if response.status == RATE_LIMIT_STATUS:
                            backoff = _rate_limit_backoff(response)
                            _record_rate_limited(endpoint, backoff)
                            self.last_rate_limit_retry_after = backoff

                        delay = _retry_delay_for_response(response, retry_attempt)
                        if delay is None:
                            response.raise_for_status()
                            if response.status in success_statuses:
                                _clear_rate_limit(endpoint)
                                return True, await parse_response(response)

                            _LOGGER.error(
                                "Request to URL %s failed with status code %d",
                                url,
                                response.status,
                            )
                            return False, None

                    # Deliberately kept outside the `async with` above -
                    # moving it back in would hold the connection open for
                    # the whole backoff instead of releasing it first.
                    await self._sleep_before_retry(endpoint, delay, retry_attempt)
                    retry_attempt += 1

                except ClientResponseError as error:
                    # A real HTTP error status came back (e.g. a genuine
                    # 401) - that's not going to resolve itself on a
                    # retry, unlike a connection-level failure below.
                    return (
                        await self.handle_client_error(endpoint, headers, error)
                    ), None

                except (ClientError, asyncio.TimeoutError) as error:
                    if retry_attempt >= TRANSIENT_ERROR_MAX_RETRIES:
                        return (
                            await self.handle_client_error(endpoint, headers, error)
                        ), None
                    retry_attempt += 1
                    await self._log_and_sleep(
                        TRANSIENT_ERROR_BACKOFF_SECONDS,
                        "Connection error on %s, retrying in %.1fs "
                        "(attempt %d/%d): %s",
                        url,
                        TRANSIENT_ERROR_BACKOFF_SECONDS,
                        retry_attempt,
                        TRANSIENT_ERROR_MAX_RETRIES,
                        error,
                    )

        try:
            return await asyncio.wait_for(attempt(), timeout=max_wait)
        except asyncio.TimeoutError:
            return False, None

    async def _get(self, endpoint, max_wait: float | None = None):
        """Helper method to perform GET requests."""
        return await self._request_with_retry(
            endpoint,
            lambda headers: self.session.get(
                self.BASE_URL + endpoint, headers=headers
            ),
            success_statuses=_GET_SUCCESS_STATUSES,
            parse_response=lambda response: response.json(),
            max_wait=max_wait,
        )

    async def _post(self, endpoint, payload, max_wait: float | None = None):
        """Helper method to perform POST requests."""
        return await self._request_with_retry(
            endpoint,
            lambda headers: self.session.post(
                self.BASE_URL + endpoint, json=payload, headers=headers
            ),
            success_statuses=_POST_SUCCESS_STATUSES,
            parse_response=lambda response: response.json(content_type=None),
            max_wait=max_wait,
        )

    async def _login_rejection_reason(self, response) -> str:
        """Return what LK Systems said about a rejected login, safe to log.

        Never raises: the status alone decides that the login was rejected,
        whether or not the explanation can be read.
        """
        try:
            body = await response.text(errors="replace")
        except (ClientError, asyncio.TimeoutError):
            return "could not be read"
        return _loggable_body(body, [self.username, self.password]) or "none given"

    async def login(self):
        """Login to LK systems and get userId"""
        endpoint = "auth/auth/login"
        try:
            payload = {"email": self.username, "password": self.password}
            headers = {**self._get_headers()}
            # Define headers with the encoded credentials
            async with self.session.post(
                self.BASE_URL + endpoint, json=payload, headers=headers
            ) as response:
                if response.status == 200:
                    data = await response.json()
                    self.jwt_token = data.get("accessToken")
                    self.refresh_token = data.get("refreshToken")

                    success, userid_data = await self._get("auth/auth/user")
                    if success:
                        self.userid = userid_data["userId"]
                        return True

                    _LOGGER.error(
                        "Login succeeded but could not obtain the account's "
                        "userid from %sauth/auth/user - if you see this "
                        "repeatedly, a comment on issue #17 with the "
                        "timestamp and whether it happened right after a "
                        "restart/fresh login would help diagnose it.",
                        self.BASE_URL,
                    )
                    return False

                if response.status == 401:
                    _LOGGER.error(
                        "Unauthorized: Check your LK Systems authentication "
                        "credentials. LK Systems' reason: %s",
                        await self._login_rejection_reason(response),
                    )
                    raise InvalidAuth("LK Systems rejected the provided credentials")

                if response.status == RATE_LIMIT_STATUS:
                    _LOGGER.warning(
                        "Rate limited (429) by LK Systems API on login. URL: %s",
                        self.BASE_URL + endpoint,
                    )
                    raise RateLimited("LK Systems rate-limited the login request")

                _LOGGER.error("Unexpected HTTP status code: %s", response.status)
                return False

        except (ClientResponseError, ClientError, asyncio.TimeoutError) as error:
            return await self.handle_client_error(endpoint, headers, error)

    async def get_cubic_secure_measurement(
        self,
        cubic_identity: str,
        force_update=False,
        max_wait: float | None = None,
    ):
        """Fetch Cubic secure measurement"""
        if force_update:
            _LOGGER.debug("Force update from LK API")
            endpoint = f"service/cubic/secure/{cubic_identity}/measurement/1"
        else:
            endpoint = f"service/cubic/secure/{cubic_identity}/measurement/0"
        success, res = await self._get(endpoint, max_wait=max_wait)
        if success:
            self._cubic_secure_measurement = res
            return True
        return False

    @property
    def cubic_secure_measurement(self):
        """Property for Cubic Secure measurement"""
        return self._cubic_secure_measurement

    async def get_cubic_detector_measurement(
        self, detector_identity: str, force_update=False
    ):
        """Fetch Cubic Detector measurement"""
        if force_update:
            _LOGGER.debug("Force update from LK API")
            endpoint = f"service/cubic/detector/{detector_identity}/measurement/1"
        else:
            endpoint = f"service/cubic/detector/{detector_identity}/measurement/0"
        success, res = await self._get(endpoint)
        if success:
            self._cubic_detector_measurement = res
            return True
        return False

    @property
    def cubic_detector_measurement(self):
        """Property for Cubic Detector measurement"""
        return self._cubic_detector_measurement

    async def get_user_structure(self):
        """Fetch user structure"""
        endpoint = f"service/users/user/{self.userid}/structure/1"
        success, res = await self._get(endpoint)
        if success:
            if not res:
                # Accounts with no devices/realestates registered get back
                # an empty list rather than a missing structure.
                _LOGGER.warning(
                    "User structure response was empty - account has no "
                    "devices or realestates registered"
                )
                self._user_structure = None
                return False
            # The response is a list of every realestate on the account,
            # not just one - keep all of them so devices registered under
            # a second property aren't dropped.
            self._user_structure = res
            return True
        return False

    @property
    def user_structure(self):
        """Property for the account's realestates, each with its own
        devices - a list, since an account can have more than one."""
        return self._user_structure

    def get_arc_hubs_from_structure(self):
        """Extract Arc hub devices from every realestate in the user structure."""
        if not self._user_structure:
            return []

        return [
            machine
            for _, machine in iter_realestate_machines(self._user_structure)
            if (
                machine.get("deviceGroup") == "arc"
                and machine.get("deviceType") == "arc-hub"
                and machine.get("deviceRole") == "arc-hub"
                and machine.get("identity")
            )
        ]

    def extract_devices_from_structure(self):
        """Extract devices from every realestate in the user structure, if available."""
        if not self._user_structure:
            _LOGGER.debug("User structure not yet available, cannot extract devices")
            return None

        try:
            devices = []
            latest_cache_updated = 0

            for realestate, machine in iter_realestate_machines(self._user_structure):
                cache_updated = realestate.get("cacheUpdated", 0)
                latest_cache_updated = max(latest_cache_updated, cache_updated)

                device = _device_from_machine(machine, cache_updated)
                if device is not None:
                    devices.append(device)

            _LOGGER.debug("Extracted %d devices from user structure", len(devices))
            return {
                "devices": devices,
                "cacheUpdated": latest_cache_updated,
            }
        except Exception as err:
            _LOGGER.warning("Error extracting devices from user structure: %s", err)
            return None

    async def get_devices(self):
        """Fetch devices from the API, prioritizing user structure if available."""
        # First try to extract devices from user structure
        if self._user_structure:
            _LOGGER.debug("Using user structure to get initial device information")
            extracted_devices = self.extract_devices_from_structure()
            if extracted_devices and extracted_devices.get("devices"):
                self._devices = extracted_devices
                _LOGGER.debug(
                    "Found %d devices in user structure",
                    len(extracted_devices.get("devices", [])),
                )

                # Identify Arc hubs for later processing
                arc_hubs = self.get_arc_hubs_from_structure()
                if arc_hubs:
                    _LOGGER.debug("Found %d Arc hubs in structure", len(arc_hubs))
                    for hub in arc_hubs:
                        _LOGGER.debug(
                            "Arc hub identified: %s", hub.get("identity", "unknown")
                        )

        # Always try to get detailed device information from the API
        try:
            endpoint = f"service/users/user/{self.userid}/structure/false"

            # Define headers with the JWT token
            headers = {
                **self._get_headers(),
                "authorization": f"Bearer {self.jwt_token}",
            }

            _LOGGER.debug("Fetching detailed device information from API")
            async with self.session.get(
                self.BASE_URL + endpoint, headers=headers
            ) as response:
                response.raise_for_status()
                if response.status == 200:
                    api_response = await response.json()
                    _LOGGER.debug("API response type: %s", type(api_response).__name__)

                    # Handle different response formats (list or dict)
                    if isinstance(api_response, list):
                        # Response is a list, likely containing structures
                        _LOGGER.debug(
                            "API returned a list with %d items", len(api_response)
                        )

                        api_devices = []
                        for realestate, machine in iter_realestate_machines(
                            api_response
                        ):
                            device = _device_from_machine(
                                machine, realestate.get("cacheUpdated", 0)
                            )
                            if device is not None:
                                api_devices.append(device)

                        # Create a dictionary structure
                        api_data = {
                            "devices": api_devices,
                            "cacheUpdated": int(datetime.now().timestamp()),
                        }
                    elif isinstance(api_response, dict) and "devices" in api_response:
                        # Response is already in the expected format
                        api_data = api_response
                    else:
                        _LOGGER.warning(
                            "Unexpected API response format: %s", api_response
                        )
                        # Create an empty structure
                        api_data = {
                            "devices": [],
                            "cacheUpdated": int(datetime.now().timestamp()),
                        }

                    # Merge with existing data or replace if none exists
                    if self._devices and self._devices.get("devices"):
                        # Keep existing devices and add any new ones from API
                        existing_ids = {
                            d.get("mac") for d in self._devices.get("devices", [])
                        }
                        for device in api_data.get("devices", []):
                            if (
                                device.get("mac")
                                and device.get("mac") not in existing_ids
                            ):
                                self._devices["devices"].append(device)
                        # Update cache timestamp
                        self._devices["cacheUpdated"] = api_data.get(
                            "cacheUpdated", self._devices.get("cacheUpdated", 0)
                        )
                    else:
                        self._devices = api_data

                    _LOGGER.debug(
                        "Successfully processed device information, total devices: %d",
                        len(self._devices.get("devices", [])),
                    )
                    return True

                _LOGGER.error(
                    "Obtaining devices data from URL %s failed with status code %d",
                    self.BASE_URL + endpoint,
                    response.status,
                )
                # Even if API call fails, return True if we have devices from structure
                return (
                    self._devices is not None
                    and len(self._devices.get("devices", [])) > 0
                )

        except (ClientResponseError, ClientError, asyncio.TimeoutError) as error:
            # Handle the error but don't immediately return False
            await self.handle_client_error(endpoint, headers, error)
            # Return True if we already have devices from structure
            return (
                self._devices is not None and len(self._devices.get("devices", [])) > 0
            )

    @property
    def devices(self):
        """Property for devices data"""
        return self._devices

    async def get_hub_devices(self, hub_id: str):
        """Fetch devices connected to a specific ARC hub."""
        if not hub_id:
            _LOGGER.warning("Invalid hub ID provided: %s", hub_id)
            return False

        try:
            # Use the correct endpoint for Arc hubs
            endpoint = f"service/arc/hub/{hub_id}/structure/false"

            _LOGGER.debug("Fetching devices for hub %s", hub_id)

            # Define headers with the JWT token
            headers = {
                **self._get_headers(),
                "authorization": f"Bearer {self.jwt_token}",
            }

            async with self.session.get(
                self.BASE_URL + endpoint, headers=headers
            ) as response:
                response.raise_for_status()
                if response.status == 200:
                    self._hub_devices = await response.json()
                    _LOGGER.debug("Successfully fetched data for hub %s", hub_id)
                    return True

                _LOGGER.error(
                    "Obtaining hub devices from URL %s failed with status code %d",
                    self.BASE_URL + endpoint,
                    response.status,
                )
                return False

        except (ClientResponseError, ClientError, asyncio.TimeoutError) as error:
            return await self.handle_client_error(endpoint, headers, error)

    @property
    def hub_devices(self):
        """Property for hub devices data"""
        return self._hub_devices

    async def get_arc_sense_measurement(self, arc_sense_mac: str, force_update=False):
        """Fetch measurement data for a specific Arc Sense device."""
        if not arc_sense_mac:
            _LOGGER.warning("Invalid Arc Sense MAC provided")
            return False

        try:
            endpoint = f"service/arc/sense/{arc_sense_mac}/measurement/"
            endpoint += "true" if force_update else "false"

            # Define headers with the JWT token
            headers = {
                **self._get_headers(),
                "authorization": f"Bearer {self.jwt_token}",
            }

            _LOGGER.debug(
                "Fetching measurement data for Arc Sense device %s", arc_sense_mac
            )

            async with self.session.get(
                self.BASE_URL + endpoint, headers=headers
            ) as response:
                response.raise_for_status()
                if response.status == 200:
                    measurement_data = await response.json()

                    # Update device data with the measurement information
                    if not hasattr(self, "_arc_sense_measurements"):
                        self._arc_sense_measurements = {}

                    self._arc_sense_measurements[arc_sense_mac] = measurement_data
                    return True

                _LOGGER.error(
                    "Obtaining Arc Sense measurement from URL %s failed with status code %d",
                    self.BASE_URL + endpoint,
                    response.status,
                )
                return False

        except (ClientResponseError, ClientError, asyncio.TimeoutError) as error:
            return await self.handle_client_error(endpoint, headers, error)

    async def get_arc_sense_configuration(self, arc_sense_mac: str, force_update=False):
        """Fetch configuration data for a specific Arc Sense device."""
        if not arc_sense_mac:
            _LOGGER.warning("Invalid Arc Sense MAC provided")
            return False

        try:
            endpoint = f"service/arc/sense/{arc_sense_mac}/configuration/"
            endpoint += "true" if force_update else "false"

            # Define headers with the JWT token
            headers = {
                **self._get_headers(),
                "authorization": f"Bearer {self.jwt_token}",
            }

            _LOGGER.debug(
                "Fetching configuration data for Arc Sense device %s", arc_sense_mac
            )

            async with self.session.get(
                self.BASE_URL + endpoint, headers=headers
            ) as response:
                response.raise_for_status()
                if response.status == 200:
                    config_data = await response.json()

                    # Update device data with the configuration information
                    if not hasattr(self, "_arc_sense_configurations"):
                        self._arc_sense_configurations = {}

                    self._arc_sense_configurations[arc_sense_mac] = config_data
                    return True

                _LOGGER.error(
                    "Obtaining Arc Sense configuration from URL %s failed with status code %d",
                    self.BASE_URL + endpoint,
                    response.status,
                )
                return False

        except (ClientResponseError, ClientError, asyncio.TimeoutError) as error:
            return await self.handle_client_error(endpoint, headers, error)

    async def get_device_measurement(self, device_identity: str, force_update=False):
        """Fetch measurement data for a specific device."""
        if not device_identity:
            _LOGGER.warning("Invalid device identity provided")
            return False

        try:
            # Determine endpoint based on device type - if it contains ":" it's likely an Arc device
            if ":" in device_identity:
                endpoint = f"service/arc/sense/{device_identity}/measurement/"
                endpoint += "true" if force_update else "false"
            else:
                # For other device types, might need different endpoints
                # _LOGGER.info("Unknown device type for identity: %s", device_identity)
                return False

            # Define headers with the JWT token
            headers = {
                **self._get_headers(),
                "authorization": f"Bearer {self.jwt_token}",
            }

            # _LOGGER.info("Fetching measurement data for device %s", device_identity)

            async with self.session.get(
                self.BASE_URL + endpoint, headers=headers
            ) as response:
                response.raise_for_status()
                if response.status == 200:
                    self._device_measurements[device_identity] = await response.json()
                    # _LOGGER.info(
                    #    "Successfully obtained measurements for device %s",
                    #    device_identity,
                    # )
                    return True

                _LOGGER.error(
                    "Obtaining device measurement from URL %s failed with status code %d",
                    self.BASE_URL + endpoint,
                    response.status,
                )
                return False

        except (ClientResponseError, ClientError, asyncio.TimeoutError) as error:
            return await self.handle_client_error(endpoint, headers, error)

    async def get_device_configuration(self, device_identity: str, force_update=False):
        """Fetch configuration data for a specific device."""
        if not device_identity:
            _LOGGER.warning("Invalid device identity provided")
            return False

        try:
            # Determine endpoint based on device type - if it contains ":" it's likely an Arc device
            if ":" in device_identity:
                endpoint = f"service/arc/sense/{device_identity}/configuration/"
                endpoint += "true" if force_update else "false"
            else:
                # For other device types, might need different endpoints
                _LOGGER.warning("Unknown device type for identity: %s", device_identity)
                return False

            # Define headers with the JWT token
            headers = {
                **self._get_headers(),
                "authorization": f"Bearer {self.jwt_token}",
            }

            _LOGGER.debug("Fetching configuration data for device %s", device_identity)

            async with self.session.get(
                self.BASE_URL + endpoint, headers=headers
            ) as response:
                response.raise_for_status()
                if response.status == 200:
                    self._device_configurations[device_identity] = await response.json()
                    return True

                _LOGGER.error(
                    "Obtaining device configuration from URL %s failed with status code %d",
                    self.BASE_URL + endpoint,
                    response.status,
                )
                return False

        except (ClientResponseError, ClientError, asyncio.TimeoutError) as error:
            return await self.handle_client_error(endpoint, headers, error)

    async def get_device_title(self, device_identity: str, force_update=False):
        """Fetch title information for a specific device."""
        if not device_identity:
            _LOGGER.warning("Invalid device identity provided")
            return False

        try:
            endpoint = f"service/devices/device/{device_identity}/title/"
            endpoint += "true" if force_update else "false"

            # Define headers with the JWT token
            headers = {
                **self._get_headers(),
                "authorization": f"Bearer {self.jwt_token}",
            }

            _LOGGER.debug("Fetching title data for device %s", device_identity)

            async with self.session.get(
                self.BASE_URL + endpoint, headers=headers
            ) as response:
                response.raise_for_status()
                if response.status == 200:
                    if not hasattr(self, "_device_titles"):
                        self._device_titles = {}

                    self._device_titles[device_identity] = await response.json()
                    return True

                _LOGGER.error(
                    "Obtaining device title from URL %s failed with status code %d",
                    self.BASE_URL + endpoint,
                    response.status,
                )
                return False

        except (ClientResponseError, ClientError, asyncio.TimeoutError) as error:
            return await self.handle_client_error(endpoint, headers, error)

    async def set_device_temperature(self, device_identity: str, temperature: float):
        """Set the desired temperature for a device.

        Args:
            device_identity: The device identity (MAC address for arc devices)
            temperature: The desired temperature in Celsius

        Returns:
            bool: True if successful, False otherwise
        """
        if not device_identity:
            _LOGGER.warning("Invalid device identity provided")
            return False

        # Calculate the temperature value (multiply by 10 to convert to the format used by LK Systems)
        temp_value = int(temperature * 10)

        try:
            # For Arc devices, use the specific endpoint
            if ":" in device_identity:
                # First fetch current data
                if not await self.get_device_measurement(
                    device_identity, force_update=True
                ):
                    _LOGGER.error(
                        "Failed to get current device measurement before setting temperature"
                    )
                    return False

                # Get the current data to preserve other fields
                current_data = self._device_measurements.get(device_identity, {})
                if not current_data:
                    _LOGGER.error(
                        "No current measurement data available for device %s",
                        device_identity,
                    )
                    return False

                # Create a copy of the current data and update the desired temperature
                update_data = current_data.copy()
                update_data["desiredTemperature"] = temp_value

                # Send the updated data to the device
                endpoint = f"service/arc/sense/{device_identity}/measurement/true"

                # Define headers with the JWT token
                headers = {
                    **self._get_headers(),
                    "authorization": f"Bearer {self.jwt_token}",
                }

                _LOGGER.debug(
                    "Setting temperature for device %s to %.1f°C (%d)",
                    device_identity,
                    temperature,
                    temp_value,
                )

                async with self.session.post(
                    self.BASE_URL + endpoint, json=update_data, headers=headers
                ) as response:
                    response.raise_for_status()
                    if response.status == 200:
                        # Update our local copy with the new data
                        self._device_measurements[
                            device_identity
                        ] = await response.json()
                        return True

                    _LOGGER.error(
                        "Setting temperature for device %s failed with status code %d",
                        device_identity,
                        response.status,
                    )
                    return False
            else:
                # For other device types, you might need different endpoints
                _LOGGER.error(
                    "Unsupported device type for setting temperature: %s",
                    device_identity,
                )
                return False

        except (ClientResponseError, ClientError, asyncio.TimeoutError) as error:
            return await self.handle_client_error(endpoint, headers, error)

    async def set_thermostat_temperature(self, device_id, temperature):
        """Set thermostat temperature through the Device Control API.

        Args:
            device_id: The device identity (MAC or unique ID)
            temperature: The temperature value in tenths of a degree (e.g. 215 = 21.5°C)

        Returns:
            Result dictionary containing success status and any response data
        """
        endpoint = f"control/arc/sense/{device_id}/temperature"
        _LOGGER.debug("Setting thermostat %s to temperature %s", device_id, temperature)

        success, response_data = await self._post(endpoint, {"temperature": temperature})
        if not success:
            return {
                "success": False,
                "data": None,
                "error": f"Request to {self.BASE_URL + endpoint} failed",
            }
        return {"success": True, "data": response_data, "error": None}

    @property
    def arc_sense_measurements(self):
        """Property for Arc Sense measurement data."""
        return getattr(self, "_arc_sense_measurements", {})

    @property
    def arc_sense_configurations(self):
        """Property for Arc Sense configuration data."""
        return getattr(self, "_arc_sense_configurations", {})

    @property
    def device_measurements(self):
        """Property for device measurement data."""
        return self._device_measurements

    @property
    def device_configurations(self):
        """Property for device configuration data."""
        return self._device_configurations

    @property
    def device_titles(self):
        """Property for device title data."""
        return getattr(self, "_device_titles", {})

    async def get_cubic_secure_configuration(
        self,
        cubic_identity: str,
        force_update=False,
        max_wait: float | None = None,
    ):
        """Fetch Cubic secure configuration"""
        if force_update:
            _LOGGER.debug("Force update from LK API")
            endpoint = f"service/cubic/secure/{cubic_identity}/configuration/1"
        else:
            endpoint = f"service/cubic/secure/{cubic_identity}/configuration/0"

        success, data = await self._get(endpoint, max_wait=max_wait)
        if success:
            self._cubic_secure_configuration = data
            return True
        return False

    @property
    def cubic_secure_configuration(self):
        """Property for Cubic Secure measurement"""
        return self._cubic_secure_configuration

    async def get_cubic_detector_configuration(
        self, detector_identity: str, force_update=False
    ):
        """Fetch Cubic Detector configuration"""
        if force_update:
            _LOGGER.debug("Force update from LK API")
            endpoint = f"service/cubic/detector/{detector_identity}/configuration/1"
        else:
            endpoint = f"service/cubic/detector/{detector_identity}/configuration/0"

        success, data = await self._get(endpoint)
        if success:
            self._cubic_detector_configuration = data
            return True
        return False

    @property
    def cubic_detector_configuration(self):
        """Property for Cubic Detector configuration"""
        return self._cubic_detector_configuration

    async def get_cubic_secure_pressure_test_reports(self, cubic_identity: str):
        """Fetch Cubic secure pressure test reports"""
        endpoint = f"service/cubic/secure/{cubic_identity}/pressure-test-reports/1"
        success, data = await self._get(endpoint)
        if success:
            self._cubic_secure_pressure_test_reports = data
            return True
        return False

    @property
    def cubic_secure_pressure_test_reports(self):
        """Property for Cubic Secure pressure test reports"""
        return self._cubic_secure_pressure_test_reports

    async def get_cubic_secure_structure(self, cubic_identity: str):
        """Fetch Cubic secure structure"""
        endpoint = f"service/cubic/secure/{cubic_identity}/structure/1"
        success, data = await self._get(endpoint)
        if success:
            self._cubic_secure_structure = data
            return True
        return False

    @property
    def cubic_secure_structure(self):
        """Property for Cubic Secure pressure test reports"""
        return self._cubic_secure_structure

    async def get_cubic_secure_pressure_test_schedule(self, cubic_identity: str):
        """Fetch Cubic secure structure"""
        endpoint = f"control/cubic/secure/{cubic_identity}/pressure-reports/time"
        success, data = await self._get(endpoint)
        if success:
            self._cubic_secure_pressure_test_schedule = data
            return True
        return False

    @property
    def cubic_secure_pressure_test_schedule(self):
        """Property for Cubic Secure pressure test schedule"""
        return self._cubic_secure_pressure_test_schedule

    async def cubic_secure_close_valve(self, cubic_identity: str):
        """Close valve"""
        endpoint = f"control/cubic/secure/{cubic_identity}/valve/close"
        payload = {}
        success, res = await self._post(endpoint, payload)
        if success:
            return True
        return False

    async def cubic_secure_open_valve(self, cubic_identity: str):
        """Open valve"""
        endpoint = f"control/cubic/secure/{cubic_identity}/valve/open"
        payload = {}
        success, res = await self._post(endpoint, payload)
        if success:
            return True
        return False

    async def cubic_secure_acknowledge_alarm(self, cubic_identity: str) -> bool:
        """Acknowledge the device's leak alarm, as the MyLK app or one press
        of the unit's WATER ON/OFF button does. Per LK's manual this also
        resets every ongoing leak detection."""
        endpoint = f"control/cubic/{cubic_identity}/acknowledge-alarm"
        success, _ = await self._post(endpoint, {})
        return success

    async def cubic_secure_pause_leak_detection(
        self, cubic_identity: str, seconds: int = 3600
    ):
        """Pause leak detection for a specified number of seconds (default is 3600 seconds = 1 hour)"""
        endpoint = f"control/cubic/{cubic_identity}/disable-leak-detection"
        payload = {"seconds": seconds}
        success, res = await self._post(endpoint, payload)
        if success:
            return True
        return False

    async def cubic_secure_set_pressure_test_schedule(
        self, cubic_identity: str, hour: int = 4, minute: int = 0
    ):
        """Set pressure test schedule"""
        endpoint = f"control/cubic/secure/{cubic_identity}/pressure-reports/time"
        payload = {"hour": hour, "minute": minute}
        success, res = await self._post(endpoint, payload)
        if success:
            return True
        return False

    async def cubic_secure_set_thresholds(
        self, cubic_identity: str, threshold: LKThresholds
    ):
        """Set leak-detection thresholds"""
        endpoint = f"control/cubic/secure/{cubic_identity}/thresholds"
        payload = threshold
        success, res = await self._post(endpoint, payload)
        if success:
            return True
        return False
