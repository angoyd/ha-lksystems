"""Tests for is_token_valid() and LKSystemCoordinator in __init__.py.

The LK Systems API client itself (pylksystems) is mocked out via
FakeLKSystemsManager (see conftest.py) - these tests are only concerned
with the coordinator's own logic: building the response structure from
whatever the client returns, token caching, and error handling.
"""

from __future__ import annotations

import asyncio
import base64
import json
import logging
import time
import typing
from datetime import timedelta
from unittest.mock import AsyncMock, patch

import pytest
from homeassistant.const import CONF_PASSWORD, CONF_USERNAME
from homeassistant.exceptions import ConfigEntryAuthFailed
from homeassistant.helpers import issue_registry as ir
from homeassistant.helpers.update_coordinator import UpdateFailed
from homeassistant.util import dt as dt_util
from pytest_homeassistant_custom_component.common import (
    MockConfigEntry,
    async_fire_time_changed,
)

from custom_components.lksystems import (
    TOKEN_STORAGE,
    LkCubicDeviceData,
    LKSystemCoordinator,
    LkStructureMachine,
    cubic_secure_latest_pressure_test_report,
    is_token_valid,
)
from custom_components.lksystems.const import (
    CONF_UPDATE_INTERVAL,
    DEFAULT_UPDATE_INTERVAL,
    DOMAIN,
    LEAK_DETECTION_EXPIRY_MAX_RETRY_SECONDS,
    LEAK_DETECTION_EXPIRY_RETRY_INTERVAL_SECONDS,
    LEAK_DETECTION_LOCAL_WRITE_GRACE_SECONDS,
    PAUSE_LEAK_DETECTION_MIN_SECONDS,
    PRESSURE_TEST_RESULT_INITIAL_DELAY_SECONDS,
    PRESSURE_TEST_RESULT_MAX_RETRY_SECONDS,
    PRESSURE_TEST_RESULT_RETRY_INTERVAL_SECONDS,
    VALVE_ACTION_MAX_RETRY_SECONDS,
    VALVE_ACTION_RETRY_INTERVAL_SECONDS,
)
from custom_components.lksystems.repairs import _issue_id

from .conftest import (
    CUBIC_IDENTITY,
    CUBIC_IDENTITY_2,
    CUBIC_IDENTITY_3,
    HUB_CHILD_MAC,
    HUB_CHILD_MAC_2,
    HUB_IDENTITY,
    HUB_IDENTITY_2,
    SENSOR_MAC,
    SENSOR_MAC_2,
    THERMOSTAT_MAC,
    THERMOSTAT_MAC_2,
    build_cubic_configuration,
    build_live_config_without_mute_leak,
    build_pressure_test_report,
    get_issue,
    setup_entry,
    tiny_valve_retry_timings,
)


def _make_token(expires_in_seconds: float) -> str:
    """Build a JWT-shaped (but unsigned) token with a controllable exp claim.

    is_token_valid() never checks the signature, only the middle segment.
    """
    exp = dt_util.utcnow().timestamp() + expires_in_seconds
    payload = base64.b64encode(json.dumps({"exp": exp}).encode()).rstrip(b"=").decode()
    return f"header.{payload}.signature"


def _patch_manager(manager):
    return patch("custom_components.lksystems.LKSystemsManager", return_value=manager)


@pytest.fixture(autouse=True)
def _clear_token_storage():
    """TOKEN_STORAGE is a module-level global - keep tests isolated."""
    TOKEN_STORAGE.clear()
    yield
    TOKEN_STORAGE.clear()


class TestLkCubicDeviceDataTyping:
    def test_machine_info_field_uses_correctly_spelled_machine_type(self):
        assert (
            typing.get_type_hints(LkCubicDeviceData)["machine_info"]
            is LkStructureMachine
        )


class TestIsTokenValid:
    def test_none_and_empty_are_invalid(self):
        assert is_token_valid(None) is False
        assert is_token_valid("") is False

    def test_malformed_token_is_invalid(self):
        assert is_token_valid("not-a-jwt") is False

    def test_unparsable_payload_is_invalid(self):
        assert is_token_valid("a.b.c") is False

    def test_future_expiry_is_valid(self):
        assert is_token_valid(_make_token(3600)) is True

    def test_past_expiry_is_invalid(self):
        assert is_token_valid(_make_token(-3600)) is False

    def test_expiry_within_five_minute_margin_is_invalid(self):
        # is_token_valid requires more than 5 minutes of remaining validity.
        assert is_token_valid(_make_token(60)) is False


def _make_entry(hass, update_interval=None):
    data = {CONF_USERNAME: "user@example.com", CONF_PASSWORD: "hunter2"}
    if update_interval is not None:
        data[CONF_UPDATE_INTERVAL] = update_interval
    entry = MockConfigEntry(domain=DOMAIN, data=data)
    entry.add_to_hass(hass)
    return entry


class TestCoordinatorConstruction:
    async def test_uses_configured_update_interval(self, hass):
        entry = _make_entry(hass, update_interval=15)
        coordinator = LKSystemCoordinator(hass, entry)
        assert coordinator.update_interval == timedelta(minutes=15)

    async def test_defaults_to_default_update_interval(self, hass):
        entry = _make_entry(hass)
        coordinator = LKSystemCoordinator(hass, entry)
        assert coordinator.update_interval == timedelta(
            minutes=DEFAULT_UPDATE_INTERVAL
        )

    async def test_construction_does_not_log_above_debug(self, hass, caplog):
        # Setting up the coordinator's update interval is routine, expected
        # behaviour on every startup/reload - it shouldn't show up in a
        # user's log unless they've turned on debug logging.
        entry = _make_entry(hass)

        with caplog.at_level(
            logging.WARNING, logger="custom_components.lksystems"
        ):
            LKSystemCoordinator(hass, entry)

        assert caplog.records == []


class TestUpdateOptions:
    async def test_changing_update_interval_does_not_log_above_info(
        self, hass, fake_manager, caplog
    ):
        # Changing the update interval via the options flow is a routine,
        # user-initiated action - it shouldn't show up in a user's log
        # unless they've turned on debug logging.
        entry = await setup_entry(hass, fake_manager)

        with _patch_manager(fake_manager):
            hass.config_entries.async_update_entry(
                entry, options={CONF_UPDATE_INTERVAL: 30}
            )
            await hass.async_block_till_done()

        # The reload itself logs plenty at debug/info (entity registry
        # writes, platform loading) - only a WARNING+ from our own
        # integration would mean this routine, user-initiated change is
        # being over-logged.
        lksystems_warnings = [
            record
            for record in caplog.records
            if record.name.startswith("custom_components.lksystems")
            and record.levelno >= logging.WARNING
        ]
        assert lksystems_warnings == []


class TestLastSuccessfulCloudFetch:
    """Restoring entity state across a restart needs a per-update
    timestamp to judge whether a restored value is still fresh enough to
    show."""

    async def test_last_successful_cloud_fetch_starts_none(self, hass):
        entry = _make_entry(hass)
        coordinator = LKSystemCoordinator(hass, entry)
        assert coordinator.last_successful_cloud_fetch is None


class TestLastSuccessfulCloudFetch:
    """Restoring entity state across a restart needs a per-update
    timestamp to judge whether a restored value is still fresh enough to
    show."""

    async def test_successful_update_sets_the_timestamp(self, hass, fake_manager):
        entry = _make_entry(hass)
        coordinator = LKSystemCoordinator(hass, entry)

        before = dt_util.utcnow()
        with _patch_manager(fake_manager):
            await coordinator._async_update_data()
        after = dt_util.utcnow()

        assert coordinator.last_successful_cloud_fetch is not None
        assert before <= coordinator.last_successful_cloud_fetch <= after

    async def test_failed_update_does_not_clear_a_prior_timestamp(
        self, hass, fake_manager
    ):
        entry = _make_entry(hass)
        coordinator = LKSystemCoordinator(hass, entry)
        with _patch_manager(fake_manager):
            await coordinator._async_update_data()
        first_fetch_time = coordinator.last_successful_cloud_fetch

        fake_manager.get_user_structure_result = False
        with _patch_manager(fake_manager):
            with pytest.raises(UpdateFailed):
                await coordinator._async_update_data()

        assert coordinator.last_successful_cloud_fetch == first_fetch_time


class TestAsyncUpdateData:
    async def test_missing_credentials_raises_auth_failed(self, hass):
        entry = MockConfigEntry(domain=DOMAIN, data={})
        entry.add_to_hass(hass)
        coordinator = LKSystemCoordinator(hass, entry)

        with pytest.raises(ConfigEntryAuthFailed):
            await coordinator._async_update_data()

    async def test_transient_login_failure_raises_update_failed(
        self, hass, fake_manager
    ):
        # login_result = False simulates every login-flow failure other
        # than a genuine credential rejection (connection errors, a failed
        # userid lookup) - none of those prove the password is wrong, so
        # they shouldn't force the user through a reauth prompt.
        fake_manager.login_result = False
        entry = _make_entry(hass)
        coordinator = LKSystemCoordinator(hass, entry)

        with _patch_manager(fake_manager):
            with pytest.raises(UpdateFailed):
                await coordinator._async_update_data()

    async def test_credential_rejection_raises_auth_failed(self, hass, fake_manager):
        fake_manager.login_raises_invalid_auth = True
        entry = _make_entry(hass)
        coordinator = LKSystemCoordinator(hass, entry)

        with _patch_manager(fake_manager):
            with pytest.raises(ConfigEntryAuthFailed):
                await coordinator._async_update_data()

    async def test_get_user_structure_failure_raises_update_failed(
        self, hass, fake_manager
    ):
        fake_manager.get_user_structure_result = False
        entry = _make_entry(hass)
        coordinator = LKSystemCoordinator(hass, entry)

        with _patch_manager(fake_manager):
            with pytest.raises(UpdateFailed):
                await coordinator._async_update_data()

    async def test_builds_full_structure_from_client_data(self, hass, fake_manager):
        entry = _make_entry(hass)
        coordinator = LKSystemCoordinator(hass, entry)

        with _patch_manager(fake_manager):
            data = await coordinator._async_update_data()

        assert len(data["realestates"]) == 1
        assert data["realestates"][0]["realestateId"] == "realestate-1"

        # Cubic Secure device
        cubic_device = data["cubic_devices"][CUBIC_IDENTITY]
        assert cubic_device["machine_info"]["identity"] == CUBIC_IDENTITY
        assert cubic_device["last_measurement"]["volumeTotal"] == 45000
        assert cubic_device["configuration"]["valveState"] == "open"

        # Standalone Arc devices (thermostat + plain sensor)
        macs = {d.get("mac") for d in data["devices"]}
        assert THERMOSTAT_MAC in macs
        assert SENSOR_MAC in macs
        thermostat_device = next(
            d for d in data["devices"] if d.get("mac") == THERMOSTAT_MAC
        )
        assert thermostat_device["measurement"]["desiredTemperature"] == 215

        # Hub + its child device
        assert HUB_IDENTITY in data["hub_data"]
        hub_macs = {
            d.get("mac") for d in data["hub_data"][HUB_IDENTITY]["devices"]
        }
        assert HUB_CHILD_MAC in hub_macs

    async def test_valid_stored_token_skips_login(self, hass, fake_manager):
        entry = _make_entry(hass)
        coordinator = LKSystemCoordinator(hass, entry)
        TOKEN_STORAGE[entry.entry_id] = {
            "jwt": _make_token(3600),
            "refresh": "stored-refresh",
            "userid": "stored-user",
        }

        with _patch_manager(fake_manager):
            await coordinator._async_update_data()

        assert ("login",) not in fake_manager.calls

    async def test_expired_stored_token_triggers_login(self, hass, fake_manager):
        entry = _make_entry(hass)
        coordinator = LKSystemCoordinator(hass, entry)
        TOKEN_STORAGE[entry.entry_id] = {
            "jwt": _make_token(-3600),
            "refresh": "stored-refresh",
            "userid": "stored-user",
        }

        with _patch_manager(fake_manager):
            await coordinator._async_update_data()

        assert ("login",) in fake_manager.calls
        assert TOKEN_STORAGE[entry.entry_id]["jwt"] == "fake-jwt-token"


class TestUserIdSurvivesTokenReuse:
    """Every poll addresses the account by its user id, so a session that
    skips login by reusing a stored token must get the user id with it -
    whichever kind of session did the login."""

    async def test_poll_reuses_user_id_from_a_one_off_login(self, hass, fake_manager):
        coordinator = LKSystemCoordinator(hass, _make_entry(hass))
        fake_manager.login_jwt_token = _make_token(3600)

        with _patch_manager(fake_manager):
            async with coordinator._authenticated_client():
                pass
            fake_manager.forget_session()
            await coordinator._async_update_data()

        assert fake_manager.calls.count(("login",)) == 1
        assert fake_manager.userid == "fake-user-id"

    async def test_one_off_client_reuses_user_id_from_a_poll(self, hass, fake_manager):
        coordinator = LKSystemCoordinator(hass, _make_entry(hass))
        fake_manager.login_jwt_token = _make_token(3600)

        with _patch_manager(fake_manager):
            await coordinator._async_update_data()
            fake_manager.forget_session()
            async with coordinator._authenticated_client() as client:
                assert client.userid == "fake-user-id"

        assert fake_manager.calls.count(("login",)) == 1


class TestRepairIssues:
    """A failed update should surface as a repair issue instead of only a
    log line - auth failures immediately (HA's own reauth flow already
    treats them as non-transient), fetch failures only after
    CONSECUTIVE_FAILURE_THRESHOLD in a row (a single failure is routine and
    resolves on its own via the next scheduled poll)."""

    async def test_auth_failure_raises_a_repair_issue(self, hass):
        entry = MockConfigEntry(domain=DOMAIN, data={})
        entry.add_to_hass(hass)
        coordinator = LKSystemCoordinator(hass, entry)

        with pytest.raises(ConfigEntryAuthFailed):
            await coordinator._async_update_data()

        assert get_issue(hass, _issue_id("auth_failed", entry.entry_id)) is not None
        # Counts toward the same streak a fetch failure does - entities'
        # own available property gates on it too, so a transient auth
        # hiccup (confirmed intermittently against the real API) doesn't
        # flap every entity unavailable and back on its own.
        assert coordinator._consecutive_failures == 1

    async def test_successful_update_clears_the_auth_failed_issue(
        self, hass, fake_manager
    ):
        entry = _make_entry(hass)
        coordinator = LKSystemCoordinator(hass, entry)
        ir.async_create_issue(
            hass,
            DOMAIN,
            _issue_id("auth_failed", entry.entry_id),
            is_fixable=False,
            severity=ir.IssueSeverity.ERROR,
            translation_key="auth_failed",
        )

        with _patch_manager(fake_manager):
            await coordinator._async_update_data()

        assert get_issue(hass, _issue_id("auth_failed", entry.entry_id)) is None

    async def test_single_fetch_failure_does_not_raise_a_persistent_issue(
        self, hass, fake_manager
    ):
        fake_manager.get_user_structure_result = False
        entry = _make_entry(hass)
        coordinator = LKSystemCoordinator(hass, entry)

        with _patch_manager(fake_manager):
            with pytest.raises(UpdateFailed):
                await coordinator._async_update_data()

        assert (
            get_issue(hass, _issue_id("persistent_update_failure", entry.entry_id))
            is None
        )

    async def test_consecutive_fetch_failures_raise_a_persistent_issue(
        self, hass, fake_manager
    ):
        fake_manager.get_user_structure_result = False
        entry = _make_entry(hass)
        coordinator = LKSystemCoordinator(hass, entry)

        with _patch_manager(fake_manager):
            for _ in range(3):
                with pytest.raises(UpdateFailed):
                    await coordinator._async_update_data()

        assert (
            get_issue(hass, _issue_id("persistent_update_failure", entry.entry_id))
            is not None
        )

    async def test_successful_update_after_failures_clears_the_persistent_issue(
        self, hass, fake_manager
    ):
        fake_manager.get_user_structure_result = False
        entry = _make_entry(hass)
        coordinator = LKSystemCoordinator(hass, entry)

        with _patch_manager(fake_manager):
            for _ in range(3):
                with pytest.raises(UpdateFailed):
                    await coordinator._async_update_data()

        fake_manager.get_user_structure_result = True
        with _patch_manager(fake_manager):
            await coordinator._async_update_data()

        assert (
            get_issue(hass, _issue_id("persistent_update_failure", entry.entry_id))
            is None
        )


class TestCubicFetchFailureFallback:
    """A failure partway through fetching the cubic measurement/configuration
    used to leave "cubic_last_measurement"/"cubic_configuration" out of the
    returned data entirely, since the keys are only assigned after the calls
    that can raise. sensor.py indexes both keys directly, so every cubic
    sensor crashed with a KeyError while Home Assistant was adding it.
    """

    async def test_configuration_fetch_failure_still_yields_both_keys(
        self, hass, fake_manager
    ):
        fake_manager.get_cubic_secure_configuration = AsyncMock(
            side_effect=RuntimeError("boom")
        )
        entry = _make_entry(hass)
        coordinator = LKSystemCoordinator(hass, entry)

        with _patch_manager(fake_manager):
            data = await coordinator._async_update_data()

        cubic_device = data["cubic_devices"][CUBIC_IDENTITY]
        assert "last_measurement" in cubic_device
        assert "configuration" in cubic_device
        assert cubic_device["configuration"] is None
        await coordinator.async_shutdown()  # cancel the deferred refresh this scheduled

    async def test_configuration_fetch_failure_falls_back_to_previous_data(
        self, hass, fake_manager
    ):
        entry = _make_entry(hass)
        coordinator = LKSystemCoordinator(hass, entry)

        with _patch_manager(fake_manager):
            good_data = await coordinator._async_update_data()
        coordinator.async_set_updated_data(good_data)

        fake_manager.get_cubic_secure_configuration = AsyncMock(
            side_effect=RuntimeError("boom")
        )
        with _patch_manager(fake_manager):
            data = await coordinator._async_update_data()

        assert (
            data["cubic_devices"][CUBIC_IDENTITY]["configuration"]
            == good_data["cubic_devices"][CUBIC_IDENTITY]["configuration"]
        )


class TestCubicConfigurationStalenessForceFetch:

    async def test_preserves_mute_leak_across_a_staleness_triggered_force_fetch(
        self, hass, fake_manager
    ):
        entry = _make_entry(hass)
        coordinator = LKSystemCoordinator(hass, entry)

        stale_cache_updated = (
            int(time.time()) - int(coordinator.update_interval.total_seconds()) - 60
        )
        cached_config = build_cubic_configuration(mute_leak=1200)
        cached_config["cacheUpdated"] = stale_cache_updated
        fake_manager.cubic_configurations_cached_by_device[CUBIC_IDENTITY] = (
            cached_config
        )

        fake_manager.cubic_configurations_by_device[CUBIC_IDENTITY] = (
            build_live_config_without_mute_leak()
        )

        with _patch_manager(fake_manager):
            data = await coordinator._async_update_data()

        assert (
            data["cubic_devices"][CUBIC_IDENTITY]["configuration"]["muteLeak"] == 1200
        )
        await coordinator.async_shutdown()  # cancel the expiry check this adopted

    async def test_preserves_any_field_missing_from_the_live_response(
        self, hass, fake_manager
    ):
        """Not just muteLeak - any key the cached response carries that the
        live/bypass one omits should survive the merge."""
        entry = _make_entry(hass)
        coordinator = LKSystemCoordinator(hass, entry)

        stale_cache_updated = (
            int(time.time()) - int(coordinator.update_interval.total_seconds()) - 60
        )
        cached_config = build_cubic_configuration(mute_leak=1200)
        cached_config["cacheUpdated"] = stale_cache_updated
        cached_config["pairingCode"] = "abc123"
        fake_manager.cubic_configurations_cached_by_device[CUBIC_IDENTITY] = (
            cached_config
        )

        fake_manager.cubic_configurations_by_device[CUBIC_IDENTITY] = (
            build_live_config_without_mute_leak()
        )

        with _patch_manager(fake_manager):
            data = await coordinator._async_update_data()

        assert (
            data["cubic_devices"][CUBIC_IDENTITY]["configuration"]["pairingCode"]
            == "abc123"
        )
        await coordinator.async_shutdown()  # cancel the expiry check this adopted


class TestMultipleCubicSecureDevices:
    """Two Cubic Secure devices registered under the same property used to
    stomp on each other, since the coordinator kept a single unkeyed slot
    for machine_info/last_measurement/configuration instead of one per
    device identity.
    """

    async def test_both_devices_keep_their_own_machine_info(
        self, hass, fake_manager_with_two_cubic_devices
    ):
        entry = _make_entry(hass)
        coordinator = LKSystemCoordinator(hass, entry)

        with _patch_manager(fake_manager_with_two_cubic_devices):
            data = await coordinator._async_update_data()

        assert set(data["cubic_devices"]) == {CUBIC_IDENTITY, CUBIC_IDENTITY_2}
        assert (
            data["cubic_devices"][CUBIC_IDENTITY]["machine_info"]["zone"]["zoneName"]
            == "Utility Room"
        )
        assert (
            data["cubic_devices"][CUBIC_IDENTITY_2]["machine_info"]["zone"][
                "zoneName"
            ]
            == "Garage"
        )

    async def test_both_devices_keep_their_own_measurement_and_configuration(
        self, hass, fake_manager_with_two_cubic_devices
    ):
        entry = _make_entry(hass)
        coordinator = LKSystemCoordinator(hass, entry)

        with _patch_manager(fake_manager_with_two_cubic_devices):
            data = await coordinator._async_update_data()

        first = data["cubic_devices"][CUBIC_IDENTITY]
        second = data["cubic_devices"][CUBIC_IDENTITY_2]

        assert first["last_measurement"]["volumeTotal"] == 45000
        assert second["last_measurement"]["volumeTotal"] == 99000
        assert first["configuration"]["valveState"] == "open"
        assert second["configuration"]["valveState"] == "closed"


class TestMultipleRealestates:
    """Devices split across two realestates on one account used to lose the
    second realestate entirely, since get_user_structure() indexed into the
    API's response array with res[0] instead of keeping every entry.
    """

    async def test_devices_from_both_realestates_are_present(
        self, hass, fake_manager_with_two_realestates
    ):
        entry = _make_entry(hass)
        coordinator = LKSystemCoordinator(hass, entry)

        with _patch_manager(fake_manager_with_two_realestates):
            data = await coordinator._async_update_data()

        assert set(data["cubic_devices"]) == {CUBIC_IDENTITY, CUBIC_IDENTITY_3}
        assert set(data["hub_data"]) == {HUB_IDENTITY, HUB_IDENTITY_2}
        assert {THERMOSTAT_MAC, THERMOSTAT_MAC_2} <= set(data["device_details"])
        assert {SENSOR_MAC, SENSOR_MAC_2} <= set(data["device_details"])

    async def test_each_realestates_own_devices_keep_their_own_data(
        self, hass, fake_manager_with_two_realestates
    ):
        entry = _make_entry(hass)
        coordinator = LKSystemCoordinator(hass, entry)

        with _patch_manager(fake_manager_with_two_realestates):
            data = await coordinator._async_update_data()

        first_cubic = data["cubic_devices"][CUBIC_IDENTITY]
        second_cubic = data["cubic_devices"][CUBIC_IDENTITY_3]
        assert first_cubic["machine_info"]["zone"]["zoneName"] == "Utility Room"
        assert second_cubic["machine_info"]["zone"]["zoneName"] == "Basement"
        assert first_cubic["last_measurement"]["volumeTotal"] == 45000
        assert second_cubic["last_measurement"]["volumeTotal"] == 77000

        assert (
            data["device_details"][THERMOSTAT_MAC]["measurement"]["currentTemperature"]
            == 205
        )
        assert (
            data["device_details"][THERMOSTAT_MAC_2]["measurement"][
                "currentTemperature"
            ]
            == 175
        )

        assert data["hub_data"][HUB_IDENTITY]["devices"][0]["mac"] == HUB_CHILD_MAC
        assert (
            data["hub_data"][HUB_IDENTITY_2]["devices"][0]["mac"] == HUB_CHILD_MAC_2
        )


class TestForceDeviceUpdate:
    async def test_success_updates_stored_data(self, hass, fake_manager):
        entry = _make_entry(hass)
        coordinator = LKSystemCoordinator(hass, entry)

        with _patch_manager(fake_manager):
            data = await coordinator._async_update_data()
        coordinator.async_set_updated_data(data)

        fake_manager.measurements_by_device[THERMOSTAT_MAC] = {
            **fake_manager.measurements_by_device[THERMOSTAT_MAC],
            "currentTemperature": 250,
        }

        with _patch_manager(fake_manager):
            result = await coordinator.force_device_update(THERMOSTAT_MAC)

        assert result is True
        assert (
            coordinator.data["device_details"][THERMOSTAT_MAC]["measurement"][
                "currentTemperature"
            ]
            == 250
        )

    async def test_updates_next_update_time_to_match_the_reset_schedule(
        self, hass, fake_manager
    ):
        """Regression test: async_set_updated_data() (published after this
        forced update) resets the coordinator's own refresh schedule to
        fire update_interval from now, same as any other manual data
        push - see TestRefreshCubicSecureConfiguration's sibling test for
        the original case this was found in.
        """
        entry = _make_entry(hass)
        coordinator = LKSystemCoordinator(hass, entry)

        with _patch_manager(fake_manager):
            data = await coordinator._async_update_data()
        coordinator.async_set_updated_data(data)
        stale_next_update_time = coordinator.data["next_update_time"]

        with _patch_manager(fake_manager):
            await coordinator.force_device_update(THERMOSTAT_MAC)

        assert coordinator.data["next_update_time"] != stale_next_update_time
        refreshed = dt_util.parse_datetime(coordinator.data["next_update_time"])
        assert refreshed > dt_util.utcnow()

    async def test_measurement_fetch_failure_returns_false(self, hass, fake_manager):
        entry = _make_entry(hass)
        coordinator = LKSystemCoordinator(hass, entry)
        fake_manager.get_device_measurement_result = False

        with _patch_manager(fake_manager):
            result = await coordinator.force_device_update(THERMOSTAT_MAC)

        assert result is False

    async def test_login_failure_returns_false(self, hass, fake_manager):
        entry = _make_entry(hass)
        coordinator = LKSystemCoordinator(hass, entry)
        fake_manager.login_result = False

        with _patch_manager(fake_manager):
            result = await coordinator.force_device_update(THERMOSTAT_MAC)

        assert result is False


class TestForceCubicSecureConfigurationUpdate:
    """_fetch_data()'s regular poll only force-bypasses the LK API's own
    backend cache for a Cubic Secure device's configuration (valveState,
    firmwareVersion, ...) once that cache looks older than the poll
    interval - decoupled from whether a write actually just happened. A
    write-triggered refresh (e.g. valve.py after open/close) needs its
    own, unconditionally-forced fetch instead, or it can keep serving the
    same stale cached snapshot.
    """

    async def test_success_updates_stored_configuration(self, hass, fake_manager):
        entry = _make_entry(hass)
        coordinator = LKSystemCoordinator(hass, entry)

        with _patch_manager(fake_manager):
            data = await coordinator._async_update_data()
        coordinator.async_set_updated_data(data)

        fake_manager.cubic_configurations_by_device[CUBIC_IDENTITY] = (
            build_cubic_configuration(valve_state="closed")
        )

        with _patch_manager(fake_manager):
            result = await coordinator.force_cubic_secure_configuration_update(
                CUBIC_IDENTITY
            )

        assert result is True
        assert (
            coordinator.data["cubic_devices"][CUBIC_IDENTITY]["configuration"][
                "valveState"
            ]
            == "closed"
        )

    async def test_configuration_fetch_failure_returns_false(self, hass, fake_manager):
        entry = _make_entry(hass)
        coordinator = LKSystemCoordinator(hass, entry)
        fake_manager.get_cubic_secure_configuration_result = False

        with _patch_manager(fake_manager):
            result = await coordinator.force_cubic_secure_configuration_update(
                CUBIC_IDENTITY
            )

        assert result is False

    async def test_bypasses_the_backend_cache_unlike_a_regular_refresh(
        self, hass, fake_manager
    ):
        """Regression test for the actual bug this method exists to work
        around: a regular refresh only escalates to force_update=True once
        the cached response's own cacheUpdated timestamp looks older than
        the poll interval - so right after a write, it can keep serving
        the same pre-write cached snapshot.
        """
        entry = _make_entry(hass)
        coordinator = LKSystemCoordinator(hass, entry)

        with _patch_manager(fake_manager):
            data = await coordinator._async_update_data()
        coordinator.async_set_updated_data(data)

        # The LK backend's own cache still serving a pre-write snapshot
        # (a fresh cacheUpdated, so _fetch_data()'s own staleness check
        # won't escalate to force_update=True on its own), while the
        # force_update=True/"live" value already reflects a fresh write.
        fake_manager.cubic_configurations_cached_by_device[CUBIC_IDENTITY] = (
            build_cubic_configuration(valve_state="open")
        )
        fake_manager.cubic_configurations_by_device[CUBIC_IDENTITY] = (
            build_cubic_configuration(valve_state="closed")
        )

        with _patch_manager(fake_manager):
            await coordinator.async_request_refresh()

        assert (
            coordinator.data["cubic_devices"][CUBIC_IDENTITY]["configuration"][
                "valveState"
            ]
            == "open"
        ), "a regular refresh should still be serving the stale cached value"

        with _patch_manager(fake_manager):
            result = await coordinator.force_cubic_secure_configuration_update(
                CUBIC_IDENTITY
            )

        assert result is True
        assert (
            coordinator.data["cubic_devices"][CUBIC_IDENTITY]["configuration"][
                "valveState"
            ]
            == "closed"
        )

    async def test_login_failure_returns_false(self, hass, fake_manager):
        entry = _make_entry(hass)
        coordinator = LKSystemCoordinator(hass, entry)
        fake_manager.login_result = False

        with _patch_manager(fake_manager):
            result = await coordinator.force_cubic_secure_configuration_update(
                CUBIC_IDENTITY
            )

        assert result is False


async def _valve_action_coordinator(hass, fake_manager):
    """Build a coordinator with an already-completed initial refresh, for
    the valve-state-confirmation retry tests below."""
    entry = _make_entry(hass)
    coordinator = LKSystemCoordinator(hass, entry)
    with _patch_manager(fake_manager):
        data = await coordinator._async_update_data()
    coordinator.async_set_updated_data(data)
    return coordinator


class TestMarkAndClearValveActionPending:
    """valve.py calls these directly around the write itself (not just
    the confirmation retry-loop), so the entity shows "opening"/"closing"
    the instant the user acts - the write goes through the same
    unbounded Retry-After-honoring network layer as any other request
    and can itself take a long time, confirmed missing live: a slow
    write left the entity showing nothing until the frontend's own
    optimistic toggle reverted."""

    async def test_mark_sets_pending_and_notifies(self, hass, fake_manager):
        coordinator = await _valve_action_coordinator(hass, fake_manager)
        notified = []
        coordinator.async_add_listener(lambda: notified.append(True))

        coordinator.mark_valve_action_pending(CUBIC_IDENTITY, True)

        assert coordinator.valve_action_pending[CUBIC_IDENTITY] is True
        assert notified
        await coordinator.async_shutdown()  # cancel the now-listened-for refresh interval

    async def test_clear_pops_pending_and_notifies(self, hass, fake_manager):
        """Used when the write itself never got attempted (e.g. the
        device wasn't found) - nothing to confirm, so don't leave the
        entity stuck showing a transitional state with no retry loop
        ever going to resolve it."""
        coordinator = await _valve_action_coordinator(hass, fake_manager)
        coordinator.mark_valve_action_pending(CUBIC_IDENTITY, True)
        notified = []
        coordinator.async_add_listener(lambda: notified.append(True))

        coordinator.clear_valve_action_pending(CUBIC_IDENTITY)

        assert CUBIC_IDENTITY not in coordinator.valve_action_pending
        assert notified
        await coordinator.async_shutdown()  # cancel the now-listened-for refresh interval

    async def test_clear_cancels_a_pending_confirmation_retry(self, hass, fake_manager):
        coordinator = await _valve_action_coordinator(hass, fake_manager)
        coordinator._schedule_valve_state_confirmation(CUBIC_IDENTITY, True)

        coordinator.clear_valve_action_pending(CUBIC_IDENTITY)

        assert CUBIC_IDENTITY not in coordinator._valve_action_unsub


class TestValveStateConfirmation:
    """Confirms an open/close write actually took effect, retrying past
    the real-world lag between sending the command and the physical
    valve motor finishing its 10-30s travel (confirmed against a real
    device) - a single immediate check right after the write reads a
    stale pre-action snapshot and would otherwise flip the entity right
    back to the old state until the next regular poll, possibly minutes
    later."""

    async def test_resolves_on_the_first_check_if_already_matching(
        self, hass, fake_manager
    ):
        coordinator = await _valve_action_coordinator(hass, fake_manager)
        fake_manager.cubic_configurations_by_device[CUBIC_IDENTITY] = (
            build_cubic_configuration(valve_state="closed")
        )

        coordinator._schedule_valve_state_confirmation(CUBIC_IDENTITY, True)
        with _patch_manager(fake_manager):
            async_fire_time_changed(
                hass,
                dt_util.utcnow()
                + timedelta(seconds=VALVE_ACTION_RETRY_INTERVAL_SECONDS),
            )
            await hass.async_block_till_done()

        assert (
            coordinator.data["cubic_devices"][CUBIC_IDENTITY]["configuration"][
                "valveState"
            ]
            == "closed"
        )

    async def test_retries_until_the_motor_finishes_moving(self, hass, fake_manager):
        coordinator = await _valve_action_coordinator(hass, fake_manager)
        # Still mid-travel - the write hasn't taken effect yet.
        fake_manager.cubic_configurations_by_device[CUBIC_IDENTITY] = (
            build_cubic_configuration(valve_state="open")
        )

        coordinator._schedule_valve_state_confirmation(CUBIC_IDENTITY, True)
        with _patch_manager(fake_manager):
            async_fire_time_changed(
                hass,
                dt_util.utcnow()
                + timedelta(seconds=VALVE_ACTION_RETRY_INTERVAL_SECONDS),
            )
            await hass.async_block_till_done()

        assert (
            coordinator.data["cubic_devices"][CUBIC_IDENTITY]["configuration"][
                "valveState"
            ]
            == "open"
        ), "the motor is still moving - shouldn't be confirmed yet"

        # The motor has now finished moving.
        fake_manager.cubic_configurations_by_device[CUBIC_IDENTITY] = (
            build_cubic_configuration(valve_state="closed")
        )
        with _patch_manager(fake_manager):
            async_fire_time_changed(
                hass,
                dt_util.utcnow()
                + timedelta(seconds=2 * VALVE_ACTION_RETRY_INTERVAL_SECONDS),
            )
            await hass.async_block_till_done()

        assert (
            coordinator.data["cubic_devices"][CUBIC_IDENTITY]["configuration"][
                "valveState"
            ]
            == "closed"
        )

    async def test_gives_up_after_the_max_retry_window(self, hass, fake_manager):
        """A safety cap for if the valve never reports the expected state
        (e.g. it's jammed, or offline) - assumes the write succeeded
        (HA already issued it) rather than retrying forever or leaving
        the entity showing the stale pre-action reading."""
        coordinator = await _valve_action_coordinator(hass, fake_manager)
        fake_manager.cubic_configurations_by_device[CUBIC_IDENTITY] = (
            build_cubic_configuration(valve_state="open")
        )

        max_retry, retry_interval = tiny_valve_retry_timings()
        with max_retry, retry_interval, _patch_manager(fake_manager):
            coordinator._schedule_valve_state_confirmation(CUBIC_IDENTITY, True)
            await asyncio.sleep(0.3)  # comfortably past the (patched) tiny window

        # Never confirmed by the cloud - shows the requested state anyway
        # - but no retry left pending (the test's own teardown would fail
        # on a lingering timer if one were).
        assert (
            coordinator.data["cubic_devices"][CUBIC_IDENTITY]["configuration"][
                "valveState"
            ]
            == "closed"
        )

    async def test_marks_the_device_pending_as_soon_as_scheduled(
        self, hass, fake_manager
    ):
        """valve.py's is_closing/is_opening read this immediately, before
        the first retry check even runs - otherwise the entity would show
        the (possibly stale) prior state for the first
        VALVE_ACTION_RETRY_INTERVAL_SECONDS, not "closing"/"opening"."""
        coordinator = await _valve_action_coordinator(hass, fake_manager)

        coordinator._schedule_valve_state_confirmation(CUBIC_IDENTITY, True)

        assert coordinator.valve_action_pending[CUBIC_IDENTITY] is True
        await coordinator.async_shutdown()  # cancel the still-pending check

    async def test_stays_pending_through_a_non_matching_intermediate_check(
        self, hass, fake_manager
    ):
        """A retry that reads a not-yet-updated value still publishes it
        (force_cubic_secure_configuration_update() always does) - pending
        must stay set through that, or the entity would flash to the
        stale value instead of continuing to show "closing"/"opening"."""
        coordinator = await _valve_action_coordinator(hass, fake_manager)
        fake_manager.cubic_configurations_by_device[CUBIC_IDENTITY] = (
            build_cubic_configuration(valve_state="open")
        )

        coordinator._schedule_valve_state_confirmation(CUBIC_IDENTITY, True)
        with _patch_manager(fake_manager):
            async_fire_time_changed(
                hass,
                dt_util.utcnow()
                + timedelta(seconds=VALVE_ACTION_RETRY_INTERVAL_SECONDS),
            )
            await hass.async_block_till_done()

        assert coordinator.valve_action_pending[CUBIC_IDENTITY] is True
        await coordinator.async_shutdown()  # cancel the still-pending check

    async def test_clears_pending_once_confirmed(self, hass, fake_manager):
        coordinator = await _valve_action_coordinator(hass, fake_manager)
        fake_manager.cubic_configurations_by_device[CUBIC_IDENTITY] = (
            build_cubic_configuration(valve_state="closed")
        )

        coordinator._schedule_valve_state_confirmation(CUBIC_IDENTITY, True)
        with _patch_manager(fake_manager):
            async_fire_time_changed(
                hass,
                dt_util.utcnow()
                + timedelta(seconds=VALVE_ACTION_RETRY_INTERVAL_SECONDS),
            )
            await hass.async_block_till_done()

        assert CUBIC_IDENTITY not in coordinator.valve_action_pending

    async def test_clears_pending_after_giving_up(self, hass, fake_manager):
        coordinator = await _valve_action_coordinator(hass, fake_manager)
        fake_manager.cubic_configurations_by_device[CUBIC_IDENTITY] = (
            build_cubic_configuration(valve_state="open")
        )

        max_retry, retry_interval = tiny_valve_retry_timings()
        with max_retry, retry_interval, _patch_manager(fake_manager):
            coordinator._schedule_valve_state_confirmation(CUBIC_IDENTITY, True)
            await asyncio.sleep(0.3)  # comfortably past the (patched) tiny window

        assert CUBIC_IDENTITY not in coordinator.valve_action_pending

    async def test_abandons_a_fetch_that_would_outlast_the_retry_window(
        self, hass, fake_manager
    ):
        """Regression test for a real bug found live: LK's API can
        rate-limit this specific endpoint with a Retry-After long enough
        that pylksystems' own (correct) wait for it can alone exceed the
        whole retry window (a 93s Retry-After was observed on one real
        attempt). Waiting for such a fetch to finish before checking the
        deadline would leave the entity showing a transitional state for
        as long as LK's server says to wait, however much longer than
        VALVE_ACTION_MAX_RETRY_SECONDS that is - the fetch itself has to
        be abandoned once its own budget runs out, not just ignored
        afterwards."""
        coordinator = await _valve_action_coordinator(hass, fake_manager)
        fake_manager.cubic_configurations_by_device[CUBIC_IDENTITY] = (
            build_cubic_configuration(valve_state="open")
        )
        # Far longer than the patched max retry window below and than
        # this test's own real wait - if the fetch weren't abandoned, the
        # assertions below would still find it pending/unresolved.
        fake_manager.get_cubic_secure_configuration_delay = 5

        max_retry, retry_interval = tiny_valve_retry_timings()
        with max_retry, retry_interval, _patch_manager(fake_manager):
            coordinator._schedule_valve_state_confirmation(CUBIC_IDENTITY, True)
            await asyncio.sleep(0.3)

        assert CUBIC_IDENTITY not in coordinator.valve_action_pending
        assert (
            coordinator.data["cubic_devices"][CUBIC_IDENTITY]["configuration"][
                "valveState"
            ]
            == "closed"
        )


class TestAsyncRequestForcedRefresh:
    """async_request_forced_refresh() is the general cache-bypass primitive:
    unlike force_device_update() (Arc-sense measurement) and
    force_cubic_secure_configuration_update() (Cubic Secure configuration),
    it's the only entry point for bypassing the cache for a Cubic Secure
    device's own measurement (which carries leak state) or an Arc-sense
    device's configuration (used for thermostat-role devices) - neither had
    any bypass at all before this.
    """

    async def test_bypasses_cubic_secure_measurement_cache_for_the_requested_device(
        self, hass, fake_manager
    ):
        entry = _make_entry(hass)
        coordinator = LKSystemCoordinator(hass, entry)

        with _patch_manager(fake_manager):
            data = await coordinator._async_update_data()
        coordinator.async_set_updated_data(data)
        fake_manager.calls.clear()

        with _patch_manager(fake_manager):
            await coordinator.async_request_forced_refresh(CUBIC_IDENTITY)

        assert (
            "get_cubic_secure_measurement",
            CUBIC_IDENTITY,
            True,
        ) in fake_manager.calls
        await coordinator.async_shutdown()  # cancel the debouncer's cooldown timer

    async def test_bypasses_device_configuration_cache_for_the_requested_device(
        self, hass, fake_manager
    ):
        entry = _make_entry(hass)
        coordinator = LKSystemCoordinator(hass, entry)

        with _patch_manager(fake_manager):
            data = await coordinator._async_update_data()
        coordinator.async_set_updated_data(data)
        fake_manager.calls.clear()

        with _patch_manager(fake_manager):
            await coordinator.async_request_forced_refresh(THERMOSTAT_MAC)

        assert (
            "get_device_configuration",
            THERMOSTAT_MAC,
            True,
        ) in fake_manager.calls
        await coordinator.async_shutdown()  # cancel the debouncer's cooldown timer

    async def test_does_not_bypass_for_a_device_that_was_not_requested(
        self, hass, fake_manager
    ):
        entry = _make_entry(hass)
        coordinator = LKSystemCoordinator(hass, entry)

        with _patch_manager(fake_manager):
            data = await coordinator._async_update_data()
        coordinator.async_set_updated_data(data)
        fake_manager.calls.clear()

        with _patch_manager(fake_manager):
            await coordinator.async_request_forced_refresh(CUBIC_IDENTITY)

        assert (
            "get_device_configuration",
            THERMOSTAT_MAC,
            True,
        ) not in fake_manager.calls
        await coordinator.async_shutdown()  # cancel the debouncer's cooldown timer

    async def test_forced_bypass_is_only_honored_once(self, hass, fake_manager):
        entry = _make_entry(hass)
        coordinator = LKSystemCoordinator(hass, entry)

        with _patch_manager(fake_manager):
            data = await coordinator._async_update_data()
        coordinator.async_set_updated_data(data)

        with _patch_manager(fake_manager):
            await coordinator.async_request_forced_refresh(CUBIC_IDENTITY)
        fake_manager.calls.clear()

        with _patch_manager(fake_manager):
            await coordinator.async_request_refresh()

        assert (
            "get_cubic_secure_measurement",
            CUBIC_IDENTITY,
            True,
        ) not in fake_manager.calls
        await coordinator.async_shutdown()  # cancel the debouncer's cooldown timer

    async def test_two_devices_queued_before_the_snapshot_are_both_honored(
        self, hass, fake_manager
    ):
        """Regression test for using a set of device ids rather than a
        single overwritable value: two callers queuing a bypass for two
        different devices before _fetch_data() takes its snapshot must not
        have one request clobber the other. Queues both directly rather
        than through two overlapping async_request_forced_refresh() calls,
        since FakeLKSystemsManager never actually suspends, so two such
        calls would just run back-to-back rather than genuinely overlap."""
        entry = _make_entry(hass)
        coordinator = LKSystemCoordinator(hass, entry)

        with _patch_manager(fake_manager):
            data = await coordinator._async_update_data()
        coordinator.async_set_updated_data(data)
        fake_manager.calls.clear()

        coordinator._force_bypass_device_ids.add(CUBIC_IDENTITY)
        coordinator._force_bypass_device_ids.add(THERMOSTAT_MAC)

        with _patch_manager(fake_manager):
            await coordinator.async_request_refresh()

        assert (
            "get_cubic_secure_measurement",
            CUBIC_IDENTITY,
            True,
        ) in fake_manager.calls
        assert (
            "get_device_configuration",
            THERMOSTAT_MAC,
            True,
        ) in fake_manager.calls
        await coordinator.async_shutdown()  # cancel the debouncer's cooldown timer


class TestRefreshCubicSecureConfiguration:
    """See refresh_cubic_secure_configuration()'s own docstring for why
    this reads the cached response rather than bypassing it."""

    async def test_success_updates_stored_configuration(self, hass, fake_manager):
        entry = _make_entry(hass)
        coordinator = LKSystemCoordinator(hass, entry)

        with _patch_manager(fake_manager):
            data = await coordinator._async_update_data()
        coordinator.async_set_updated_data(data)

        fake_manager.cubic_configurations_by_device[CUBIC_IDENTITY] = (
            build_cubic_configuration(valve_state="closed")
        )

        with _patch_manager(fake_manager):
            result = await coordinator.refresh_cubic_secure_configuration(
                CUBIC_IDENTITY
            )

        assert result is True
        assert (
            coordinator.data["cubic_devices"][CUBIC_IDENTITY]["configuration"][
                "valveState"
            ]
            == "closed"
        )

    async def test_reads_the_cached_value_unlike_a_forced_fetch(
        self, hass, fake_manager
    ):
        entry = _make_entry(hass)
        coordinator = LKSystemCoordinator(hass, entry)

        with _patch_manager(fake_manager):
            data = await coordinator._async_update_data()
        coordinator.async_set_updated_data(data)

        # The cached (force_update=False) response and the "live"
        # (force_update=True) one deliberately disagree here, so the two
        # coordinator methods are distinguishable by which one they read.
        fake_manager.cubic_configurations_cached_by_device[CUBIC_IDENTITY] = (
            build_cubic_configuration(valve_state="open")
        )
        fake_manager.cubic_configurations_by_device[CUBIC_IDENTITY] = (
            build_cubic_configuration(valve_state="closed")
        )

        with _patch_manager(fake_manager):
            result = await coordinator.refresh_cubic_secure_configuration(
                CUBIC_IDENTITY
            )

        assert result is True
        assert (
            coordinator.data["cubic_devices"][CUBIC_IDENTITY]["configuration"][
                "valveState"
            ]
            == "open"
        )

    async def test_configuration_fetch_failure_returns_false(self, hass, fake_manager):
        entry = _make_entry(hass)
        coordinator = LKSystemCoordinator(hass, entry)
        fake_manager.get_cubic_secure_configuration_result = False

        with _patch_manager(fake_manager):
            result = await coordinator.refresh_cubic_secure_configuration(
                CUBIC_IDENTITY
            )

        assert result is False

    async def test_login_failure_returns_false(self, hass, fake_manager):
        entry = _make_entry(hass)
        coordinator = LKSystemCoordinator(hass, entry)
        fake_manager.login_result = False

        with _patch_manager(fake_manager):
            result = await coordinator.refresh_cubic_secure_configuration(
                CUBIC_IDENTITY
            )

        assert result is False

    async def test_updates_next_update_time_to_match_the_reset_schedule(
        self, hass, fake_manager
    ):
        """Regression test: async_set_updated_data() (used to publish this
        confirmation read) resets the coordinator's own refresh schedule
        to fire update_interval from now, per its own docstring -
        next_update_time must move with it, or a countdown sensor built
        on it freezes at 0 until the rescheduled poll actually happens.
        """
        entry = _make_entry(hass)
        coordinator = LKSystemCoordinator(hass, entry)

        with _patch_manager(fake_manager):
            data = await coordinator._async_update_data()
        coordinator.async_set_updated_data(data)
        stale_next_update_time = coordinator.data["next_update_time"]

        with _patch_manager(fake_manager):
            await coordinator.refresh_cubic_secure_configuration(CUBIC_IDENTITY)

        assert coordinator.data["next_update_time"] != stale_next_update_time
        refreshed = dt_util.parse_datetime(coordinator.data["next_update_time"])
        assert refreshed > dt_util.utcnow()


class TestLeakDetectionPausedUntilTracking:
    """See LKSystemCoordinator.leak_detection_paused_until's own docstring
    for why it's tracked locally instead of recomputed from muteLeak on
    every poll."""

    async def test_set_rounds_to_the_nearest_minute(self, hass):
        entry = _make_entry(hass)
        coordinator = LKSystemCoordinator(hass, entry)

        before = dt_util.utcnow()
        coordinator.set_leak_detection_paused_until(CUBIC_IDENTITY, 130)
        target = coordinator.leak_detection_paused_until[CUBIC_IDENTITY]

        assert target.second == 0 and target.microsecond == 0
        assert abs((target - (before + timedelta(seconds=130))).total_seconds()) <= 30
        await coordinator.async_shutdown()  # cancel the scheduled expiry check

    async def test_set_with_zero_seconds_clears_it(self, hass):
        entry = _make_entry(hass)
        coordinator = LKSystemCoordinator(hass, entry)
        coordinator.set_leak_detection_paused_until(CUBIC_IDENTITY, 900)

        coordinator.set_leak_detection_paused_until(CUBIC_IDENTITY, 0)

        assert CUBIC_IDENTITY not in coordinator.leak_detection_paused_until

    async def test_regular_poll_adopts_a_pause_ha_did_not_itself_start(
        self, hass, fake_manager
    ):
        """E.g. one started from the LK app instead of an HA button/service."""
        entry = _make_entry(hass)
        coordinator = LKSystemCoordinator(hass, entry)
        fake_manager.cubic_configurations_by_device[CUBIC_IDENTITY] = (
            build_cubic_configuration(mute_leak=900)
        )

        with _patch_manager(fake_manager):
            await coordinator._async_update_data()

        assert CUBIC_IDENTITY in coordinator.leak_detection_paused_until
        await coordinator.async_shutdown()  # cancel the scheduled expiry check

    async def test_regular_poll_does_not_clear_a_pause_moments_after_it_was_set(
        self, hass, fake_manager
    ):
        """A regular poll isn't triggered by a write, but nothing stops
        its own independent timer from landing moments after one anyway.
        The cloud's cached response can still be serving a pre-write
        snapshot for tens of seconds after HA's own pause API call
        succeeded (confirmed empirically against the real API) - a poll
        that lands in that window must not let a stale muteLeak=0
        override the pause HA itself just set."""
        entry = _make_entry(hass)
        coordinator = LKSystemCoordinator(hass, entry)
        coordinator.set_leak_detection_paused_until(CUBIC_IDENTITY, 900)
        fake_manager.cubic_configurations_by_device[CUBIC_IDENTITY] = (
            build_cubic_configuration(mute_leak=0)
        )

        with _patch_manager(fake_manager):
            await coordinator._async_update_data()

        assert CUBIC_IDENTITY in coordinator.leak_detection_paused_until
        await coordinator.async_shutdown()  # cancel the scheduled expiry check

    async def test_regular_poll_clears_it_once_the_cloud_reports_inactive(
        self, hass, fake_manager
    ):
        """Covers both natural expiry and a cancel issued from elsewhere
        (e.g. the LK app's own "Stop" action) - either way, the cloud
        reporting muteLeak=0 is what HA learns it from, once enough time
        has passed since the last HA-issued write for that to be
        trustworthy rather than a stale pre-write snapshot."""
        entry = _make_entry(hass)
        coordinator = LKSystemCoordinator(hass, entry)
        coordinator.set_leak_detection_paused_until(CUBIC_IDENTITY, 900)
        coordinator._leak_detection_last_local_write[CUBIC_IDENTITY] -= timedelta(
            seconds=LEAK_DETECTION_LOCAL_WRITE_GRACE_SECONDS
        )
        fake_manager.cubic_configurations_by_device[CUBIC_IDENTITY] = (
            build_cubic_configuration(mute_leak=0)
        )

        with _patch_manager(fake_manager):
            await coordinator._async_update_data()

        assert CUBIC_IDENTITY not in coordinator.leak_detection_paused_until

    async def test_regular_poll_does_not_override_an_already_tracked_target(
        self, hass, fake_manager
    ):
        """muteLeak is a static number, not a live countdown - re-deriving
        a target from it on every poll would make the displayed time drift
        later and later. Once a target is tracked, only an explicit
        set_leak_detection_paused_until() call (a fresh pause/resume HA
        itself issued) may change it - not the passive reconciliation a
        regular poll does."""
        entry = _make_entry(hass)
        coordinator = LKSystemCoordinator(hass, entry)
        coordinator.set_leak_detection_paused_until(CUBIC_IDENTITY, 900)
        original_target = coordinator.leak_detection_paused_until[CUBIC_IDENTITY]
        fake_manager.cubic_configurations_by_device[CUBIC_IDENTITY] = (
            build_cubic_configuration(mute_leak=1)
        )

        with _patch_manager(fake_manager):
            await coordinator._async_update_data()

        assert coordinator.leak_detection_paused_until[CUBIC_IDENTITY] == original_target
        await coordinator.async_shutdown()  # cancel the scheduled expiry check

    async def test_forced_live_fetch_does_not_touch_local_tracking(
        self, hass, fake_manager
    ):
        """The live/bypass fetch doesn't reliably carry muteLeak at all
        (see force_cubic_secure_configuration_update's own docstring) - a
        write-triggered forced fetch (e.g. valve.py after open/close) must
        not clear a genuinely active pause just because that response
        doesn't mention it."""
        entry = _make_entry(hass)
        coordinator = LKSystemCoordinator(hass, entry)

        with _patch_manager(fake_manager):
            data = await coordinator._async_update_data()
        coordinator.async_set_updated_data(data)
        coordinator.set_leak_detection_paused_until(CUBIC_IDENTITY, 900)

        fake_manager.cubic_configurations_by_device[CUBIC_IDENTITY] = (
            build_live_config_without_mute_leak()
        )

        with _patch_manager(fake_manager):
            await coordinator.force_cubic_secure_configuration_update(CUBIC_IDENTITY)

        assert CUBIC_IDENTITY in coordinator.leak_detection_paused_until
        await coordinator.async_shutdown()  # cancel the scheduled expiry check


async def _paused_coordinator(hass, fake_manager, seconds=300):
    """Build a coordinator with an already-completed initial refresh and
    an active local pause, for the retry-loop tests below - they all start
    from this same state and only differ in what happens next.

    Deliberately well clear of both PAUSE_LEAK_DETECTION_MIN_SECONDS and
    LEAK_DETECTION_LOCAL_WRITE_GRACE_SECONDS (currently equal, at 60s) -
    these tests are about the retry loop's own timing, not about its
    interaction with the write-grace window right at a minimum-duration
    pause's target, which is covered separately."""
    entry = _make_entry(hass)
    coordinator = LKSystemCoordinator(hass, entry)
    with _patch_manager(fake_manager):
        data = await coordinator._async_update_data()
    coordinator.async_set_updated_data(data)

    coordinator.set_leak_detection_paused_until(CUBIC_IDENTITY, seconds)
    target = coordinator.leak_detection_paused_until[CUBIC_IDENTITY]
    return coordinator, target


class TestLeakDetectionExpiryRefresh:
    """A pause's target end time passing doesn't itself cause anything to
    happen - nothing watches the clock for it, so without this, "Leak
    Detection Paused Until" would just sit there showing a stale value
    until the next regular poll (up to a full update_interval later).
    These poll the cloud starting at the target, retrying at
    LEAK_DETECTION_EXPIRY_RETRY_INTERVAL_SECONDS until it confirms the
    pause is actually over - see that constant's docstring for why a
    single delayed check isn't used instead.
    """

    async def test_resolves_on_the_first_check_if_already_over(
        self, hass, fake_manager
    ):
        coordinator, target = await _paused_coordinator(hass, fake_manager)
        fake_manager.cubic_configurations_by_device[CUBIC_IDENTITY] = (
            build_cubic_configuration(mute_leak=0)
        )

        with _patch_manager(fake_manager):
            async_fire_time_changed(hass, target)
            await hass.async_block_till_done()

        assert CUBIC_IDENTITY not in coordinator.leak_detection_paused_until

    async def test_notifies_listeners_after_resolving_not_before(
        self, hass, fake_manager
    ):
        """A coordinator listener (standing in for the Resume button and
        the "Leak Detection Paused Until" sensor, both of which re-render
        off a listener notification) must see the pause actually cleared
        by the time it's called - not be notified while
        leak_detection_paused_until is still stale, with nothing telling
        it to re-render again once the clear happens a moment later."""
        coordinator, target = await _paused_coordinator(hass, fake_manager)
        fake_manager.cubic_configurations_by_device[CUBIC_IDENTITY] = (
            build_cubic_configuration(mute_leak=0)
        )

        paused_at_last_notify = []
        coordinator.async_add_listener(
            lambda: paused_at_last_notify.append(
                CUBIC_IDENTITY in coordinator.leak_detection_paused_until
            )
        )

        with _patch_manager(fake_manager):
            async_fire_time_changed(hass, target)
            await hass.async_block_till_done()

        assert CUBIC_IDENTITY not in coordinator.leak_detection_paused_until
        assert paused_at_last_notify[-1] is False
        await coordinator.async_shutdown()  # cancel the now-listened-for refresh interval

    async def test_does_not_check_before_the_target(self, hass, fake_manager):
        coordinator, target = await _paused_coordinator(hass, fake_manager)
        fake_manager.cubic_configurations_by_device[CUBIC_IDENTITY] = (
            build_cubic_configuration(mute_leak=0)
        )

        with _patch_manager(fake_manager):
            async_fire_time_changed(hass, target - timedelta(seconds=5))
            await hass.async_block_till_done()

        assert CUBIC_IDENTITY in coordinator.leak_detection_paused_until
        await coordinator.async_shutdown()  # cancel the still-pending check

    async def test_retries_until_the_cloud_confirms_it_is_over(
        self, hass, fake_manager
    ):
        """The cloud can still report a pause as active right at its
        target end time (confirmed empirically against the real API) -
        the first check seeing that must not be treated as final."""
        coordinator, target = await _paused_coordinator(hass, fake_manager)
        fake_manager.cubic_configurations_by_device[CUBIC_IDENTITY] = (
            build_cubic_configuration(mute_leak=60)
        )

        with _patch_manager(fake_manager):
            async_fire_time_changed(hass, target)
            await hass.async_block_till_done()

        assert CUBIC_IDENTITY in coordinator.leak_detection_paused_until

        fake_manager.cubic_configurations_by_device[CUBIC_IDENTITY] = (
            build_cubic_configuration(mute_leak=0)
        )

        with _patch_manager(fake_manager):
            async_fire_time_changed(
                hass,
                target
                + timedelta(seconds=LEAK_DETECTION_EXPIRY_RETRY_INTERVAL_SECONDS),
            )
            await hass.async_block_till_done()

        assert CUBIC_IDENTITY not in coordinator.leak_detection_paused_until

    async def test_a_still_active_retry_check_never_touches_the_tracked_target(
        self, hass, fake_manager
    ):
        """Unlike a poll landing right after a write (which risks clobbering
        a fresher local value with a staler cloud one - see
        LEAK_DETECTION_LOCAL_WRITE_GRACE_SECONDS), a retry check reading
        stale "still active" data has nothing to clobber: the device is
        already tracked for its own pause the whole time this loop runs,
        so _reconcile_leak_detection_paused_until()'s own
        never-overwrite-an-already-tracked-target rule applies regardless
        of what muteLeak says, not just when it happens to match. Proves
        that by using a muteLeak value a naive re-adopt would compute a
        different target from, and asserting the original is untouched."""
        coordinator, target = await _paused_coordinator(hass, fake_manager)
        fake_manager.cubic_configurations_by_device[CUBIC_IDENTITY] = (
            build_cubic_configuration(mute_leak=9999)
        )

        with _patch_manager(fake_manager):
            async_fire_time_changed(hass, target)
            await hass.async_block_till_done()

        assert coordinator.leak_detection_paused_until[CUBIC_IDENTITY] == target
        await coordinator.async_shutdown()  # cancel the still-pending retry

    async def test_minimum_duration_pause_self_heals_past_a_grace_window_no_op(
        self, hass, fake_manager
    ):
        """PAUSE_LEAK_DETECTION_MIN_SECONDS and
        LEAK_DETECTION_LOCAL_WRITE_GRACE_SECONDS are currently equal (60s),
        so a minimum-duration pause's target can land inside its own
        write-grace window - the first check that lands there is a
        deliberate no-op (see _reconcile_leak_detection_paused_until), not
        a resolution. It isn't left stuck there: the loop's own next retry,
        LEAK_DETECTION_EXPIRY_RETRY_INTERVAL_SECONDS later, is always past
        the grace window and resolves it normally."""
        coordinator, target = await _paused_coordinator(
            hass, fake_manager, seconds=PAUSE_LEAK_DETECTION_MIN_SECONDS
        )
        coordinator._leak_detection_last_local_write[CUBIC_IDENTITY] = (
            target - timedelta(seconds=LEAK_DETECTION_LOCAL_WRITE_GRACE_SECONDS - 10)
        )
        fake_manager.cubic_configurations_by_device[CUBIC_IDENTITY] = (
            build_cubic_configuration(mute_leak=0)
        )

        with _patch_manager(fake_manager):
            async_fire_time_changed(hass, target)
            await hass.async_block_till_done()

        assert CUBIC_IDENTITY in coordinator.leak_detection_paused_until

        with _patch_manager(fake_manager):
            async_fire_time_changed(
                hass,
                target
                + timedelta(seconds=LEAK_DETECTION_EXPIRY_RETRY_INTERVAL_SECONDS),
            )
            await hass.async_block_till_done()

        assert CUBIC_IDENTITY not in coordinator.leak_detection_paused_until

    async def test_gives_up_after_the_max_retry_window(self, hass, fake_manager):
        """A safety cap for if the cloud never resolves (e.g. the device
        has gone offline) - falls back to the regular poll rather than
        retrying forever."""
        coordinator, target = await _paused_coordinator(hass, fake_manager)
        fake_manager.cubic_configurations_by_device[CUBIC_IDENTITY] = (
            build_cubic_configuration(mute_leak=60)
        )

        # async_fire_time_changed only fires whatever's already scheduled
        # at the moment it's called - a follow-up retry scheduled
        # reactively during that firing needs its own separate jump to
        # fire in turn, so step through the retries one interval at a
        # time rather than jumping straight to a point past all of them.
        steps = LEAK_DETECTION_EXPIRY_MAX_RETRY_SECONDS // LEAK_DETECTION_EXPIRY_RETRY_INTERVAL_SECONDS + 2
        with _patch_manager(fake_manager):
            for step in range(1, steps + 1):
                async_fire_time_changed(
                    hass,
                    target
                    + timedelta(
                        seconds=step * LEAK_DETECTION_EXPIRY_RETRY_INTERVAL_SECONDS
                    ),
                )
                await hass.async_block_till_done()

        # Never confirmed resolved - still tracked under its original
        # target - but no retry left pending (the test's own teardown
        # would fail on a lingering timer if one were).
        assert CUBIC_IDENTITY in coordinator.leak_detection_paused_until

    async def test_resuming_cancels_the_pending_retries(self, hass, fake_manager):
        coordinator, target = await _paused_coordinator(hass, fake_manager)
        coordinator.set_leak_detection_paused_until(CUBIC_IDENTITY, 0)
        calls_before = len(fake_manager.calls)

        with _patch_manager(fake_manager):
            async_fire_time_changed(
                hass, target + timedelta(seconds=LEAK_DETECTION_EXPIRY_MAX_RETRY_SECONDS)
            )
            await hass.async_block_till_done()

        assert len(fake_manager.calls) == calls_before

    async def test_re_pausing_replaces_the_pending_retries(self, hass, fake_manager):
        """Re-pausing while already active resets the target (confirmed
        empirically against the real API) - the scheduled retries must
        move with it rather than firing early against the old target."""
        coordinator, original_target = await _paused_coordinator(hass, fake_manager)
        coordinator.set_leak_detection_paused_until(CUBIC_IDENTITY, 600)
        fake_manager.cubic_configurations_by_device[CUBIC_IDENTITY] = (
            build_cubic_configuration(mute_leak=0)
        )

        with _patch_manager(fake_manager):
            async_fire_time_changed(hass, original_target)
            await hass.async_block_till_done()

        # The old target's check must not have fired - the pause is still
        # tracked, under its new (later) target.
        assert CUBIC_IDENTITY in coordinator.leak_detection_paused_until
        assert coordinator.leak_detection_paused_until[CUBIC_IDENTITY] != original_target
        await coordinator.async_shutdown()  # cancel the still-pending new check

    async def test_shutdown_cancels_pending_retries(self, hass, fake_manager):
        """Otherwise a retry scheduled before unload would fire against a
        torn-down coordinator afterwards - including one scheduled by a
        previous retry iteration, not just the first check."""
        coordinator, target = await _paused_coordinator(hass, fake_manager)
        fake_manager.cubic_configurations_by_device[CUBIC_IDENTITY] = (
            build_cubic_configuration(mute_leak=60)
        )

        with _patch_manager(fake_manager):
            async_fire_time_changed(hass, target)  # still active - schedules a retry
            await hass.async_block_till_done()
        calls_before = len(fake_manager.calls)

        await coordinator.async_shutdown()

        with _patch_manager(fake_manager):
            async_fire_time_changed(
                hass,
                target
                + timedelta(seconds=LEAK_DETECTION_EXPIRY_MAX_RETRY_SECONDS + 30),
            )
            await hass.async_block_till_done()

        assert len(fake_manager.calls) == calls_before


class TestSetThermostatTemperature:
    async def test_success_returns_true_and_refreshes(self, hass, fake_manager):
        entry = _make_entry(hass)
        coordinator = LKSystemCoordinator(hass, entry)

        with _patch_manager(fake_manager):
            result = await coordinator.set_thermostat_temperature(
                THERMOSTAT_MAC, 225
            )

        assert result is True
        assert ("set_thermostat_temperature", THERMOSTAT_MAC, 225) in fake_manager.calls
        # async_refresh() was called as a side effect
        assert coordinator.data is not None

    async def test_api_failure_returns_false(self, hass, fake_manager):
        fake_manager.set_thermostat_temperature_result = {
            "success": False,
            "data": None,
            "error": "boom",
        }
        entry = _make_entry(hass)
        coordinator = LKSystemCoordinator(hass, entry)

        with _patch_manager(fake_manager):
            result = await coordinator.set_thermostat_temperature(
                THERMOSTAT_MAC, 225
            )

        assert result is False

    async def test_unexpected_exception_returns_false(self, hass, fake_manager):
        fake_manager.set_thermostat_temperature = AsyncMock(
            side_effect=RuntimeError("boom")
        )
        entry = _make_entry(hass)
        coordinator = LKSystemCoordinator(hass, entry)

        with _patch_manager(fake_manager):
            result = await coordinator.set_thermostat_temperature(
                THERMOSTAT_MAC, 225
            )

        assert result is False

    async def test_logs_in_before_calling_the_api(self, hass, fake_manager):
        entry = _make_entry(hass)
        coordinator = LKSystemCoordinator(hass, entry)

        with _patch_manager(fake_manager):
            result = await coordinator.set_thermostat_temperature(
                THERMOSTAT_MAC, 225
            )

        assert result is True
        call_names = [call[0] for call in fake_manager.calls]
        assert call_names.index("login") < call_names.index(
            "set_thermostat_temperature"
        )

    async def test_login_failure_returns_false(self, hass, fake_manager):
        fake_manager.login_result = False
        entry = _make_entry(hass)
        coordinator = LKSystemCoordinator(hass, entry)

        with _patch_manager(fake_manager):
            result = await coordinator.set_thermostat_temperature(
                THERMOSTAT_MAC, 225
            )

        assert result is False

    async def test_reuses_stored_valid_token(self, hass, fake_manager):
        entry = _make_entry(hass)
        coordinator = LKSystemCoordinator(hass, entry)
        TOKEN_STORAGE[entry.entry_id] = {
            "jwt": _make_token(3600),
            "refresh": "stored-refresh-token",
            "userid": "stored-user",
        }

        with _patch_manager(fake_manager):
            result = await coordinator.set_thermostat_temperature(
                THERMOSTAT_MAC, 225
            )

        assert result is True
        assert ("login",) not in fake_manager.calls


async def _coordinator_with_schedule(hass, fake_manager, hour, minute):
    """Build a coordinator with an already-completed initial refresh and
    the given pressure-test schedule configured, for the
    pressure-test-result-check tests below - they all start from this
    same state and only differ in what happens next."""
    fake_manager.cubic_configuration_data = build_cubic_configuration(
        pressure_test_schedule={"hour": hour, "minute": minute}
    )
    entry = _make_entry(hass)
    coordinator = LKSystemCoordinator(hass, entry)
    with _patch_manager(fake_manager):
        data = await coordinator._async_update_data()
    coordinator.async_set_updated_data(data)
    return coordinator


class TestPressureTestResultCheck:
    """A scheduled pressure test's own configured time passing doesn't
    itself cause anything to happen - nothing watches the clock for it -
    so without this, the Micro Leak Last Test/Result sensors would just
    sit on a stale value until the device's schedule happened to line up
    with a regular poll. These poll shortly after the scheduled time,
    retrying at PRESSURE_TEST_RESULT_RETRY_INTERVAL_SECONDS until a
    report timestamped at or after the target actually shows up - a
    scheduled test can be postponed and retried by the device itself, so
    the first report seen isn't always the final one.
    """

    async def test_schedules_a_check_for_the_configured_time(
        self, hass, fake_manager
    ):
        coordinator = await _coordinator_with_schedule(hass, fake_manager, 4, 0)

        target = coordinator._pressure_test_result_check_target[CUBIC_IDENTITY]

        assert (target.hour, target.minute, target.second) == (4, 0, 0)
        assert target > dt_util.now()
        await coordinator.async_shutdown()

    async def test_does_not_check_before_the_target(self, hass, fake_manager):
        coordinator = await _coordinator_with_schedule(hass, fake_manager, 4, 0)
        target = coordinator._pressure_test_result_check_target[CUBIC_IDENTITY]
        fake_manager.cubic_pressure_test_reports_by_device[CUBIC_IDENTITY] = {
            "reports": [
                build_pressure_test_report(timestamp_start=int(target.timestamp()))
            ]
        }

        with _patch_manager(fake_manager):
            async_fire_time_changed(hass, target)  # before the initial delay
            await hass.async_block_till_done()

        assert (
            cubic_secure_latest_pressure_test_report(coordinator, CUBIC_IDENTITY)
            is None
        )
        await coordinator.async_shutdown()

    async def test_captures_a_report_from_at_or_after_the_target(
        self, hass, fake_manager
    ):
        coordinator = await _coordinator_with_schedule(hass, fake_manager, 4, 0)
        target = coordinator._pressure_test_result_check_target[CUBIC_IDENTITY]
        report = build_pressure_test_report(
            timestamp_start=int(target.timestamp()) + 5, outcome="successNoLeak"
        )
        fake_manager.cubic_pressure_test_reports_by_device[CUBIC_IDENTITY] = {
            "reports": [report]
        }

        with _patch_manager(fake_manager):
            async_fire_time_changed(
                hass,
                target
                + timedelta(seconds=PRESSURE_TEST_RESULT_INITIAL_DELAY_SECONDS),
            )
            await hass.async_block_till_done()

        assert (
            cubic_secure_latest_pressure_test_report(coordinator, CUBIC_IDENTITY)
            == report
        )
        await coordinator.async_shutdown()

    async def test_ignores_a_stale_report_and_retries(self, hass, fake_manager):
        """A report already sitting there from before the target (a
        previous day, or an earlier postponed attempt) must not be
        treated as today's result - only a report timestamped at or
        after the target counts."""
        coordinator = await _coordinator_with_schedule(hass, fake_manager, 4, 0)
        target = coordinator._pressure_test_result_check_target[CUBIC_IDENTITY]
        fake_manager.cubic_pressure_test_reports_by_device[CUBIC_IDENTITY] = {
            "reports": [
                build_pressure_test_report(
                    timestamp_start=int(target.timestamp()) - 3600
                )
            ]
        }

        with _patch_manager(fake_manager):
            async_fire_time_changed(
                hass,
                target
                + timedelta(seconds=PRESSURE_TEST_RESULT_INITIAL_DELAY_SECONDS),
            )
            await hass.async_block_till_done()

        assert (
            cubic_secure_latest_pressure_test_report(coordinator, CUBIC_IDENTITY)
            is None
        )

        fresh_report = build_pressure_test_report(
            timestamp_start=int(target.timestamp()) + 60
        )
        fake_manager.cubic_pressure_test_reports_by_device[CUBIC_IDENTITY] = {
            "reports": [fresh_report]
        }

        with _patch_manager(fake_manager):
            async_fire_time_changed(
                hass,
                target
                + timedelta(
                    seconds=PRESSURE_TEST_RESULT_INITIAL_DELAY_SECONDS
                    + PRESSURE_TEST_RESULT_RETRY_INTERVAL_SECONDS
                ),
            )
            await hass.async_block_till_done()

        assert (
            cubic_secure_latest_pressure_test_report(coordinator, CUBIC_IDENTITY)
            == fresh_report
        )
        await coordinator.async_shutdown()

    async def test_gives_up_after_max_retry_and_retargets_tomorrow(
        self, hass, fake_manager
    ):
        coordinator = await _coordinator_with_schedule(hass, fake_manager, 4, 0)
        target = coordinator._pressure_test_result_check_target[CUBIC_IDENTITY]
        fake_manager.cubic_pressure_test_reports_by_device[CUBIC_IDENTITY] = {
            "reports": []
        }

        # async_fire_time_changed only fires whatever's already scheduled
        # at the moment it's called - step through the retries one
        # interval at a time, matching
        # TestLeakDetectionExpiryRefresh.test_gives_up_after_the_max_retry_window's
        # own approach.
        first_check = target + timedelta(
            seconds=PRESSURE_TEST_RESULT_INITIAL_DELAY_SECONDS
        )
        steps = (
            PRESSURE_TEST_RESULT_MAX_RETRY_SECONDS
            // PRESSURE_TEST_RESULT_RETRY_INTERVAL_SECONDS
            + 2
        )
        with _patch_manager(fake_manager):
            for step in range(steps + 1):
                async_fire_time_changed(
                    hass,
                    first_check
                    + timedelta(
                        seconds=step * PRESSURE_TEST_RESULT_RETRY_INTERVAL_SECONDS
                    ),
                )
                await hass.async_block_till_done()

        assert (
            cubic_secure_latest_pressure_test_report(coordinator, CUBIC_IDENTITY)
            is None
        )
        new_target = coordinator._pressure_test_result_check_target[CUBIC_IDENTITY]
        assert new_target == target + timedelta(days=1)
        await coordinator.async_shutdown()

    async def test_reschedules_when_the_configured_schedule_changes(
        self, hass, fake_manager
    ):
        """Pins `dt_util.now()` to midnight so both the original (4:00)
        and new (6:30) schedule resolve to later *today*, with the new
        target unambiguously after the original one - otherwise whether
        that's true depends on the real wall-clock time the test happens
        to run at (real "now" landing between 4:00 and 6:30 flips the
        order), breaking the assertion below independent of any actual
        cancellation bug."""
        midnight_today = dt_util.now().replace(
            hour=0, minute=0, second=0, microsecond=0
        )
        with patch(
            "custom_components.lksystems.dt_util.now", return_value=midnight_today
        ):
            coordinator = await _coordinator_with_schedule(hass, fake_manager, 4, 0)
            original_target = coordinator._pressure_test_result_check_target[
                CUBIC_IDENTITY
            ]

            fake_manager.cubic_configuration_data = build_cubic_configuration(
                pressure_test_schedule={"hour": 6, "minute": 30}
            )
            with _patch_manager(fake_manager):
                data = await coordinator._async_update_data()
            coordinator.async_set_updated_data(data)

        new_target = coordinator._pressure_test_result_check_target[CUBIC_IDENTITY]
        assert new_target != original_target
        assert (new_target.hour, new_target.minute) == (6, 30)
        assert new_target > original_target

        # The old target's check must not fire anymore - it was cancelled.
        fake_manager.calls.clear()
        with _patch_manager(fake_manager):
            async_fire_time_changed(
                hass,
                original_target
                + timedelta(seconds=PRESSURE_TEST_RESULT_INITIAL_DELAY_SECONDS),
            )
            await hass.async_block_till_done()

        assert not any(
            c[0] == "get_cubic_secure_pressure_test_reports"
            for c in fake_manager.calls
        )
        await coordinator.async_shutdown()

    async def test_persists_the_captured_report_across_a_regular_poll(
        self, hass, fake_manager
    ):
        """_fetch_data() builds a fresh per-device dict every poll - a
        captured report must survive the next regular poll, not just sit
        until the next actual test overwrites it."""
        coordinator = await _coordinator_with_schedule(hass, fake_manager, 4, 0)
        target = coordinator._pressure_test_result_check_target[CUBIC_IDENTITY]
        report = build_pressure_test_report(
            timestamp_start=int(target.timestamp()) + 5
        )
        fake_manager.cubic_pressure_test_reports_by_device[CUBIC_IDENTITY] = {
            "reports": [report]
        }
        with _patch_manager(fake_manager):
            async_fire_time_changed(
                hass,
                target
                + timedelta(seconds=PRESSURE_TEST_RESULT_INITIAL_DELAY_SECONDS),
            )
            await hass.async_block_till_done()
        assert (
            cubic_secure_latest_pressure_test_report(coordinator, CUBIC_IDENTITY)
            == report
        )

        with _patch_manager(fake_manager):
            data = await coordinator._async_update_data()
        coordinator.async_set_updated_data(data)

        assert (
            cubic_secure_latest_pressure_test_report(coordinator, CUBIC_IDENTITY)
            == report
        )
        await coordinator.async_shutdown()

    async def test_cancelled_on_shutdown(self, hass, fake_manager):
        coordinator = await _coordinator_with_schedule(hass, fake_manager, 4, 0)
        assert CUBIC_IDENTITY in coordinator._pressure_test_result_unsub

        await coordinator.async_shutdown()

        assert CUBIC_IDENTITY not in coordinator._pressure_test_result_unsub


class TestPressureTestReportCatchUp:
    """Right after a restart (or any time no report has been captured
    yet this coordinator lifetime), the next regular poll fetches the
    latest report directly instead of waiting up to a day for the next
    scheduled check - the report history is durable on LK's cloud
    regardless of what survived locally (e.g. across a restart that
    wasn't a clean shutdown, which RestoreEntity's own snapshot isn't
    guaranteed to have caught)."""

    async def test_catches_up_a_missing_report_on_the_first_regular_poll(
        self, hass, fake_manager
    ):
        report = build_pressure_test_report(timestamp_start=1790410957)
        fake_manager.cubic_pressure_test_reports_by_device[CUBIC_IDENTITY] = {
            "reports": [report]
        }

        coordinator = await _coordinator_with_schedule(hass, fake_manager, 4, 0)

        assert (
            cubic_secure_latest_pressure_test_report(coordinator, CUBIC_IDENTITY)
            == report
        )
        await coordinator.async_shutdown()

    async def test_does_not_re_attempt_once_already_tried(self, hass, fake_manager):
        coordinator = await _coordinator_with_schedule(hass, fake_manager, 4, 0)
        assert any(
            c[0] == "get_cubic_secure_pressure_test_reports" for c in fake_manager.calls
        )
        calls_before = len(fake_manager.calls)

        with _patch_manager(fake_manager):
            data = await coordinator._async_update_data()
        coordinator.async_set_updated_data(data)

        assert not any(
            c[0] == "get_cubic_secure_pressure_test_reports"
            for c in fake_manager.calls[calls_before:]
        )
        await coordinator.async_shutdown()

    async def test_does_not_fetch_once_a_report_is_already_known(
        self, hass, fake_manager
    ):
        """The scheduled daily check (not this catch-up path) is what
        populates a report normally - once one exists, the catch-up
        fetch must never fire, even on the very first poll."""
        entry = _make_entry(hass)
        coordinator = LKSystemCoordinator(hass, entry)
        with _patch_manager(fake_manager):
            data = await coordinator._async_update_data()
        coordinator.async_set_updated_data(data)
        # Simulate a report already captured by the scheduled check,
        # before the catch-up path ever gets a chance to run.
        coordinator.data["cubic_devices"][CUBIC_IDENTITY][
            "latest_pressure_test_report"
        ] = build_pressure_test_report(timestamp_start=1790410957)
        fake_manager.calls.clear()

        with _patch_manager(fake_manager):
            data = await coordinator._async_update_data()
        coordinator.async_set_updated_data(data)

        assert not any(
            c[0] == "get_cubic_secure_pressure_test_reports"
            for c in fake_manager.calls
        )
        await coordinator.async_shutdown()
