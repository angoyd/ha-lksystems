"""End-to-end config-entry setup tests.

These drive a real (test-mode) hass through hass.config_entries.async_setup,
so the coordinator's first refresh, and both the sensor.py and climate.py
platforms' async_setup_entry() + entity classes, all run for real against
FakeLKSystemsManager's canned data (see conftest.py). Entities are looked
up by their unique_id via the entity registry rather than by guessing
slugified entity_ids, so these don't depend on HA's naming/slugify rules.
"""

from __future__ import annotations

import asyncio
from datetime import timedelta
from unittest.mock import AsyncMock, patch

from homeassistant.config_entries import SOURCE_REAUTH, ConfigEntryState
from homeassistant.const import CONF_PASSWORD, CONF_USERNAME
from homeassistant.helpers import device_registry as dr
from homeassistant.util import dt as dt_util
from pytest_homeassistant_custom_component.common import (
    MockConfigEntry,
    async_fire_time_changed,
)

from custom_components.lksystems.config_flow import ConfigFlow
from custom_components.lksystems.const import (
    DEFERRED_CUBIC_SECURE_REFRESH_MIN_DELAY_SECONDS,
    DOMAIN,
    MINOR_VERSION_BEFORE_AVAILABILITY_FIX,
)

from custom_components.lksystems.repairs import _issue_id

from .conftest import (
    CUBIC_IDENTITY,
    CUBIC_IDENTITY_2,
    HUB_CHILD_MAC,
    HUB_IDENTITY,
    SENSOR_MAC,
    THERMOSTAT_MAC,
    entity_id as _entity_id,
    get_issue,
    patch_coordinator_manager,
    setup_entry as _setup_entry,
)

# LK's real cooldowns run up to about two minutes; anything that actually
# waits one out blows SETUP_TIMEOUT_SECONDS.
LONG_RATE_LIMIT_SECONDS = 3600
SETUP_TIMEOUT_SECONDS = 5
SHORT_SETUP_BUDGET_SECONDS = 0.05


def _short_setup_budget():
    return patch(
        "custom_components.lksystems.SETUP_CUBIC_SECURE_MAX_WAIT_SECONDS",
        SHORT_SETUP_BUDGET_SECONDS,
    )


async def _setup_entry_while_cubic_secure_is_rate_limited(hass, fake_manager):
    fake_manager.cubic_secure_rate_limit_seconds = LONG_RATE_LIMIT_SECONDS
    with _short_setup_budget():
        async with asyncio.timeout(SETUP_TIMEOUT_SECONDS):
            entry = await _setup_entry(hass, fake_manager)
    fake_manager.cubic_secure_rate_limit_seconds = 0
    return entry


async def _advance_time(hass, fake_manager, seconds: float) -> None:
    with patch_coordinator_manager(fake_manager):
        async_fire_time_changed(hass, dt_util.utcnow() + timedelta(seconds=seconds))
        await hass.async_block_till_done()


async def test_thermostat_entity_reflects_client_data(hass, fake_manager):
    await _setup_entry(hass, fake_manager)

    entity_id = _entity_id(
        hass, "climate", f"{DOMAIN}_{THERMOSTAT_MAC}_thermostat"
    )
    state = hass.states.get(entity_id)

    assert state.attributes["current_temperature"] == 20.5
    assert state.attributes["temperature"] == 21.5


async def test_standalone_sensor_entities_reflect_client_data(hass, fake_manager):
    """RSSI is excluded here - it's disabled by default, so it has no live
    state to assert on; see test_sensor.py for that."""
    await _setup_entry(hass, fake_manager)

    temperature_id = _entity_id(
        hass, "sensor", f"{DOMAIN}_{SENSOR_MAC}_temperature"
    )
    humidity_id = _entity_id(hass, "sensor", f"{DOMAIN}_{SENSOR_MAC}_humidity")
    battery_id = _entity_id(hass, "sensor", f"{DOMAIN}_{SENSOR_MAC}_battery")

    assert hass.states.get(temperature_id).state == "19.0"
    assert hass.states.get(humidity_id).state == "40.0"
    assert hass.states.get(battery_id).state == "75"


async def test_hub_and_hub_child_entities_are_created(hass, fake_manager):
    """The hub entity itself is created, but its status is currently
    always unavailable: the coordinator never stores a "measurement" (and
    so no connectionState) for the arc-hub device itself, only for its
    children - LKArcHubEntity.native_value has no data source that ever
    matches. Asserting the entity exists at all, since that's the part
    this suite is meant to cover; the value gap is a separate bug (see
    TODO.local.md).
    """
    await _setup_entry(hass, fake_manager)

    hub_status_id = _entity_id(hass, "sensor", f"{DOMAIN}_{HUB_IDENTITY}_status")
    assert hass.states.get(hub_status_id).state == "unknown"

    child_temperature_id = _entity_id(
        hass, "sensor", f"{DOMAIN}_{HUB_CHILD_MAC}_temperature"
    )
    assert hass.states.get(child_temperature_id).state == "22.0"


async def test_cubic_secure_sensors_reflect_client_data(hass, fake_manager):
    await _setup_entry(hass, fake_manager)

    volume_id = _entity_id(hass, "sensor", f"LkUid_volumeTotal_{CUBIC_IDENTITY}")
    valve_id = _entity_id(hass, "sensor", f"LkUid_valveState_{CUBIC_IDENTITY}")

    assert hass.states.get(volume_id).state == "45000"
    assert hass.states.get(valve_id).state == "open"


async def test_cubic_secure_ambient_temperature_applies_self_heating_correction(
    hass, fake_manager
):
    """LK confirmed the device's own tempAmbient reading runs 5 degrees hot
    from the device's own heat output, and the app subtracts that fixed
    offset - this integration must match it rather than showing the raw
    reading the app itself doesn't."""
    await _setup_entry(hass, fake_manager)

    ambient_id = _entity_id(hass, "sensor", f"LkUid_tempAmbient_{CUBIC_IDENTITY}")

    assert hass.states.get(ambient_id).state == "205.0"


async def test_cubic_sensors_survive_a_configuration_fetch_failure(
    hass, fake_manager
):
    """A transient failure fetching the cubic configuration used to leave
    "cubic_configuration" out of the coordinator's data entirely, and
    sensor.py indexed it directly - crashing every cubic sensor with a
    KeyError while Home Assistant was adding it.
    """
    fake_manager.get_cubic_secure_configuration = AsyncMock(
        side_effect=RuntimeError("boom")
    )

    await _setup_entry(hass, fake_manager)

    valve_id = _entity_id(hass, "sensor", f"LkUid_valveState_{CUBIC_IDENTITY}")
    assert hass.states.get(valve_id) is not None


async def test_setup_does_not_wait_out_a_rate_limited_cubic_secure_fetch(
    hass, fake_manager
):
    """LK's rate limit on the Cubic Secure endpoints can run for minutes,
    and setup used to wait it out, leaving the entry stuck in
    setup_in_progress with no entities at all until it passed."""
    entry = await _setup_entry_while_cubic_secure_is_rate_limited(
        hass, fake_manager
    )

    assert entry.state is ConfigEntryState.LOADED
    assert fake_manager.cubic_secure_max_waits[0] == SHORT_SETUP_BUDGET_SECONDS
    valve_id = _entity_id(hass, "sensor", f"LkUid_valveState_{CUBIC_IDENTITY}")
    assert hass.states.get(valve_id) is not None


async def test_cubic_secure_data_skipped_during_setup_is_fetched_once_the_rate_limit_has_passed(
    hass, fake_manager
):
    await _setup_entry_while_cubic_secure_is_rate_limited(hass, fake_manager)
    volume_id = _entity_id(hass, "sensor", f"LkUid_volumeTotal_{CUBIC_IDENTITY}")
    assert hass.states.get(volume_id).state != "45000"

    await _advance_time(
        hass, fake_manager, DEFERRED_CUBIC_SECURE_REFRESH_MIN_DELAY_SECONDS + 1
    )

    assert hass.states.get(volume_id).state == "45000"
    assert fake_manager.cubic_secure_max_waits[-1] is None


async def test_deferred_cubic_secure_fetch_waits_for_the_remaining_cooldown(
    hass, fake_manager
):
    remaining_cooldown = DEFERRED_CUBIC_SECURE_REFRESH_MIN_DELAY_SECONDS + 60
    with patch(
        "custom_components.lksystems.rate_limit_cooldown_remaining",
        return_value=remaining_cooldown,
    ):
        await _setup_entry_while_cubic_secure_is_rate_limited(hass, fake_manager)
    volume_id = _entity_id(hass, "sensor", f"LkUid_volumeTotal_{CUBIC_IDENTITY}")

    await _advance_time(
        hass, fake_manager, DEFERRED_CUBIC_SECURE_REFRESH_MIN_DELAY_SECONDS + 1
    )
    assert hass.states.get(volume_id).state != "45000"

    await _advance_time(hass, fake_manager, remaining_cooldown + 1)
    assert hass.states.get(volume_id).state == "45000"


async def test_setup_fetches_cubic_secure_data_only_once(hass, fake_manager):
    """Every extra fetch during setup is one more chance to run into LK's
    rate limit and stall it, and the first refresh already has everything
    the entities need."""
    await _setup_entry(hass, fake_manager)

    measurement_fetches = [
        call
        for call in fake_manager.calls
        if call[0] == "get_cubic_secure_measurement" and not call[2]
    ]
    assert len(measurement_fetches) == 1


async def test_two_cubic_secure_devices_get_independent_entities(
    hass, fake_manager_with_two_cubic_devices
):
    """Two Cubic Secure devices registered under the same property used to
    collapse into one, because both the coordinator and the sensor
    entities kept a single unkeyed slot instead of one per device identity
    - the second device's entities got the first device's data (or a
    duplicate unique_id HA silently dropped), while the first device's own
    entities went stale.
    """
    await _setup_entry(hass, fake_manager_with_two_cubic_devices)

    volume_id_1 = _entity_id(hass, "sensor", f"LkUid_volumeTotal_{CUBIC_IDENTITY}")
    valve_id_1 = _entity_id(hass, "sensor", f"LkUid_valveState_{CUBIC_IDENTITY}")
    volume_id_2 = _entity_id(hass, "sensor", f"LkUid_volumeTotal_{CUBIC_IDENTITY_2}")
    valve_id_2 = _entity_id(hass, "sensor", f"LkUid_valveState_{CUBIC_IDENTITY_2}")

    assert hass.states.get(volume_id_1).state == "45000"
    assert hass.states.get(valve_id_1).state == "open"
    assert hass.states.get(volume_id_2).state == "99000"
    assert hass.states.get(valve_id_2).state == "closed"

    device_registry = dr.async_get(hass)
    device_1 = device_registry.async_get_device(identifiers={(DOMAIN, CUBIC_IDENTITY)})
    device_2 = device_registry.async_get_device(
        identifiers={(DOMAIN, CUBIC_IDENTITY_2)}
    )
    assert device_1 is not None
    assert device_2 is not None
    assert device_1.id != device_2.id
    assert device_2.name == "Cubic Secure Garage"


async def test_set_temperature_service_calls_coordinator(hass, fake_manager):
    await _setup_entry(hass, fake_manager)
    entity_id = _entity_id(hass, "climate", f"{DOMAIN}_{THERMOSTAT_MAC}_thermostat")

    with patch(
        "custom_components.lksystems.LKSystemsManager", return_value=fake_manager
    ):
        await hass.services.async_call(
            "climate",
            "set_temperature",
            {"entity_id": entity_id, "temperature": 22.5},
            blocking=True,
        )

    assert (
        "set_thermostat_temperature",
        THERMOSTAT_MAC,
        225,
    ) in fake_manager.calls


async def test_refresh_device_service_forces_a_device_update(hass, fake_manager):
    await _setup_entry(hass, fake_manager)

    with patch(
        "custom_components.lksystems.LKSystemsManager", return_value=fake_manager
    ):
        await hass.services.async_call(
            DOMAIN,
            "refresh_device",
            {"device_id": THERMOSTAT_MAC},
            blocking=True,
        )

    assert (
        "get_device_measurement",
        THERMOSTAT_MAC,
        True,
    ) in fake_manager.calls


async def test_unload_entry_removes_coordinator(hass, fake_manager):
    entry = await _setup_entry(hass, fake_manager)

    assert await hass.config_entries.async_unload(entry.entry_id)
    await hass.async_block_till_done()

    assert entry.entry_id not in hass.data[DOMAIN]


async def test_login_failure_during_setup_starts_a_reauth_flow_for_this_entry(
    hass, fake_manager
):
    """A wrong/changed password must surface as a findable "Reauthenticate"
    prompt, not just a background flow nothing points at - which needs the
    started flow's context to carry this entry's own entry_id, the same
    way HA's own ConfigEntry.async_start_reauth() does it."""
    fake_manager.login_raises_invalid_auth = True
    entry = MockConfigEntry(
        domain=DOMAIN,
        data={CONF_USERNAME: "user@example.com", CONF_PASSWORD: "hunter2"},
    )
    entry.add_to_hass(hass)

    with patch(
        "custom_components.lksystems.LKSystemsManager", return_value=fake_manager
    ):
        assert not await hass.config_entries.async_setup(entry.entry_id)
        await hass.async_block_till_done()

    flows = hass.config_entries.flow.async_progress_by_handler(
        DOMAIN, include_uninitialized=True
    )
    assert any(
        flow["context"].get("source") == SOURCE_REAUTH
        and flow["context"].get("entry_id") == entry.entry_id
        for flow in flows
    )


async def test_entry_added_through_the_config_flow_has_no_historical_unavailable_noise_issue(
    hass, fake_manager
):
    """A new user never ran a version with the unavailable-flapping bug, so
    they must not be told to purge history they don't have."""
    with patch(
        "custom_components.lksystems.LKSystemsManager", return_value=fake_manager
    ):
        result = await hass.config_entries.flow.async_init(
            DOMAIN, context={"source": "user"}
        )
        result = await hass.config_entries.flow.async_configure(
            result["flow_id"],
            {CONF_USERNAME: "user@example.com", CONF_PASSWORD: "hunter2"},
        )
        await hass.async_block_till_done()

    entry = result["result"]
    assert get_issue(hass, _issue_id("historical_unavailable_noise", entry.entry_id)) is None


async def test_entry_predating_the_availability_fix_gets_the_historical_unavailable_noise_issue_on_migration(
    hass, fake_manager
):
    entry = await _setup_entry(
        hass, fake_manager, minor_version=MINOR_VERSION_BEFORE_AVAILABILITY_FIX
    )

    assert get_issue(hass, _issue_id("historical_unavailable_noise", entry.entry_id)) is not None
    assert entry.minor_version == ConfigFlow.MINOR_VERSION


async def test_entry_from_a_newer_major_version_is_not_set_up(hass, fake_manager):
    """A downgrade past a major version bump can't be migrated backwards."""
    entry = MockConfigEntry(
        domain=DOMAIN,
        data={CONF_USERNAME: "user@example.com", CONF_PASSWORD: "hunter2"},
        version=ConfigFlow.VERSION + 1,
    )
    entry.add_to_hass(hass)

    with patch(
        "custom_components.lksystems.LKSystemsManager", return_value=fake_manager
    ):
        assert not await hass.config_entries.async_setup(entry.entry_id)
        await hass.async_block_till_done()

    assert get_issue(hass, _issue_id("historical_unavailable_noise", entry.entry_id)) is None
