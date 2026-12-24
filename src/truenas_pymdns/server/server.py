"""Main mDNS daemon orchestrator."""
from __future__ import annotations

import asyncio
import logging
import time
from ipaddress import IPv6Address

from truenas_pydiscovery_utils.sockaddr import SockAddr
from truenas_pydiscovery_utils.daemon import ConfigDaemon
from truenas_pydiscovery_utils.status import StatusWriter

from .config import DaemonConfig, ServiceConfig, get_hostname
from .core.announcer import Announcer
from .core.conflict import generate_alternative_name
from .core.entry_group import EntryGroup, OwnedRecord
from .core.goodbye import send_goodbye
from .core.prober import Prober
from truenas_pymdns.protocol.constants import (
    ANNOUNCE_COUNT,
    EntryGroupState,
    LINK_FLAP_ANNOUNCE_COUNT,
    LINK_FLAP_PROBE_DELAY,
    LINK_FLAP_WINDOW,
    LINK_NORMAL_PROBE_DELAY,
    MAX_PROBE_RESTARTS,
    QType,
)
from truenas_pymdns.protocol.message import MDNSMessage
from truenas_pymdns.protocol.records import (
    AAAARecordData,
    ARecordData,
    MDNSRecord,
    MDNSRecordKey,
    PTRRecordData,
    SRVRecordData,
    TXTRecordData,
)
from .net.interface import InterfaceInfo, resolve_interface
from .net.transport import MDNSTransport
from .query.responder import Responder
from .service.file_loader import (
    ServiceKey,
    load_service_directory,
    service_to_entry_group,
)
from .service.registry import ServiceRegistry

logger = logging.getLogger(__name__)


class PerInterfaceState:
    """Holds all per-interface mDNS state."""

    __slots__ = (
        "iface", "transport",
        "responder", "prober", "announcer",
    )

    def __init__(self, iface: InterfaceInfo, config: DaemonConfig) -> None:
        self.iface = iface
        self.transport = MDNSTransport(
            interface_index=iface.index,
            interface_name=iface.name,
            interface_addr_v4=(
                str(iface.addrs_v4[0]) if iface.addrs_v4 else None
            ),
            use_ipv4=config.server.use_ipv4,
            use_ipv6=config.server.use_ipv6,
            disallow_other_stacks=config.server.disallow_other_stacks,
        )
        self.responder: Responder | None = None
        self.prober: Prober | None = None
        self.announcer: Announcer | None = None

    async def stop(self) -> None:
        """Cancel every owned sub-task and stop the transport.

        Goodbye traffic is the daemon's job — it needs access to the
        record registry to choose what to say goodbye about — so
        that stays in ``_stop`` / reload paths.  This method handles
        resource teardown only.
        """
        if self.responder is not None:
            self.responder.cancel_all()
        if self.prober is not None:
            self.prober.cancel_all()
        if self.announcer is not None:
            self.announcer.cancel_all()
        await self.transport.stop()


class MDNSServer(ConfigDaemon):
    """Top-level mDNS daemon."""

    def __init__(self, config: DaemonConfig) -> None:
        # ``ConfigDaemon`` initialises ``_config`` and
        # ``_prev_config`` (and provides the stash-on-apply_config
        # scaffolding ``_reload`` diffs against).
        super().__init__(logger, config)
        self._hostname = get_hostname(config.server)
        # The name config is read once, here.  host-name/domain-name
        # are fixed for the life of the process (see ``_reload``), so
        # the domain is snapshotted rather than re-read from the
        # live, SIGHUP-swapped ``_config`` — a §9 conflict rename
        # must not pick up a config edit the reload path refused.
        self._domain = config.server.domain_name
        self._fqdn = f"{self._hostname}.{self._domain}"
        self._interfaces: dict[int, PerInterfaceState] = {}
        self._registry = ServiceRegistry()
        self._entry_groups: list[EntryGroup] = []
        # Index from service identity to its registered ``EntryGroup``.
        # Populated by ``_load_static_services`` and drained by the
        # delta-reload path so services.d edits can add or remove
        # individual services without goodbyeing the whole registry.
        # Kept in lock-step with the subset of ``_entry_groups`` that
        # came from services.d.
        self._service_groups: dict[ServiceKey, EntryGroup] = {}
        # The host-address groups, one per interface (see
        # ``_register_host_addresses``).  Tracked separately from the
        # services.d groups because a host name conflict on any one
        # interface has to rename the host on all of them
        # (RFC 6762 §14).
        self._host_groups: list[EntryGroup] = []
        self._status = StatusWriter(config.rundir, logger)
        # Tracks in-flight conflict-resolution tasks spawned by
        # _on_conflict() so they can be cancelled on shutdown.
        self._conflict_tasks: list[asyncio.Task[None]] = []
        # True while a §9 host rename is re-registering the whole
        # registry.  A conflict raised against the half-published
        # records is dropped rather than queued: renaming again from
        # inside the rebuild would re-enter ``_reregister_all`` and
        # cancel the rebuild partway through.  Convergence comes from
        # the rename loop in ``_rename_host_after_conflict`` instead,
        # which re-checks the host groups after every rebuild and
        # renames again while any is still in COLLISION.
        self._rehoming = False
        # Restart budget for the §9 host rename, mirroring
        # mDNSResponder's persistent per-record ``ProbeRestartCount``:
        # it survives across ``_rename_host_after_conflict`` calls
        # because the losing probe of a capped run queues one more
        # conflict task, which must not restart the loop with a fresh
        # budget.  Reset on convergence and by ``_full_rebuild_reload``.
        self._rename_restarts = 0
        # Serializes the whole-registry mutation paths — full
        # rebuild, service delta, and the §9 rename's re-register —
        # against each other.  Each of them awaits while
        # ``_entry_groups`` / ``_service_groups`` / the registry are
        # mid-transition, and an interleaved peer would append to or
        # clear collections the other is still walking.  Created
        # lazily per running loop by ``_get_rebuild_lock``.
        self._rebuild_lock: asyncio.Lock | None = None
        self._rebuild_lock_loop: asyncio.AbstractEventLoop | None = None
        # Flap-detection state per ifindex (see LINK_FLAP_WINDOW):
        # time of most recent re-probe-triggering link-up and the
        # currently-pending _on_link_up task (used to coalesce
        # multiple flaps into a single re-probe).
        self._last_link_up: dict[int, float] = {}
        self._pending_link_ups: dict[int, asyncio.Task[None]] = {}
        # In-flight announcement tasks per registered group (keyed by
        # id(group)).  Lets the reload paths cancel a specific group's
        # ~7 s announce sequence before goodbye + re-register, so a
        # straggler tick can't re-multicast old-name records after the
        # goodbye that withdrew them (RFC 6762 §8.4 / §10.1).
        self._announce_tasks: dict[int, list[asyncio.Task[None]]] = {}

    async def _start(self, loop: asyncio.AbstractEventLoop) -> None:
        logger.info("Starting mDNS daemon: %s", self._fqdn)

        if not self._config.server.interfaces:
            logger.error("No interfaces configured — refusing to start")
            self._shutdown_event.set()
            return

        # Resolve interface names to indexes + addresses, start transports
        await self._setup_interfaces(loop)

        # Load static services
        await self._load_static_services()

        # Register host address records (discovered from interfaces)
        self._register_host_addresses()

        await self._probe_and_announce_all()

        logger.info(
            "mDNS daemon started with %d services on %d interfaces",
            len(self._entry_groups), len(self._interfaces),
        )

    async def _stop(self) -> None:
        logger.info("Stopping mDNS daemon")

        for task in self._conflict_tasks:
            task.cancel()
        self._conflict_tasks.clear()

        self._goodbye_all_interfaces()

        for ifstate in self._interfaces.values():
            await ifstate.stop()

        loop = asyncio.get_running_loop()
        await loop.run_in_executor(None, self._write_status)
        logger.info("mDNS daemon stopped")

    # -- Interface setup ------------------------------------------------------

    async def _setup_interfaces(
        self, loop: asyncio.AbstractEventLoop,
    ) -> None:
        """Resolve configured interface names and start transports."""
        for name in self._config.server.interfaces:
            iface = await loop.run_in_executor(
                None, resolve_interface, name,
            )
            if iface is None:
                continue
            await self._setup_transport(iface, loop)

    async def _setup_transport(
        self, iface: InterfaceInfo, loop: asyncio.AbstractEventLoop,
    ) -> None:
        if iface.index in self._interfaces:
            return

        ifstate = PerInterfaceState(iface, self._config)
        await ifstate.transport.start(loop, self._handle_message)

        if not ifstate.transport.is_active:
            return

        self._attach_handlers(ifstate, loop)
        self._interfaces[iface.index] = ifstate
        logger.info(
            "Interface %s (index %d, v4=%s, v6=%d addrs) ready",
            iface.name, iface.index,
            iface.addrs_v4[0] if iface.addrs_v4 else "none",
            len(iface.addrs_v6),
        )

    def _attach_handlers(
        self, ifstate: PerInterfaceState, loop: asyncio.AbstractEventLoop,
    ) -> None:
        """Give *ifstate* the responder, prober and announcer that send
        through its transport."""
        transport = ifstate.transport

        # ``MDNSTransport.send_message`` fills both Responder roles:
        # multicast with no address, unicast when one is given.
        ifstate.responder = Responder(
            transport.send_message,
            transport.send_message,
            self._registry,
        )
        ifstate.responder.start(loop)

        ifstate.prober = Prober(
            transport.send_message,
            self._on_conflict,
            owns=self._owns_record,
        )

        ifstate.announcer = Announcer(transport.send_message)

    # -- Message handling -----------------------------------------------------

    def _owns_record(self, record: MDNSRecord) -> bool:
        """True if *record* is identical to one we publish, on any
        interface.

        The conflict checks ask this before they treat a record as a
        peer's (``Prober``, ``_check_established_conflicts``), because
        two of our interfaces on one link hear each other.  RFC 6762
        §14: "If the two networks are bridged together, then packets
        the host sends on one interface will arrive on the other
        interface a few milliseconds later, and care must be taken to
        ensure that this bridging does not cause problems".  What
        arrives carries the other interface's addresses, which §6.2
        keeps out of this one's host group, so a check against this
        interface's records alone takes them for a peer's: the
        interface probing second loses its own host name to the
        interface that probed first, and every rename after that loses
        the same way.  (Linux drops the IPv4 copies on arrival, their
        source being one of the host's own addresses, but delivers the
        IPv6 ones.)

        RFC 6762 §9: "resource records with identical rdata are never
        considered inconsistent, even if they originate from different
        hosts".  Both references apply that across interfaces: avahi's
        ``handle_conflict`` (``server.c:241``) and ``incoming_probe``
        (``server.c:196``) look the key up among the entries of every
        interface and call an identical one ours, and mDNSResponder's
        ``AdvertiseInterface`` puts every interface's address record in
        one RRSet (``mDNS.c:13926``), whose members ``PacketRRConflict``
        never counts against each other (``mDNS.c:7980``).

        A group in COLLISION does not count: its names were conceded
        (§9).
        """
        return any(
            group.state != EntryGroupState.COLLISION
            and record in group.records
            for group in self._entry_groups
        )

    def _handle_message(
        self, message: MDNSMessage, source: SockAddr, ifindex: int,
    ) -> None:
        ifstate = self._interfaces.get(ifindex)
        if ifstate is None:
            return

        self._status.inc(
            "queries_received" if message.is_query
            else "responses_received"
        )

        if message.is_query:
            if ifstate.responder:
                ifstate.responder.handle_query(message, source, ifindex)
                if message.authorities:
                    ifstate.responder.handle_probe_query(
                        message, source, ifindex,
                    )
        else:
            if ifstate.responder:
                ifstate.responder.suppress_if_answered(message, ifindex)
            if ifstate.prober:
                ifstate.prober.handle_incoming(message, source)

            self._check_cooperating_responders(message, ifindex)
            self._check_established_conflicts(message, ifindex, source)

    # -- Service management ---------------------------------------------------

    async def _load_static_services(self) -> None:
        loop = asyncio.get_running_loop()
        services = await loop.run_in_executor(
            None, load_service_directory, self._config.service_dir,
        )
        for svc in services:
            key = ServiceKey.from_config(svc, self._hostname, self._fqdn)
            if key in self._service_groups:
                self._warn_duplicate_service(key)
                continue
            await self._register_service_group(key, svc)

    async def _register_service_group(
        self, key: ServiceKey, svc: ServiceConfig,
    ) -> EntryGroup:
        """Build *svc*'s entry group and register it under *key* in
        ``_entry_groups`` / ``_service_groups``."""
        loop = asyncio.get_running_loop()
        iface_indexes = None
        if svc.interfaces:
            iface_indexes = []
            for name in svc.interfaces:
                iface = await loop.run_in_executor(
                    None, resolve_interface, name,
                )
                if iface is not None:
                    iface_indexes.append(iface.index)

        group = service_to_entry_group(
            svc, self._hostname, self._fqdn, iface_indexes,
        )
        self._entry_groups.append(group)
        self._service_groups[key] = group
        return group

    @staticmethod
    def _warn_duplicate_service(key: ServiceKey) -> None:
        """Log a dropped duplicate services.d definition.

        Two .conf files defining the same service would register the
        same records twice; the second copy contributes nothing to
        the wire and breaks the delta reload's service-key index.
        """
        logger.warning(
            "Duplicate service %s.%s on port %d — skipping",
            key.instance_name, key.service_type, key.port,
        )

    def _register_host_addresses(self) -> None:
        """Create A/AAAA records from discovered interface addresses.

        One entry group per interface, each bound to that interface via
        ``EntryGroup.interfaces``, holding only the addresses that
        interface actually has.  RFC 6762 §6.2 requires a responder to
        "include all addresses that are valid on the interface on which
        it is sending the message, and MUST NOT include addresses that
        are not valid on that interface (such as addresses that may be
        configured on the host's other interfaces)", restated as a
        MUST for multihomed hosts in §14.

        Binding at the group level is what makes that hold everywhere:
        ``ServiceRegistry.lookup`` filters by
        ``group.interfaces``, so direct answers, the SRV additionals a
        DNS-SD browse pulls in, probes, announcements and goodbyes all
        inherit the scoping from this one assignment.

        Avahi models it the same way — one entry group per address,
        registered against ``a->interface->hardware->index``
        (``avahi_interface_address_update_rrs`` in
        avahi-core/iface.c:45) — as does mDNSResponder, whose
        address record hangs off the per-interface
        ``NetworkInterfaceInfo`` and is stamped with its
        ``InterfaceID`` (``AdvertiseInterface`` in mDNSCore/mDNS.c).

        Only registers addresses for address families where the
        transport is actually active.

        IPv6 link-local addresses are published only when the interface
        has no IPv6 address beyond link-local ones, as avahi publishes
        them (``avahi_interface_address_is_relevant`` in
        avahi-core/iface.c:702).  ``enumerate_addresses`` leaves out
        deprecated addresses, so, as in avahi, a deprecated routable
        address does not hold back a link-local one.  This departs from
        RFC 6762 §6.2, under which a response "MUST include all addresses
        that are valid on the interface" (for an interface with both a
        link-local and a routable IPv6 address, "both should be
        included"), and from mDNSResponder's POSIX port, which
        advertises every interface address (``SetupInterfaceList`` in
        mDNSPosix/mDNSPosix.c); we follow avahi.
        """
        self._host_groups.clear()
        for ifstate in self._interfaces.values():
            self._add_host_group(ifstate)

    def _add_host_group(self, ifstate: PerInterfaceState) -> EntryGroup | None:
        """Register *ifstate*'s host address group (see
        ``_register_host_addresses``); None if it has no address to
        publish."""
        group = EntryGroup()
        if ifstate.transport.has_ipv4:
            for v4 in ifstate.iface.addrs_v4:
                group.add_address(self._fqdn, str(v4))
        if ifstate.transport.has_ipv6:
            for v6 in _published_v6(ifstate.iface.addrs_v6):
                group.add_address(self._fqdn, str(v6))
        if not group.records:
            return None
        group.interfaces = [ifstate.iface.index]
        self._entry_groups.append(group)
        self._host_groups.append(group)
        return group

    def _goodbye_all_interfaces(self) -> None:
        """Multicast TTL=0 goodbyes for every registered record, per
        interface (RFC 6762 §10.1)."""
        for ifstate in self._interfaces.values():
            owned = self._registry.get_all_records(ifstate.iface.index)
            if not owned:
                continue
            logger.info(
                "Goodbye: %d records for interface %s",
                len(owned), ifstate.iface.name,
            )
            send_goodbye(
                ifstate.transport.send_message,
                [ow.record for ow in owned],
            )

    async def _probe_and_announce_all(self) -> None:
        """Probe and announce every entry group.

        Walks a snapshot: a probe conflict raised mid-loop schedules
        ``_resolve_conflict``, and a host-name conflict there replaces
        ``_entry_groups`` wholesale (RFC 6762 §9).
        """
        for group in list(self._entry_groups):
            await self._probe_and_announce(group)

    async def _probe_and_announce(
        self, group: EntryGroup,
        announce_count: int = ANNOUNCE_COUNT,
    ) -> None:
        """Drive *group* through probing and announcing.

        *announce_count* lets callers scale back announcement traffic —
        link-flap handling passes ``LINK_FLAP_ANNOUNCE_COUNT`` (1) to
        avoid flooding the network when an interface bounces rapidly
        (see ``LINK_FLAP_WINDOW``).
        """
        if group not in self._entry_groups:
            # A concurrent re-registration discarded this group — the
            # §9 host rename rebuilds every group under the new name
            # while a startup or reload loop may still be walking a
            # snapshot of the old ones.  Probing it now would put the
            # name we just conceded back on the wire.
            return

        unique = group.get_unique_records()
        if not unique:
            group.set_state(EntryGroupState.ESTABLISHED)
            self._registry.add_group(group)
            return

        group.set_state(EntryGroupState.REGISTERING)

        for ifstate in self._interfaces.values():
            if not group.publishes_on(ifstate.iface.index):
                continue
            if ifstate.prober is None:
                continue

            success = await ifstate.prober.probe(unique)
            if not success:
                group.set_state(EntryGroupState.COLLISION)
                logger.warning(
                    "Probe conflict, will retry with alternative name"
                )
                return

        group.set_state(EntryGroupState.ESTABLISHED)
        self._registry.add_group(group)

        for ifstate in self._interfaces.values():
            if not group.publishes_on(ifstate.iface.index):
                continue
            if ifstate.announcer:
                task = ifstate.announcer.schedule_announce(
                    group.records, count=announce_count,
                )
                self._track_announce(group, task)

    def _track_announce(
        self, group: EntryGroup, task: asyncio.Task[None],
    ) -> None:
        """Record *task* as an in-flight announce for *group* so a
        reload can cancel just this group's stragglers."""
        gid = id(group)
        self._announce_tasks.setdefault(gid, []).append(task)
        task.add_done_callback(
            lambda t: self._untrack_announce(gid, t)
        )

    def _untrack_announce(self, gid: int, task: asyncio.Task[None]) -> None:
        tasks = self._announce_tasks.get(gid)
        if tasks and task in tasks:
            tasks.remove(task)
            if not tasks:
                self._announce_tasks.pop(gid, None)

    def _cancel_group_announces(self, group: EntryGroup) -> bool:
        """Cancel every in-flight announce task for *group*.

        Used by the service-delta reload before goodbyeing a removed
        service: a blanket ``announcer.cancel_all()`` would also
        truncate the announce sequences of the services being kept,
        since one per-interface Announcer batches every group's tasks.

        Returns True if any task was still in flight — meaning a
        snapshot of the group's records may already be partially
        multicast, and a caller that just withdrew a record can
        re-announce the survivors.
        """
        tasks = self._announce_tasks.pop(id(group), [])
        for task in tasks:
            task.cancel()
        return bool(tasks)

    def _on_conflict(self, records: list[MDNSRecord]) -> None:
        """RFC 6762 s9: on conflict, rename and re-probe."""
        loop = asyncio.get_running_loop()
        task = loop.create_task(self._resolve_conflict(records))
        self._conflict_tasks.append(task)
        task.add_done_callback(
            lambda t: self._conflict_tasks.remove(t)
            if t in self._conflict_tasks else None
        )

    async def _resolve_conflict(self, records: list[MDNSRecord]) -> None:
        """RFC 6762 §9: give up the contested name and re-register.

        A service-instance collision is local to its group — rename
        that group's records and re-probe.  A *host name* collision is
        not: the host FQDN is also every service's SRV target, so it
        has to move everywhere at once.  ``_rename_host_after_conflict``
        handles that case.
        """
        for group in self._entry_groups:
            if group.state != EntryGroupState.COLLISION:
                continue
            if group in self._host_groups:
                await self._rename_host_after_conflict()
                return
            # Snapshot every record reference BEFORE rename.  The
            # MDNSRecord objects are not mutated by ``_rename_group``;
            # it rebinds ``ow.record`` to a new instance, so these
            # snapshots still point at the pre-rename (old-name) form.
            pre_records = [ow.record for ow in group.owned_records]
            old_primary, new_primary = _rename_group(group)
            if old_primary is None or new_primary is None:
                logger.error(
                    "Cannot resolve conflict for group with no "
                    "SRV records — giving up"
                )
                continue
            logger.warning(
                "Name conflict: %s -> %s", old_primary, new_primary,
            )
            # RFC 6762 §8.4 / BCT II.16: emit TTL=0 goodbyes for the
            # OLD form of every shared record whose identity changes
            # on rename.  Unique records (SRV/TXT/A/AAAA) are excluded:
            # their new announcement carries the cache-flush bit which
            # evicts old rdata from peer caches.  Mirrors Apple
            # mDNSResponder's ``mDNS_Deregister_internal``
            # (mDNSCore/mDNS.c:2230-2243), which only schedules TTL=0
            # retransmits for ``kDNSRecordTypeShared`` records on
            # ``mDNS_Dereg_conflict``.
            obsolete = _obsolete_shared_records(pre_records, old_primary)
            if obsolete:
                for ifstate in self._interfaces.values():
                    if not group.publishes_on(ifstate.iface.index):
                        continue
                    send_goodbye(ifstate.transport.send_message, obsolete)
            group.set_state(EntryGroupState.UNCOMMITTED)
            await self._probe_and_announce(group)
            break

    async def _rename_host_after_conflict(self) -> None:
        """RFC 6762 §9: we lost the probe for our own host name.

        §9 says the loser "MUST cease using the name, and reconfigure".
        The conceded name now belongs to the winning host, and it is
        more than the A/AAAA key: it is also every service's SRV
        target and, for ``instance_name = %h``, part of the instance
        name — so the whole registry comes back under the new name.

        Re-registering everything also satisfies §14 ("In the event of
        a name conflict on *any* interface, a host should configure a
        new host name") for free — every per-interface host group is
        rebuilt from the new ``_fqdn``, so no link is left answering to
        the name we just conceded.

        This is Avahi's model: its daemon withdraws the static services
        and hosts, sets ``avahi_alternative_host_name`` via
        ``avahi_server_set_host_name``, and re-adds everything once the
        server is running again, at which point a service with no
        explicit host picks up ``s->host_name_fqdn``.  mDNSResponder
        reaches the same end state differently, rewriting every
        ``AutoTarget`` record in place from ``mDNS_SetFQDN``.

        The won name is process state, not config: nothing re-derives
        it from ``_config``, so it survives every SIGHUP — the domain
        half comes from the startup snapshot ``_domain`` for the same
        reason.  Neither reference implementation persists it across
        a restart and neither do we — Avahi likewise re-probes from
        the configured name on startup and renames again if the
        conflict is still there.

        The rename loops until the probes for the new host groups come
        back clean, per §9: "Probe again, and repeat as necessary
        until a unique name is found."  Both references re-fire the
        rename on every conflict — mDNSResponder's
        ``mDNS_HostNameCallback`` runs ``IncrementLabelSuffix`` +
        ``mDNS_SetFQDN`` again each time, avahi re-enters
        ``AVAHI_SERVER_COLLISION`` and picks
        another ``avahi_alternative_host_name``.  Here a conflict
        against the renamed-to name surfaces as a rebuilt host group
        left in COLLISION (its nested rename attempt was dropped by
        the ``_rehoming`` guard), so the loop's post-rebuild check is
        what carries the retry.  Pacing is inherited from the prober:
        each iteration costs real probe rounds, and the §8.1 conflict
        rate limit backs off a pathological run.

        The retry is bounded by ``MAX_PROBE_RESTARTS`` via the
        persistent ``_rename_restarts`` budget: once that many
        rebuilds have failed, the loop stops with an error and every
        later conflict-driven call no-ops instead of renaming
        forever.  §9 step 5 says a responder that cannot find an
        unused name "should log an error message to inform the user
        or operator of this fact", and mDNSResponder bounds the same
        retry with ``MAX_PROBE_RESTARTS`` against the record's
        persistent
        restart count (``mDNSCoreReceiveResponse``).  The budget has
        to outlive one call: the losing probe of the final attempt
        queues one more conflict task, which would otherwise restart
        the loop fresh.  The host groups then stay in COLLISION —
        withdrawn, answering nowhere — until a full rebuild reload
        or a restart resets the budget.

        Runs under ``_rebuild_lock`` so the rebuild can't interleave
        with a SIGHUP reload's own registry mutation.
        """
        if self._rename_restarts >= MAX_PROBE_RESTARTS:
            # Budget exhausted by a previous run — typically this is
            # the conflict task its own losing probe queued.  A full
            # rebuild reload (or restart) is the recovery path.
            logger.debug(
                "Host rename restart budget exhausted — ignoring "
                "conflict for %s", self._fqdn,
            )
            return
        if self._rehoming:
            # A conflict raised against the records we are in the
            # middle of re-registering.  Renaming again from here would
            # re-enter ``_reregister_all`` and cancel this rebuild
            # partway through; drop it — the loop below re-checks the
            # host groups after the rebuild and renames again if the
            # conflict marked one COLLISION.
            logger.info(
                "Host rename already in progress — ignoring nested "
                "conflict for %s", self._fqdn,
            )
            return

        self._rehoming = True
        try:
            async with self._get_rebuild_lock():
                while True:
                    old_fqdn = self._fqdn
                    self._hostname = generate_alternative_name(
                        self._hostname,
                    )
                    self._fqdn = f"{self._hostname}.{self._domain}"
                    logger.warning(
                        "Host name conflict: %s -> %s",
                        old_fqdn, self._fqdn,
                    )
                    await self._reregister_all()
                    if not any(
                        g.state == EntryGroupState.COLLISION
                        for g in self._host_groups
                    ):
                        self._rename_restarts = 0
                        break
                    self._rename_restarts += 1
                    if self._rename_restarts >= MAX_PROBE_RESTARTS:
                        logger.error(
                            "Host name conflict persists after %d "
                            "renames — giving up until the next "
                            "reload or restart (RFC 6762 §9: \"This "
                            "situation should never occur in normal "
                            "operation\")",
                            self._rename_restarts,
                        )
                        break
        finally:
            self._rehoming = False

    def _check_cooperating_responders(
        self, message: MDNSMessage, ifindex: int,
    ) -> None:
        """RFC 6762 s6.6: re-announce if peer's TTL < 50% of ours."""
        ifstate = self._interfaces.get(ifindex)
        if ifstate is None or ifstate.announcer is None:
            return
        for rr in message.answers:
            our_owned = self._registry.lookup(
                rr.key.name, rr.key.rtype, ifindex,
            )
            for ow in our_owned:
                # RFC 6762 §16: case-insensitive rdata comparison for
                # name-bearing types (PTR/SRV targets).  Byte-exact
                # ``rdata_wire()`` would miss compression-driven case
                # differences when our own packets echo back via
                # IP_MULTICAST_LOOP.
                if ow.record.data == rr.data:
                    if rr.ttl < ow.record.ttl // 2:
                        ifstate.announcer.schedule_announce([ow.record])

    def _check_established_conflicts(
        self, message: MDNSMessage, ifindex: int, source: SockAddr | tuple[()] = (),
    ) -> None:
        """RFC 6762 §9 / BCT II.6 "SUBSEQUENT CONFLICT".

        When a peer response carries a unique (cache-flush) record
        with the same name+type as one of our ESTABLISHED records but
        different rdata, we MUST reset that record back to probing
        state and re-probe with the SAME name.  A real peer will
        answer our re-probe (triggering the §8.2 path → rename), a
        stale echo will go unanswered (re-probe succeeds, no rename).

        Mirrors Apple mDNSResponder's ``kDNSRecordTypeVerified``
        branch in ``mDNSCoreReceiveResponse`` (mDNSCore/mDNS.c:10315-10328):
        ``RecordType`` resets to ``kDNSRecordTypeUnique``,
        ``ProbeCount`` to ``DefaultProbeCountForTypeUnique`` (3),
        ``RecordProbeFailure`` increments the rate-limit counter.

        A conflict against a record that skipped probing (§8.1,
        ``should_probe`` False) takes mDNSResponder's other branch
        instead: the record is discarded, not re-probed — see
        ``_discard_known_unique_conflict``.
        """
        # Collect (name_lower, rtype) pairs whose peer rdata differs
        # from *every* UNIQUE (cache-flush) record we own on this
        # interface.  Shared records (e.g. service PTR) can coexist;
        # different rdata is not a conflict for them.
        #
        # The peer's rdata is a conflict iff it isn't already in our
        # RRSET.  A host with multiple IPv6 addresses on one
        # interface owns several AAAA records for the same (name,
        # type); ``IP_MULTICAST_LOOP=1`` echoes each back to us.  A
        # naive loop that flags on the first mismatch would see
        # echoed-AAAA-#2 as a conflict against our owned-AAAA-#1 and
        # trip the probe loop even though #2 is in our own RRSET.
        #
        # RFC 6762 §16 requires case-insensitive rdata comparison for
        # name-bearing record types (PTR/SRV target) — ``data ==``
        # delegates to ``RecordData._identity`` which case-folds
        # appropriately.  A byte-exact ``rdata_wire()`` compare would
        # flag our own multicast-loopback echo as a conflict whenever
        # name compression re-encodes a target in a different case
        # than our in-memory copy.
        conflicts: set[tuple[str, QType]] = set()
        for rr in message.answers:
            # RFC 6762 §10.1: TTL=0 is a goodbye — a withdrawal, not
            # an assertion — so different rdata in one is a peer
            # retracting its own record, not claiming ours.
            # mDNSResponder gates identically (``rroriginalttl > 0``
            # before ``PacketRRConflict``), and avahi ignores
            # goodbyes that match none of its own records.
            if rr.ttl == 0:
                continue
            owned = self._registry.lookup(
                rr.key.name, rr.key.rtype, ifindex,
            )
            unique_owned = [
                ow for ow in owned if ow.record.cache_flush
            ]
            if not unique_owned:
                continue
            if any(ow.record.data == rr.data for ow in unique_owned):
                continue
            if self._owns_record(rr):
                # Ours from another interface on this link (RFC 6762
                # §14), not a peer's: see ``_owns_record``.
                continue
            if any(ow.should_probe for ow in unique_owned):
                conflicts.add((rr.key.name.lower(), rr.key.rtype))
            else:
                # A record whose uniqueness was assumed rather than
                # claimed by probing (§8.1) was never Verified, so a
                # peer disagreeing about it is not something
                # re-probing could settle — withdraw ours instead.
                self._discard_known_unique_conflict(
                    unique_owned, rr, source,
                )
        if not conflicts:
            return

        loop = asyncio.get_running_loop()
        for group in self._entry_groups:
            if group.state != EntryGroupState.ESTABLISHED:
                continue
            if not group.publishes_on(ifindex):
                continue
            matched = any(
                ow.record.cache_flush and ow.should_probe and (
                    ow.record.key.name.lower(), ow.record.key.rtype,
                ) in conflicts
                for ow in group.owned_records
            )
            if not matched:
                continue
            src_desc = (
                f"{source[0]}" if source else "unknown"
            )
            logger.warning(
                "RFC 6762 §9: peer rdata conflict from %s on %s — "
                "resetting group to probing state (same name)",
                src_desc,
                sorted(
                    name for name, _rt in conflicts
                ),
            )
            self._registry.remove_group(group)
            group.set_state(EntryGroupState.UNCOMMITTED)
            task = loop.create_task(self._probe_and_announce(group))
            self._conflict_tasks.append(task)
            task.add_done_callback(
                lambda t: self._conflict_tasks.remove(t)
                if t in self._conflict_tasks else None
            )

    def _discard_known_unique_conflict(
        self, owned: list[OwnedRecord], peer: MDNSRecord, source: SockAddr | tuple[()],
    ) -> None:
        """Withdraw an un-probed unique record a peer has contradicted.

        Re-probing cannot settle this conflict: the reverse address
        PTR's name is derived from the address, so no rename moves it
        out of the peer's way, and the §9 loser can only "cease using
        the name" by ceasing to publish the record.  Mirrors Apple
        mDNSResponder's ``kDNSRecordTypeKnownUnique`` branch in
        ``mDNSCoreReceiveResponse``: "We assumed this record must be
        unique, but we were wrong.  (e.g. There are two mDNSResponders
        on the same machine giving different answers for the reverse
        mapping record, or there are two machines on the network using
        the same IP address.)  This is simply a misconfiguration, and
        there's nothing we can do to fix it -- e.g. it's not our job
        to be trying to change the machine's IP address.  We just
        discard our record to avoid continued conflicts (as we do for
        a conflict on our Unique records) and get on with life."

        No goodbye is sent: per mDNSResponder's
        ``mDNS_Deregister_internal`` on ``mDNS_Dereg_conflict``,
        TTL=0 withdrawal is for shared
        records only — the peer's own cache-flush announcements are
        what correct peer caches.  A later rebuild (host rename,
        reload) re-publishes the record; if the underlying address
        conflict is still there, the peer's next answer discards it
        again.

        The record is also dropped from every path that holds a
        pre-removal reference and could keep asserting it after the
        discard (RFC 6762 §8.4 / §10.1): in-flight announce tasks,
        which snapshot ``group.records``, are cancelled, and deferred
        responder batches shed it.  The group's surviving records
        then get a fresh announce sequence, keeping them at §8.3's
        "at least two unsolicited responses".
        """
        touched: list[EntryGroup] = []
        for ow in owned:
            for group in self._entry_groups:
                if group.remove_record(ow):
                    if group not in touched:
                        touched.append(group)
                    break
        for ifstate in self._interfaces.values():
            if ifstate.responder is not None:
                ifstate.responder.drop_pending(owned)
        for group in touched:
            if not self._cancel_group_announces(group):
                # No announce was in flight, so nothing stale is on
                # the wire and the survivors' sequences completed.
                continue
            if not group.records:
                continue
            for ifstate in self._interfaces.values():
                if not group.publishes_on(ifstate.iface.index):
                    continue
                if ifstate.announcer:
                    task = ifstate.announcer.schedule_announce(
                        group.records,
                    )
                    self._track_announce(group, task)
        logger.warning(
            "RFC 6762 §9: peer %s asserts conflicting rdata for %s "
            "(%s) — discarding our un-probed record (two hosts using "
            "the same IP address?)",
            source[0] if source else "unknown",
            peer.key.name, peer.key.rtype.name,
        )

    async def _on_link_up(self, ifindex: int) -> None:
        """BCT II.17 / RFC 6762 §8.3 hot-plug re-probe with flap
        throttling.

        Called by the composite's ``InterfaceMonitor`` when *ifindex*
        comes up.  As in mDNSResponder's ``mDNS_RegisterInterface``
        (``mDNSCore/mDNS.c:14174``), probing waits 0.5s to let stale
        echoes of our own packets from before the transition die out.
        A link that comes up again within ``LINK_FLAP_WINDOW`` waits
        5s instead and announces once; that throttling is our policy
        (see ``LINK_FLAP_WINDOW``).

        If a second link-up arrives for the same ifindex during the
        defer window, the still-sleeping prior task is cancelled so
        we coalesce into a single re-probe rather than pile up
        overlapping tasks.
        """
        # Coalesce: cancel any in-flight _on_link_up for this ifindex.
        prior = self._pending_link_ups.get(ifindex)
        if prior is not None and not prior.done():
            prior.cancel()
        current = asyncio.current_task()
        if current is not None:
            self._pending_link_ups[ifindex] = current

        now = time.monotonic()
        last = self._last_link_up.get(ifindex)
        # Stamp *now* as the most recent link-up event BEFORE the
        # defer; this way a follow-up flap detects "we just saw an
        # up event" even when the prior task was cancelled mid-defer
        # and never completed its re-probe.
        self._last_link_up[ifindex] = now
        if last is not None and (now - last) < LINK_FLAP_WINDOW:
            delay = LINK_FLAP_PROBE_DELAY
            announce_count = LINK_FLAP_ANNOUNCE_COUNT
            logger.warning(
                "Interface %d flapping (last up %.1fs ago) — extended "
                "probe delay %.1fs, reduced announcements to %d",
                ifindex, now - last, delay, announce_count,
            )
        else:
            delay = LINK_NORMAL_PROBE_DELAY
            announce_count = ANNOUNCE_COUNT

        try:
            await asyncio.sleep(delay)
        except asyncio.CancelledError:
            # A newer _on_link_up supplanted us; let it take over.
            return
        finally:
            # Stop advertising ourselves as the pending task if we
            # haven't been superseded (cancel sets prior != current).
            if self._pending_link_ups.get(ifindex) is current:
                self._pending_link_ups.pop(ifindex, None)

        # Under ``_rebuild_lock``: an interface reconcile triggered by
        # the same link transition re-probes these groups too, and two
        # probes of one group must not overlap.
        async with self._get_rebuild_lock():
            if self._interfaces.get(ifindex) is None:
                return
            affected = self._withdraw_groups_on({ifindex})
            if not affected:
                return
            logger.info(
                "Link up on ifindex %d — re-probing %d group(s)",
                ifindex, len(affected),
            )
            for group in affected:
                await self._probe_and_announce(
                    group, announce_count=announce_count,
                )

    def _withdraw_groups_on(
        self, interface_indexes: set[int],
    ) -> list[EntryGroup]:
        """Take every established group published on any of
        *interface_indexes* out of the registry, ready to probe and
        announce again, and return them."""
        affected = [
            group for group in self._entry_groups
            if group.state == EntryGroupState.ESTABLISHED
            and any(group.publishes_on(i) for i in interface_indexes)
        ]
        for group in affected:
            self._registry.remove_group(group)
            group.set_state(EntryGroupState.UNCOMMITTED)
        return affected

    # -- Interface changes ----------------------------------------------------

    async def _reconcile_interfaces(self) -> None:
        """Bring the interfaces in line with what the system has now.

        Called once interface and address changes have settled (the
        composite's ``InterfaceMonitor``).  Each configured interface
        is resolved again and compared with what it had when its
        transport was set up:

        * one that appeared is set up, and its host addresses are
          registered, probed and announced;
        * one whose addresses changed gets a new transport, since the
          IPv4 socket is bound to the address it started with
          (``IP_MULTICAST_IF`` and the group membership).  The host
          records it no longer publishes are withdrawn with a goodbye,
          sent while the old transport can still send: those of
          addresses it lost, and that of a link-local IPv6 address
          once a routable one has arrived.  A new host group for the
          addresses it publishes now is probed and announced;
        * one that disappeared is torn down, its records with it.

        Every established group published on an interface that
        appeared or changed is then probed and announced again, as when
        a link comes up (``_on_link_up``).  mDNSResponder likewise
        registers the interfaces afresh on any change
        (``mDNSPlatformPosixRefreshInterfaceList``), and avahi publishes
        and withdraws the records of each address as it comes and goes
        (``avahi_interface_address_update_rrs``).  Interfaces whose
        addresses did not change are left alone.  Runs under
        ``_rebuild_lock``.
        """
        if not self._config.server.interfaces:
            return
        loop = asyncio.get_running_loop()
        current: dict[int, InterfaceInfo] = {}
        for name in self._config.server.interfaces:
            iface = await loop.run_in_executor(
                None, resolve_interface, name,
            )
            if iface is not None:
                current[iface.index] = iface
        async with self._get_rebuild_lock():
            await self._apply_interfaces(current, loop)

    async def _apply_interfaces(
        self,
        current: dict[int, InterfaceInfo],
        loop: asyncio.AbstractEventLoop,
    ) -> None:
        """``_reconcile_interfaces`` for the interfaces *current*
        (index to what it has now)."""
        gone = [index for index in self._interfaces if index not in current]
        changed = [
            index for index, iface in current.items()
            if index in self._interfaces
            and not _same_addresses(iface, self._interfaces[index].iface)
        ]
        added = [index for index in current if index not in self._interfaces]
        if not (gone or changed or added):
            return
        logger.info(
            "Interfaces changed: %d appeared, %d changed, %d gone",
            len(added), len(changed), len(gone),
        )
        for index in gone:
            await self._drop_interface(index, None)
        for index in changed:
            await self._drop_interface(index, current[index])
        touched: set[int] = set()
        for index in changed + added:
            await self._setup_transport(current[index], loop)
            if index in self._interfaces:
                touched.add(index)
        if not touched:
            return
        restarted = self._withdraw_groups_on(touched)
        host_groups = [
            group for group in (
                self._add_host_group(self._interfaces[index])
                for index in sorted(touched)
            )
            if group is not None
        ]
        for group in host_groups + restarted:
            await self._probe_and_announce(group)

    async def _drop_interface(
        self, index: int, now: InterfaceInfo | None,
    ) -> None:
        """Tear down interface *index*'s transport and host group.

        *now* is what the interface has now, or None if it is gone.
        While it is still there, the host records of addresses it will
        no longer publish are withdrawn with a goodbye first
        (RFC 6762 §10.1), as avahi's ``avahi_s_entry_group_reset`` says
        goodbye to an address's records when the address stops being
        relevant (``avahi_interface_address_update_rrs``)."""
        ifstate = self._interfaces.pop(index)
        for group in [g for g in self._host_groups if g.interfaces == [index]]:
            self._cancel_group_announces(group)
            if now is not None:
                published = set(now.addrs_v4) | set(_published_v6(now.addrs_v6))
                withdrawn = {
                    record.data.address for record in group.records
                    if isinstance(record.data, (ARecordData, AAAARecordData))
                } - published
                reverse_names = {a.reverse_pointer for a in withdrawn}
                goodbyes = [
                    record for record in group.records
                    if (
                        isinstance(record.data, (ARecordData, AAAARecordData))
                        and record.data.address in withdrawn
                    )
                    or record.key.name in reverse_names
                ]
                if goodbyes:
                    send_goodbye(ifstate.transport.send_message, goodbyes)
            self._registry.remove_group(group)
            self._host_groups.remove(group)
            self._entry_groups.remove(group)
        await ifstate.stop()

    # -- Reload ---------------------------------------------------------------

    def _get_rebuild_lock(self) -> asyncio.Lock:
        """The lock serializing whole-registry mutation paths.

        Created lazily, and re-created when the running loop has
        changed: asyncio primitives bind to the loop that first
        awaits them, and serialization is only meaningful between
        tasks of one loop — the daemon runs a single loop for life,
        while tests drive one server across several short-lived
        loops.
        """
        loop = asyncio.get_running_loop()
        if self._rebuild_lock is None or self._rebuild_lock_loop is not loop:
            self._rebuild_lock = asyncio.Lock()
            self._rebuild_lock_loop = loop
        return self._rebuild_lock

    async def _reload(self) -> None:
        """SIGHUP: reconcile live state with the new config, minimally.

        Picks one of two paths based on what actually changed since
        the previous ``apply_config``:

        * **full rebuild** — interfaces, IPv4/IPv6 toggle, or the
          ``disallow-other-stacks`` bind policy changed, or no
          configuration has been applied yet (``_prev_config is
          None``).  Transports rebuild, every record goodbyes.
        * **service delta** — only ``services.d`` on disk may have
          changed.  Removed services get a targeted goodbye, added
          services probe + announce individually; host A/AAAA
          records and untouched services keep running.

        A changed ``host-name`` / ``domain-name`` is deliberately not
        a reload path.  The name we answer to is fixed for the life of
        the process: it is established by probing at startup and may
        then be moved only by RFC 6762 §9 conflict resolution, whose
        result a reload must not revert.  Changing the configured name
        is a service restart, which middleware already issues — a
        hostname edit goes through ``network.configuration.do_update``,
        whose ``toggle_announcement`` call restarts the daemon rather
        than reloading it."""
        prev = self._prev_config
        cur = self._config

        if (
            prev is None
            or prev.server.interfaces != cur.server.interfaces
            or prev.server.use_ipv4 != cur.server.use_ipv4
            or prev.server.use_ipv6 != cur.server.use_ipv6
            or (prev.server.disallow_other_stacks
                != cur.server.disallow_other_stacks)
        ):
            await self._full_rebuild_reload()
            return

        await self._service_delta_reload()

    async def _full_rebuild_reload(self) -> None:
        """Tear down transports + registry and re-build from scratch.

        The only path that closes and re-opens sockets.  Fires on
        ``interfaces`` / ``use_ipv4`` / ``use_ipv6`` changes (which
        require rebinding) and when no configuration has been applied
        yet (no ``_prev_config`` to diff against, so we don't know
        what changed)."""
        logger.info("Reload: full rebuild")

        # Cancel before taking the lock: a rename task holding
        # ``_rebuild_lock`` unwinds at its next await (its probe
        # re-raises the cancellation), which is what frees the
        # acquisition below.
        for task in self._conflict_tasks:
            task.cancel()
        self._conflict_tasks.clear()

        async with self._get_rebuild_lock():
            self._goodbye_all_interfaces()

            # Cancel per-interface schedulers and tasks before dropping
            # the ifstate refs — otherwise their TimerHandles and Tasks
            # survive the clear() and keep firing against closed
            # transports.
            for ifstate in self._interfaces.values():
                await ifstate.stop()
            self._interfaces.clear()
            # ifstate.stop() already cancelled every announcer task;
            # drop the now-dangling per-group handles so they don't
            # linger.
            self._announce_tasks.clear()

            for group in self._entry_groups:
                self._registry.remove_group(group)
            self._entry_groups.clear()
            self._service_groups.clear()
            # An admin-driven rebuild is the recovery path from an
            # exhausted rename budget: everything re-probes fresh, so
            # the §9 retry allowance starts over too.
            self._rename_restarts = 0

            loop = asyncio.get_running_loop()
            await self._setup_interfaces(loop)
            await self._load_static_services()
            self._register_host_addresses()

            await self._probe_and_announce_all()

            logger.info(
                "Full rebuild complete: %d services on %d interfaces",
                len(self._entry_groups), len(self._interfaces),
            )

    async def _reregister_all(self) -> None:
        """Goodbye every record, then re-register under ``_fqdn``.

        Every owned record references the host FQDN somehow — A/AAAA
        keys, SRV targets, and (for ``instance_name = %h``) service
        PTR targets — so every record needs a fresh advertisement
        under the new name.  Transports and per-interface tasks stay
        up because interfaces didn't change; responder/prober/
        announcer resume against the new records as soon as they're
        re-registered."""
        logger.info("Re-registering every record as %s", self._fqdn)

        # The caller runs inside one of these tasks — the §9 rename is
        # driven from ``_resolve_conflict`` — so cancelling the list
        # wholesale would cancel us partway through the rebuild.  The
        # surviving entry is dropped by its own done-callback.
        current = asyncio.current_task()
        for task in self._conflict_tasks:
            if task is not current:
                task.cancel()
        self._conflict_tasks = [
            t for t in self._conflict_tasks if t is current
        ]

        # RFC 6762 §8.4 / §10.1: every group is about to goodbye and
        # re-register under the new name, so cancel all in-flight
        # announce/probe/response tasks first.  Otherwise a straggler
        # from the pre-rename announce sequence (which captured the
        # old-name records) would re-multicast them with a live TTL
        # right after the goodbye that withdrew them.  A blanket cancel
        # is safe here precisely because everything re-registers.
        for ifstate in self._interfaces.values():
            if ifstate.announcer is not None:
                ifstate.announcer.cancel_all()
            if ifstate.prober is not None:
                ifstate.prober.cancel_all()
            if ifstate.responder is not None:
                ifstate.responder.cancel_all()
        self._announce_tasks.clear()

        self._goodbye_all_interfaces()

        for group in self._entry_groups:
            self._registry.remove_group(group)
        self._entry_groups.clear()
        self._service_groups.clear()

        await self._load_static_services()
        self._register_host_addresses()

        await self._probe_and_announce_all()

        logger.info(
            "Re-registration complete: %d services under %s",
            len(self._service_groups), self._fqdn,
        )

    def _record_still_asserted(self, record: MDNSRecord) -> bool:
        """True if some other registered group owns an identical record.

        Two services of the same DNS-SD type share the meta-PTR
        ``_services._dns-sd._udp.<domain>`` → ``<type>.<domain>``
        (RFC 6763 §9) with byte-identical (name, rdata).  When only
        one such service is being withdrawn, its meta-PTR is still
        asserted by every kept service — RFC 6762 §10.1 goodbye is
        only appropriate for records actually being withdrawn, so
        this check lets the service-delta path filter those shared
        records out of its goodbye set.

        Must be called after the removed group has been dropped
        from ``_entry_groups`` so the walk only sees records that
        remain authoritative."""
        for group in self._entry_groups:
            for ow in group.owned_records:
                if (
                    ow.record.key == record.key
                    and ow.record.data == record.data
                ):
                    return True
        return False

    async def _service_delta_reload(self) -> None:
        """Services-only reload: add/remove individual service groups.

        Runs when the config sections are byte-identical to the
        previous SIGHUP — the only thing that could have changed is
        ``services.d`` on disk (SMB share added/removed via
        middleware, for example).  Diffs the set of currently-
        registered service groups against the newly-loaded directory
        and emits per-service actions: removed services get a
        targeted goodbye + registry drop, added services probe +
        announce individually.  Host A/AAAA records, untouched
        services, responders, probers, and announcers all keep
        running untouched.

        Runs under ``_rebuild_lock``: the keys are derived from
        ``_hostname`` / ``_fqdn`` before the add loop's awaits, and a
        §9 rename replacing the registry mid-loop would otherwise
        leave this path appending stale-keyed groups — the same
        service twice, under two names — next to the rebuilt ones."""
        async with self._get_rebuild_lock():
            await self._service_delta_reload_locked()

    async def _service_delta_reload_locked(self) -> None:
        loop = asyncio.get_running_loop()
        services = await loop.run_in_executor(
            None, load_service_directory, self._config.service_dir,
        )

        new_key_to_svc: dict[ServiceKey, ServiceConfig] = {}
        for svc in services:
            key = ServiceKey.from_config(svc, self._hostname, self._fqdn)
            if key in new_key_to_svc:
                self._warn_duplicate_service(key)
                continue
            new_key_to_svc[key] = svc

        old_keys = set(self._service_groups.keys())
        new_keys = set(new_key_to_svc.keys())
        to_remove = old_keys - new_keys
        to_add = new_keys - old_keys

        if not to_remove and not to_add:
            logger.info("Reload: service delta (no changes)")
            return

        logger.info(
            "Reload: service delta (-%d +%d)",
            len(to_remove), len(to_add),
        )

        for key in to_remove:
            group = self._service_groups.pop(key)
            try:
                self._entry_groups.remove(group)
            except ValueError:
                pass
            # Cancel this group's in-flight announce sequence before we
            # goodbye it, so a straggler tick can't re-multicast the
            # records we're about to withdraw (RFC 6762 §10.1).  Scoped
            # to this group so kept services keep announcing.
            self._cancel_group_announces(group)
            # RFC 6762 §10.1 goodbye is a TTL=0 assertion that a
            # record is being withdrawn.  The DNS-SD meta-PTR
            # ``_services._dns-sd._udp.<domain>`` → ``<type>.<domain>``
            # (RFC 6763 §9) has byte-identical (name, rdata) across
            # every service of a given type, so when another kept
            # service still asserts it, the record is NOT being
            # withdrawn — goodbye would falsely flush peers' "type
            # exists" cache entry.  Filter such records out of the
            # goodbye set; all instance-specific records (service
            # PTR, SRV, TXT, subtype PTR) carry unique rdata and
            # pass the filter.
            to_goodbye = [
                r for r in group.records
                if not self._record_still_asserted(r)
            ]
            if to_goodbye:
                # Send goodbye only on interfaces the group is
                # published on; matches the scoping in
                # _resolve_conflict so peers on other interfaces
                # aren't spammed with records they never cached.
                for ifstate in self._interfaces.values():
                    if not group.publishes_on(ifstate.iface.index):
                        continue
                    send_goodbye(
                        ifstate.transport.send_message, to_goodbye,
                    )
            self._registry.remove_group(group)

        for key in to_add:
            group = await self._register_service_group(
                key, new_key_to_svc[key],
            )
            await self._probe_and_announce(group)

    # -- Status ---------------------------------------------------------------

    def _write_status(self) -> None:
        ifaces = {}
        for ifstate in self._interfaces.values():
            ifaces[ifstate.iface.name] = {
                "ipv4": [str(a) for a in ifstate.iface.addrs_v4],
                "ipv6": [str(a) for a in ifstate.iface.addrs_v6],
                "multicast_joined": ifstate.transport.is_active,
            }

        services = []
        for group in self._entry_groups:
            txt_by_instance: dict[str, dict[str, str]] = {}
            for rec in group.records:
                if (rec.key.rtype == QType.TXT
                        and isinstance(rec.data, TXTRecordData)):
                    txt_by_instance[rec.key.name] = _decode_txt(rec.data)
            for rec in group.records:
                if (rec.key.rtype == QType.SRV
                        and isinstance(rec.data, SRVRecordData)):
                    services.append({
                        "instance": rec.key.name,
                        "port": rec.data.port,
                        "target": rec.data.target,
                        "state": group.state.name.lower(),
                        "txt": txt_by_instance.get(rec.key.name, {}),
                    })

        self._status.write({
            "hostname": self._fqdn,
            "state": "running",
            "interfaces": ifaces,
            "services_registered": services,
            "records_published": sum(
                len(g.records) for g in self._entry_groups
            ),
        })


def _published_v6(addresses: list[IPv6Address]) -> list[IPv6Address]:
    """The IPv6 addresses of an interface that get AAAA records: link-
    local ones only when it has no other (see
    ``_register_host_addresses``)."""
    routable = [a for a in addresses if not a.is_link_local]
    return routable or addresses


def _same_addresses(a: InterfaceInfo, b: InterfaceInfo) -> bool:
    return (
        set(a.addrs_v4) == set(b.addrs_v4)
        and set(a.addrs_v6) == set(b.addrs_v6)
    )


def _decode_txt(data: TXTRecordData) -> dict[str, str]:
    """Decode TXT record kv entries into a JSON-friendly string dict.

    RFC 6763 §6 TXT entries are byte strings shaped ``key=value`` (or
    bare ``key`` for boolean keys).  Binary values are rare; decode
    as UTF-8 with ``errors="replace"`` so any non-UTF-8 byte is still
    serialisable.  Duplicate keys keep the last value, matching what
    ``mdns-browse --json`` emits."""
    out: dict[str, str] = {}
    for entry in data.entries:
        if not entry:
            continue
        text = entry.decode("utf-8", errors="replace")
        key, sep, value = text.partition("=")
        out[key] = value if sep else ""
    return out


def _obsolete_shared_records(
    pre_records: list[MDNSRecord], old_primary: str,
) -> list[MDNSRecord]:
    """Return the shared records from *pre_records* whose identity
    changes on a rename that moves *old_primary* to a new name.

    "Shared" means ``cache_flush is False`` — these are the records
    that do NOT get flushed from peer caches by the new
    announcement's cache-flush bit, and therefore need an explicit
    TTL=0 goodbye packet (RFC 6762 §8.4 / §10.1).  "Identity
    changes" means the record's ``key.name`` is *old_primary* or its
    PTR rdata points at it.

    Mirrors Apple mDNSResponder's ``mDNS_Deregister_internal`` with
    ``mDNS_Dereg_conflict`` (mDNSCore/mDNS.c:2230-2243), which only
    emits goodbyes for ``kDNSRecordTypeShared`` records.
    """
    return [
        r for r in pre_records
        if not r.cache_flush and (
            r.key.name == old_primary
            or (
                isinstance(r.data, PTRRecordData)
                and r.data.target.lower() == old_primary
            )
        )
    ]


def _rename_group(group: EntryGroup) -> tuple[str | None, str | None]:
    """RFC 6762 §9: rewrite every record in *group* to use a new first
    label, returning ``(old_primary, new_primary)``.

    "Primary name" is the SRV instance FQDN.  The first DNS label is
    renamed via ``generate_alternative_name`` and every record whose
    ``key.name`` or ``PTRRecordData.target`` references the old
    primary is rewritten in place.  Per-record scheduling state
    (``last_multicast`` / ``last_peer_answer``) is reset so the
    re-probe starts with a clean slate.

    Only service groups come through here.  A host-name collision
    moves a name that other groups' SRV targets point at, so it is
    resolved by re-registering the whole registry rather than editing
    one group — see ``_rename_host_after_conflict``.
    """
    primary: str | None = None
    for ow in group.owned_records:
        if ow.record.key.rtype == QType.SRV:
            primary = ow.record.key.name
            break
    if primary is None:
        return (None, None)

    if "." in primary:
        first_label, rest = primary.split(".", 1)
    else:
        first_label, rest = primary, ""
    new_first = generate_alternative_name(first_label)
    new_primary = (f"{new_first}.{rest}" if rest else new_first).lower()

    for ow in group.owned_records:
        old_rec = ow.record
        new_key = old_rec.key
        new_data = old_rec.data

        if old_rec.key.name == primary:
            new_key = MDNSRecordKey(
                name=new_primary,
                rtype=old_rec.key.rtype,
                rclass=old_rec.key.rclass,
            )

        if (isinstance(old_rec.data, PTRRecordData)
                and old_rec.data.target.lower() == primary):
            new_data = PTRRecordData(target=new_primary)

        ow.record = MDNSRecord(
            key=new_key, ttl=old_rec.ttl, data=new_data,
            cache_flush=old_rec.cache_flush,
        )
        ow.last_multicast = {}
        ow.last_peer_answer = {}

    return (primary, new_primary)
