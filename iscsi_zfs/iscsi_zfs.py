#!/usr/bin/env python3

from __future__ import annotations

import configparser
import logging
import os
import os.path
import re
import stat
import sys
import json
import subprocess
import time

from argparse import ArgumentParser, Namespace
from datetime import datetime, UTC
from functools import cached_property
from ipaddress import IPv6Address, IPv4Address
from itertools import groupby
from pathlib import Path
from platform import node
from typing import Iterator, Tuple, Iterable, Any

import coloredlogs
from filelock import FileLock, Timeout
from rtslib import NetworkPortal
from rtslib_fb import RTSRoot, BlockStorageObject, Target, LUN, TPG, RTSLibError
from rtslib_fb.fabric import ISCSIFabricModule
from rtslib_fb.utils import normalize_wwn
from slugify import slugify


RUNTIME_DIR = Path("/run/iscsi-zfs")


class ZFSCommandError(subprocess.CalledProcessError):
    """
    Raised when a ZFS-related command exits with a non-zero status.
    """

    def __str__(self) -> str:
        stderr = self.stderr.decode(
            "utf-8",
            errors="replace"
        ).strip() if self.stderr else ""
        return f"{super().__str__()} {stderr}".strip()


class ZFS:
    """
    Represents a wrapper around the ZFS system utilities, providing access to a few
    limited operations.
    """

    @staticmethod
    def _run_json_command(executable: str, args: list[str]) -> dict[str, Any]:
        """
        Runs a system command with appropriate flags to get parsable JSON output.
        :param executable: The executable to run. Typically, either /usr/bin/zfs or
        /usr/bin/zpool.
        :param args: The arguments to pass to the command.
        :return: The parsed output.
        :raise ZFSCommandError: Raised when the command exits with a non-zero status.
        """

        result = subprocess.run(
            [executable, *args, "--json", "-p"],
            capture_output=True,
            timeout=60
        )

        if result.returncode != 0:
            raise ZFSCommandError(
                result.returncode,
                result.args,
                output=result.stdout,
                stderr=result.stderr
            )

        raw_json = result.stdout
        if not raw_json:
            return {}

        return json.loads(raw_json.decode("utf-8"))

    @staticmethod
    def _run_zfs_command(args: list[str]) -> dict[str, Any]:
        """
        Runs a zfs command (/usr/bin/zfs).
        :param args: The arguments to the command.
        :return: The results of the command.
        """
        return ZFS._run_json_command("/usr/bin/zfs", args)

    @staticmethod
    def _run_zpool_command(args: list[str]) -> dict[str, Any]:
        """
        Runs a zpool command (/usr/bin/zpool).
        :param args: The arguments to the command.
        :return: The results of the command.
        """
        return ZFS._run_json_command("/usr/bin/zpool", args)

    @staticmethod
    def get_recursive_properties(pool_name: str) -> dict[str, dict[str, Any]]:
        """
        Gets the ZFS properties of the given pool and all of its descendants in a
        single query. Snapshots and bookmarks are excluded since they can never be
        shared over iSCSI.

        :param pool_name: The name of the pool. This also corresponds to the root
        dataset of the pool, which is where the listing will begin.
        :return: The properties. Each property is a dictionary with a value and
        source property. Values are always
        returned as strings. The source property describes where the value was
        sourced from (local, inherited, or
        default).
        """
        data = ZFS._run_zfs_command(
            ["get", "-r", "-t", "filesystem,volume", "all", pool_name]
        )

        properties = {
            name: entry.get("properties", {})
            for name, entry in data.get("datasets", {}).items()
        }

        return properties


class ZFSDataset:
    """
    Represents a simple wrapper around a ZFS dataset.
    """

    def __init__(
            self,
            name: str,
            properties: dict[str, dict[str, Any]],
            parent: ZFSDataset | None = None
    ):
        """
        Initializes a new instance of the ZFSDataset class.

        :param name: The name of the dataset. This is typically a full "path" to the
        dataset.
        :param properties: The properties associated with the dataset.
        :param parent: The dataset's parent, if any.
        """

        self.name = name

        self.parent = parent
        self.properties = properties

    def __str__(self) -> str:
        """
        Converts the instance to its string representation.

        :return: The string representation of the IQN.
        """
        return self.name

    @cached_property
    def pool(self) -> ZFSDataset:
        """
        Gets the pool (root dataset) the dataset belongs to.
        :return: The pool.
        """

        root = self
        while root.parent:
            root = root.parent

        return root

    @cached_property
    def guid(self) -> int:
        """
        Gets the ZFS GUID of the dataset.

        :return: The GUID.
        """

        return int(self.properties["guid"]["value"])

    @cached_property
    def creation(self) -> datetime:
        """
        Gets the time at which the dataset was created.
        :return: The time.
        """

        return datetime.fromtimestamp(int(self.properties["creation"]["value"]), tz=UTC)


class IQN:
    """
    Represents an iSCSI Qualified Name, composed of sub-elements that uniquely
    identify the iSCSI resource within the
    scope of the authority's control.

    :ivar year: The year when the resource was defined.
    :ivar month: The month when the resource was defined.
    :ivar authority: The authority within which the resource is guaranteed to be
    uniquely represented.
    :ivar unique_name: The unique name of the resource.
    """

    _authority_regex = re.compile("^[a-zA-Z0-9.-]+$")
    """
    Holds a regular expression used for simple validity checks of IQN authority names.
    """

    def __init__(self, year: int, month: int, authority: str, unique_name: str) -> None:
        """
        Initializes a new instance of the IQN class.

        :param year: The year when the resource was defined.
        :param month: The month when the resource was defined.
        :param authority: The authority within which the resource is guaranteed to be
        uniquely represented.
        :param unique_name: The unique name of the resource.
        """

        if month not in range(1, 12 + 1):
            raise ValueError(f"{month} is not a valid month")

        if not IQN._authority_regex.match(authority):
            raise ValueError(
                f"\"{authority}\" is not a valid iSCSI authority (should be reversed "
                f"domain name)"
            )

        self.year = year
        self.month = month
        self.authority = authority
        self.unique_name = unique_name

    def __str__(self) -> str:
        """
        Converts the instance to its string representation.

        :return: The string representation of the IQN.
        """
        return f"iqn.{self.year:04}-{self.month:02}.{self.authority}:{self.unique_name}"

    def __repr__(self):
        """
        Returns a printable representation of the instance.

        :return: The printable representation.
        """
        return str(self)

    def __eq__(self, __value):
        """
        Compares this instance to another for equality.

        :param __value: The other instance.
        :return: true if the values are equal; otherwise, false.
        """
        if not isinstance(__value, IQN):
            return NotImplemented

        return ((self.year, self.month, self.authority, self.unique_name) ==
                (__value.year, __value.month, __value.authority, __value.unique_name))

    @staticmethod
    def parse(value: str) -> IQN:
        """
        Parses the given string as an IQN.

        :param value: The string to parse.
        :return: The parsed IQN.
        :raises ValueError: Raised when some component of the input string is not
        valid as part of an IQN.
        """

        selector_parts = value.split(":", maxsplit=1)
        if len(selector_parts) != 2:
            raise ValueError

        iqn_parts = selector_parts[0].split(".")
        if iqn_parts[0] != "iqn":
            raise ValueError

        date_parts = iqn_parts[1].split('-')
        if len(date_parts) != 2:
            raise ValueError

        year = int(date_parts[0])
        month = int(date_parts[1])

        authority = ".".join(iqn_parts[2:])
        unique_name = selector_parts[1]

        return IQN(year, month, authority, unique_name)


class ZFSiSCSIVolume:
    """
    Represents information about an iSCSI-enabled ZFS volume.

    iSCSI-related properties are post-filled by the application and are not part of
    the object's own initialization.

    :ivar volume: The ZFS volume to which the iSCSI information belongs.
    :ivar enabled: Whether the volume is enabled and should be considered during
    target configuration.
    :ivar iscsi_backstore: The block storage object associated the volume.
    :ivar iscsi_target: The iSCSI target to which the volume belongs.
    :ivar iscsi_lun: The iSCSI Logical Unit to which the volume belongs.
    :ivar iscsi_tpg: The iSCSI Target Portal Group to which the volume's LUN belongs.
    :ivar iscsi_portals: The iSCSI Network Portals to which the volume's LUN belongs.
    :ivar current_target_iqns: The IQNs of the targets that exported the volume at the
    time of the scan.
    """

    def __init__(self, volume: ZFSDataset, enabled: bool):
        """
        Initializes a new instance of the ZFSiSCSIVolume class.

        :param volume: The ZFS volume to which the iSCSI information belongs.
        """

        self.volume = volume
        self.enabled = enabled

        self.iscsi_backstore: BlockStorageObject | None = None
        self.iscsi_target: Target | None = None
        self.iscsi_lun: LUN | None = None
        self.iscsi_tpg: TPG | None = None
        self.iscsi_portals: list[NetworkPortal] | None = None
        self.current_target_iqns: set[str] = set()

    def __str__(self) -> str:
        """
        Converts the instance to its string representation.

        :return: The name of the ZFS volume.
        """
        return self.volume.name

    def validate(self) -> None:
        """
        Checks that the volume's iSCSI properties are valid.
        :raise ValueError: Raised if any of the properties are invalid.
        """

        for name, attribute in (
                ("iscsi:target", "target_iqn"),
                ("iscsi:lun", "lun"),
                ("iscsi:acls", "acls"),
                ("iscsi:chap", "use_chap"),
                ("iscsi:portals", "portals")
        ):
            try:
                getattr(self, attribute)
            except Exception as e:
                raise ValueError(f"invalid value for {name}, on {self}") from e

    @cached_property
    def device(self) -> Path:
        """
        Gets the filesystem path to the device node of the ZFS volume.

        :return: The path.
        """
        return (Path("/") / "dev" / "zvol" / self.volume.name).absolute()

    @cached_property
    def target_iqn(self) -> IQN:
        """
        Gets the IQN of the iSCSI target the volume belongs to. The target can be
        explicitly set via the
        ``iscsi:target`` ZFS property. If the property is not set, a default target
        unique to this volume is used.

        :return: The IQN.
        :raise RTSLibError: Raised when the target is not a valid IQN.
        :raise ValueError: Raised when the target is not a valid IQN.
        """

        explicit_target = self.volume.properties.get("iscsi:target", {}).get("value")
        if not explicit_target:
            return self._default_target_name

        return IQN.parse(normalize_wwn(("iqn",), explicit_target)[0])

    @cached_property
    def lun(self) -> int:
        """
        Gets the LUN number the volume should be exposed as in the iSCSI target. The
        LUN number can be explicitly set
        via the ``iscsi:lun`` ZFS property. If the property is not set, the LUN
        number defaults to 0.

        :return: The LUN number.
        :raise ValueError: Raised when the target is not a valid LUN.
        """
        iscsi_lun = self.volume.properties.get("iscsi:lun", {}).get("value")
        if not iscsi_lun:
            return 0

        lun = int(iscsi_lun)
        if lun not in range(0, LUN.MAX_TARGET_LUN + 1):
            raise ValueError(f"{lun} is not a valid LUN")

        return lun

    @cached_property
    def acls(self) -> list[str]:
        """
        Gets a list of the iSCSI initiators allowed to access the volume (iSCSI
        ACLs). The ACLs can be explicitly set
        via the ``iscsi:acls`` ZFS property as a semicolon-separated list. If the
        property is not set, the resulting list
        will be empty.

        :return: The ACLs, if any.
        :raise ValueError: Raised when an ACL is not a valid initiator name.
        """

        iscsi_acls = self.volume.properties.get("iscsi:acls", {}).get("value")
        if not iscsi_acls:
            return []

        return [normalize_wwn(("iqn", "naa", "eui",), acl)[0] for acl in
                iscsi_acls.split(";") if acl]

    @cached_property
    def use_chap(self) -> bool:
        """
        Gets a value indicating whether CHAP (Challenge Handshake Authentication
        Protocol) should be used for the iSCSI
        target associated with the volume. This value can be explicitly set via the
        ``iscsi:chap`` ZFS property. If the
        property is not set, CHAP is enabled by default.

        If multiple volumes in an iSCSI target disagree on whether to enable CHAP,
        the volume(s) who want CHAP "win" and
        CHAP is enabled.

        :return: True if CHAP should be enabled; otherwise, false.
        :raise ValueError: Raised when the value is not "on" or "off".
        """

        iscsi_chap = self.volume.properties.get("iscsi:chap", {}).get("value")
        if not iscsi_chap:
            return True

        if iscsi_chap not in ("on", "off"):
            raise ValueError(
                f"\"{iscsi_chap}\" is not a valid ZFS boolean (must be \"on\" or "
                f"\"off\")"
            )

        return iscsi_chap == "on"

    @cached_property
    def chap_credentials(self) -> Path:
        """
        Gets a filesystem path to a file containing the CHAP (Challenge Handshake
        Authentication Protocol) credentials
        to use for the iSCSI target associated with the volume. This value can be
        explicitly set via the
        ``iscsi:chap_credentials`` ZFS property. If the property is not set, the path
        defaults to
        ``/etc/iscsi-zfs/chap.conf``.

        :return: The path to the credentials file.
        """

        # explicit property comes first
        iscsi_chap_credentials = self.volume.properties.get(
            "iscsi:chap_credentials",
            {}
        ).get("value")
        if not iscsi_chap_credentials:
            # fall back to system-level default configuration
            return Path("/") / "etc" / "iscsi-zfs" / "chap.conf"

        return Path(iscsi_chap_credentials)

    @cached_property
    def wwn(self) -> str:
        """
        Gets the vendor-assigned component of the iSCSI WWN (World-Wide Name) that
        the volume's backing block storage
        should have. iSCSI typically uses a Format 6 Address for its WWNs, giving us
        100 bits of vendor-assigned data to
        play with.

        The structure of a Format 6 Address is as follows::

            +---+-------+---------------+-------------------------+
            |NAA|  OUI  |Vendor Assigned|Vendor Assigned Extension|
            +---+-------+---------------+-------------------------+
            4-bit 24-bit  36-bit          64-bit

        In our case, we use the ZFS GUIDs of the pool and the dataset to form our
        unique identifier. We assign the first
        36 bits of the pool's GUID to the Vendor Assigned data, and the entire
        dataset GUID to the Vendor Assigned
        Extension. Therefore, a WWN created by this program is structured as follows::

            +---+-------+---------------+-------------------------+
            |NAA|  OUI  | ZFS Pool GUID |     ZFS Dataset GUID    |
            +---+-------+---------------+-------------------------+
            4-bit 24-bit  36-bit          64-bit

        :return: The WWN.
        """

        # special handling: a ZFS GUID is a 64-bit random number, which needs some
        # massaging to get a "real" hexadecimal
        # string out of.
        pool_guid = '{:016x}'.format(self.volume.pool.guid & ((1 << 64) - 1))
        dataset_guid = '{:016x}'.format(self.guid & ((1 << 64) - 1))

        return f"{pool_guid[0:9]}{dataset_guid}"

    @cached_property
    def backstore_name(self) -> str:
        """
        Gets the name used for the iSCSI block device backstore.

        :return: The name.
        """
        volume_name = os.path.basename(self.volume.name)
        return f"iscsi-zfs:{slugify(volume_name)}-{self.wwn}"

    @cached_property
    def portals(self) -> list[Tuple[str, int]]:
        """
        Gets the portals configured for the iSCSI target.

        :return: The portals, as pairs of IP addresses and port numbers.
        :raise ValueError: Raised when a portal is not a valid address and port.
        """

        def parse_portal(raw_portal: str) -> tuple[str, int]:
            address, port = raw_portal.rsplit(":", 1)

            # we don't use these types, but we want their validation logic
            if address.startswith("[") and address.endswith("]"):
                IPv6Address(address[1:-1])
            else:
                IPv4Address(address)

            port = int(port)
            if port not in range(1, 65535 + 1):
                raise ValueError(f"{port} is not a valid port")

            return address, port

        iscsi_portals = self.volume.properties.get("iscsi:portals", {}).get("value")

        raw_portals = "0.0.0.0:3260" if not iscsi_portals else iscsi_portals
        return [parse_portal(raw_portal) for raw_portal in raw_portals.split(";")]

    @cached_property
    def created_at(self) -> datetime:
        """
        Gets the time at which the dataset was created.

        :return: The time.
        """

        return self.volume.creation

    @cached_property
    def guid(self) -> int:
        """
        Gets the ZFS GUID of the dataset. Note that a ZFS GUID is not the same as
        what most people understand a GUID to
        be; rather, it is represented as a 64-bit unsigned integer and is typically
        presented as a raw numeric value.
        Due to Python's design, the value returned here is a two's-complement signed
        integer and needs to be
        post-processed if any representation changes are required.

        :return: The GUID.
        """

        return self.volume.guid

    @cached_property
    def _default_target_name(self) -> IQN:
        """
        Gets the default iSCSI target name of the volume. This value is used if no
        target name is explicitly set, and is
        unique for this volume.

        :return: The default target IQN.
        """

        year = self.created_at.year
        month = self.created_at.month

        node_name = node()
        node_name = '.'.join(reversed(node_name.split('.')))

        volume_slug = slugify(self.volume.name)
        iqn = IQN(year, month, node_name, "zfs-" + volume_slug)

        try:
            # we have to reparse the IQN here because the constructor doesn't check
            # the unique name
            return IQN.parse(normalize_wwn(("iqn",), str(iqn))[0])
        except RTSLibError as e:
            raise ValueError(
                f"{iqn} is not a valid default target name (either "
                f"set iscsi:target or use a fully qualified hostname)"
            ) from e


class CHAPCredentials:
    """
    Represents a set of CHAP credentials.

    :ivar username: The CHAP username.
    :ivar password: The CHAP password.
    """

    def __init__(self, username: str, password: str) -> None:
        """
        Initializes a new instance of the CHAPCredentials class.

        :param username: The username.
        :param password: The password.
        """

        self.username = username
        self.password = password

    @staticmethod
    def load_from(path: Path) -> CHAPCredentials:
        """
        Loads CHAP credentials from the given on-disk file.

        :param path: The path to the file with the credentials.
        :return: The credentials.
        :raise ValueError: Raised when the file doesn't contain any credentials.
        """

        file_status = os.stat(path)
        file_mode = file_status.st_mode

        if (
                stat.S_IRGRP & file_mode or
                stat.S_IROTH & file_mode or
                stat.S_IWGRP & file_mode or
                stat.S_IWOTH & file_mode
        ):
            logging.warning(
                f"insecure file permissions on {path} - only the owner of the "
                f"file should have read and write permissions"
            )

        # CHAP secrets are arbitrary strings. Disable interpolation so we're certain
        # no special characters get mangled.
        config = configparser.ConfigParser(interpolation=None)

        try:
            config.read(path)
            return CHAPCredentials(
                config['CHAP']['Username'],
                config['CHAP']['Password']
            )
        except (configparser.Error, KeyError):
            # leave out the original error since it might contain the password
            raise ValueError(
                f"{path} must have a CHAP section with a username and password"
            ) from None


class Program:
    """
    Defines the main program logic.
    """

    def __init__(self) -> None:
        """
        Initializes a new instance of the Program class.
        """

        self._rts_root = RTSRoot()
        self._iscsi_module = ISCSIFabricModule()
        self._credential_cache: dict[Path, CHAPCredentials] = {}

        coloredlogs.install()

    def reload(self, pool_or_dataset_name: str) -> int:
        """
        Reloads the ZFS-based iSCSI configuration for the given pool or dataset,
        deactivating and then activating all applicable targets.

        A single configuration snapshot is shared across both operations so that a
        failure in either phase restores the configuration to how it was before the
        reload started.

        Reloading a deactivated pool does nothing. Otherwise, a late property change
        could export its volumes again while the pool itself is being exported.

        :param pool_or_dataset_name: The name of the pool or dataset to operate on.
        :return: The return code of the program.
        """

        # save the current configuration so that it can be restored if we fail for
        # any reason
        current_config = self._rts_root.dump()

        try:
            parts = pool_or_dataset_name.split('/')
            pool_name = parts[0]
            dataset_name = pool_or_dataset_name if len(parts) > 1 else None

            if (RUNTIME_DIR / "inactive" / pool_name).exists():
                logging.info(f"{pool_name} is deactivated; skipping reload")
                return 0

            volumes = self._get_zfs_iscsi_volumes(pool_name)
            self._validate_volumes(volumes)
            self._wait_for_devices(volumes)

            self._deactivate(pool_name, dataset_name, volumes)
            self._activate(pool_name, dataset_name, volumes)

            return 0
        except Exception as e:
            logging.exception(e)

            # oops, unexpected failure - restore the previous config
            self._restore_config(current_config)
            return 1

    def activate(self, pool_or_dataset_name: str) -> int:
        """
        Activates ZFS-based iSCSI configuration, creating, updating, or deleting
        targets and backstores as
        required.

        :param pool_or_dataset_name: The name of the pool or dataset to operate on.
        :return: The return code of the program.
        """

        # save the current configuration so that it can be restored if we fail for
        # any reason
        current_config = self._rts_root.dump()

        try:
            parts = pool_or_dataset_name.split('/')
            pool_name = parts[0]
            dataset_name = pool_or_dataset_name if len(parts) > 1 else None
            volumes = self._get_zfs_iscsi_volumes(pool_name)

            self._validate_volumes(volumes)
            self._wait_for_devices(volumes)

            # bail out if we're targeting a single dataset that isn't configured
            if any(
                    volume.volume.name == dataset_name and not volume.enabled for volume
                    in volumes
            ):
                raise ValueError(f"dataset {dataset_name} is not configured for iSCSI")

            self._activate(pool_name, dataset_name, volumes)
            (RUNTIME_DIR / "inactive" / pool_name).unlink(missing_ok=True)

            return 0
        except Exception as e:
            logging.exception(e)

            # oops, unexpected failure - restore the previous config
            self._restore_config(current_config)
            return 1

    def _activate(
            self,
            pool_name: str,
            dataset_name: str | None,
            volumes: list[ZFSiSCSIVolume]
    ) -> None:
        """
        Activates ZFS-based iSCSI configuration, creating, updating, or deleting
        targets and backstores as
        required.

        :param pool_name: The name of the pool to operate on.
        :param dataset_name: The name of the dataset to operate on, if any.
        """

        name = dataset_name if dataset_name else pool_name
        logging.info(f"scanning for iSCSI configuration on {name}")

        # pick out the enabled volumes only, ignoring the rest
        enabled_volumes = [volume for volume in volumes if volume.enabled]

        if dataset_name:
            target_iqns = self._get_target_iqns(dataset_name, volumes)

            # find all volumes that belong to the iqns
            enabled_volumes = [volume for volume in enabled_volumes if
                               str(volume.target_iqn) in target_iqns]

        # no volumes? nothing to do
        if len(enabled_volumes) <= 0:
            return

        self._configure_targets(enabled_volumes)

    def deactivate(self, pool_or_dataset_name: str) -> int:
        """
        Deactivates ZFS-based iSCSI targets and backstores, removing them from the
        configuration.

        :param pool_or_dataset_name: The name of the pool or dataset to operate on.
        :return: The return code of the program.
        """

        # save the current configuration so that it can be restored if we fail for
        # any reason
        current_config = self._rts_root.dump()

        try:
            parts = pool_or_dataset_name.split('/')
            pool_name = parts[0]
            dataset_name = pool_or_dataset_name if len(parts) > 1 else None

            # a whole pool can be deactivated even if it's already been exported. We
            # explicitly don't check for volume validity during deactivation as it only
            # uses the target, and we want to be permissive during removals.
            volumes = self._get_zfs_iscsi_volumes(pool_name) if dataset_name else []

            self._deactivate(pool_name, dataset_name, volumes)

            if not dataset_name:
                marker = RUNTIME_DIR / "inactive" / pool_name
                marker.parent.mkdir(parents=True, exist_ok=True)
                marker.touch()

            return 0
        except Exception as e:
            logging.exception(e)

            # oops, unexpected failure - restore the previous config
            self._restore_config(current_config)
            return 1

    def _deactivate(
            self,
            pool_name: str,
            dataset_name: str | None,
            volumes: list[ZFSiSCSIVolume]
    ) -> None:
        """
        Deactivates ZFS-based iSCSI targets and backstores, removing them from the
        configuration.

        :param pool_name: The name of the pool to operate on.
        :param dataset_name: The name of the dataset to operate on, if any.
        """

        name = dataset_name if dataset_name else pool_name
        logging.info(f"deactivating iSCSI configuration on {name}")

        targets = list(self._get_managed_targets(pool_name))

        # reduce to just the named target if one is specified.
        if dataset_name:
            target_iqns = self._get_target_iqns(dataset_name, volumes)

            # look up all the targets the dataset belongs to
            targets = [target for target in targets if str(target.wwn) in target_iqns]

        # no targets? nothing to do
        if len(targets) <= 0:
            return

        self._remove_targets(targets, "deactivating")

    @staticmethod
    def _get_target_iqns(dataset_name: str, volumes: list[ZFSiSCSIVolume]) -> set[str]:
        """
        Gets the IQNs of all targets used by the given dataset. If the dataset is a
        filesystem, the targets of all volumes beneath it are included, since they
        may inherit its properties.

        :param dataset_name: The name of the dataset.
        :param volumes: The volumes in the pool.
        :return: The IQNs.
        :raise ValueError: Raised when there are no matching volumes.
        """

        volumes = [
            volume for volume in volumes if
            f"{volume.volume.name}/".startswith(f"{dataset_name}/")
        ]

        if not volumes:
            raise ValueError(f"no volumes found for dataset {dataset_name}")

        # disabled volumes shouldn't have a target, so only their current ones matter
        target_iqns = {
            str(volume.target_iqn) for volume in volumes if volume.enabled
        }

        return target_iqns.union(*(volume.current_target_iqns for volume in volumes))

    def _restore_config(self, config: dict[str, Any]) -> None:
        """
        Restores the given RTS configuration. If the configuration is the same as the
        running one, this function is a no-op. Unconditionally restoring the
        configuration can result in full rebuilds of the export structure, so this
        function should be used instead.
        :param config: The configuration to restore.
        """

        if self._rts_root.dump() == config:
            return

        self._rts_root.restore(config, clear_existing=True)

    def _configure_targets(self, volumes: list[ZFSiSCSIVolume]) -> None:
        """
        Configures iSCSI targets for the given set of iSCSI-enabled ZFS volumes.

        :param volumes: The iSCSI-enabled ZFS volumes.
        """

        self._configure_backstores(volumes)

        logging.info("configuring targets")

        if not volumes:
            return

        # snapshot the managed targets once per pool. Looking them up and reparsing
        # everything for each target is redundant and wasteful
        pool_name = volumes[0].volume.pool.name
        managed_targets = {
            target.wwn: target for target in self._get_managed_targets(pool_name)
        }

        # ensure all requested targets exist
        zfs_iscsi_targets: Iterator[Tuple[str, Iterable[ZFSiSCSIVolume]]] = groupby(
            sorted(volumes, key=lambda v: str(v.target_iqn)),
            lambda v: str(v.target_iqn)
        )

        for target_iqn, target_volumes in zfs_iscsi_targets:
            self._configure_target(target_iqn, list(target_volumes), managed_targets)

    @staticmethod
    def _remove_targets(targets: Iterable[Target], reason: str) -> None:
        """
        Removes the given targets and their backstores from the configuration.

        :param targets: The targets.
        :param reason: The reason for the target's removal.
        """

        for target in targets:
            logging.info(f"deleting target {target.wwn} ({reason})")

            attached_storage: list[BlockStorageObject] = [
                lun.storage_object for tpg in target.tpgs for lun in tpg.luns
            ]

            target.delete()

            for storage_object in attached_storage:
                if any(storage_object.attached_luns):
                    # still in use by something else
                    continue

                logging.info(f"deleting backstore {storage_object.name} ({reason})")
                storage_object.delete()

    def _configure_backstores(self, volumes: list[ZFSiSCSIVolume]) -> None:
        """
        Configures iSCSI backstores for the given set of iSCSI-enabled ZFS volumes.
        Each volume will have one backstore
        mapped to it.

        :param volumes: The iSCSI-enabled ZFS volumes.
        """

        class BackstoreCache:
            """
            Caches backstores to reduce the number of lookups.
            """

            def __init__(self, backstores: list[BlockStorageObject]):
                self.backstores = backstores

                self.backstores_by_device = {Path(block.udev_path): block for block in
                                             backstores}
                self.backstores_by_name = {block.name: block for block in backstores}

        def get_backstores() -> Iterator[BlockStorageObject]:
            """
            Gets the block-based backstore objects from the iSCSI backend.

            :return: The storage objects.
            """
            return (block for block in self._rts_root.storage_objects if
                    isinstance(block, BlockStorageObject))

        def find_managed_backstore(
                volume: ZFSiSCSIVolume,
                cache: BackstoreCache
        ) -> BlockStorageObject | None:
            """
            Searches for an existing backstore that matches the given ZFS volume.
            Backstore objects are matched based on
            the actual device node path (or udev path) or the managed name of the
            backstore.

            :param volume: The volume to search for a matching backstore for.
            :param cache: The cache of already-detected backstores.
            :return: The backstore, or None if no matching backstore was found.
            """
            # TODO: what if we get more than one result here?
            managed_backstore = cache.backstores_by_device.get(volume.device)
            if managed_backstore is None:
                managed_backstore = cache.backstores_by_name.get(volume.backstore_name)

            return managed_backstore

        def is_consistent(
                backstore: BlockStorageObject,
                volume: ZFSiSCSIVolume
        ) -> bool:
            """
            Checks if the backstore's configuration is consistent with the given ZFS
            volume. Consistency, for the
            purposes of this check, means having a matching device path, object name,
            and WWN (World Wide Name).

            :param backstore: The backstore to check.
            :param volume: The ZFS volume.
            :return: True if the backstore's configuration is consistent with the
            volume; otherwise, False.
            """
            if Path(backstore.udev_path) != volume.device:
                return False

            if backstore.name != volume.backstore_name:
                return False

            if backstore.wwn != volume.wwn:
                return False

            return True

        logging.info("configuring backstores")

        # ensure all volumes have a block backstore
        cache = BackstoreCache(list(get_backstores()))
        for volume in volumes:
            managed_backstore = find_managed_backstore(volume, cache)
            if managed_backstore and not is_consistent(managed_backstore, volume):
                # backstores can't really be edited after creation, so we'll have to
                # delete it and recreate it
                logging.warning(
                    "found an existing backstore with mismatched data - deleting and "
                    "recreating"
                )

                # another volume may match the same backstore, so forget about it
                cache.backstores_by_device.pop(Path(managed_backstore.udev_path), None)
                cache.backstores_by_name.pop(managed_backstore.name, None)

                managed_backstore.delete()
                managed_backstore = None

            if not managed_backstore:
                logging.info(
                    f"creating backstore for {volume.volume.name} "
                    f"using device {str(volume.device)} "
                    f"with WWN {volume.wwn}"
                )

                # create a new backstore for this volume
                managed_backstore = BlockStorageObject(
                    volume.backstore_name,
                    str(volume.device),
                    volume.wwn
                )

            volume.iscsi_backstore = managed_backstore

    def _configure_target(
            self,
            target_iqn: str,
            volumes: list[ZFSiSCSIVolume],
            managed_targets: dict[str, Target]
    ) -> Target:
        """
        Configures an iSCSI target with the given IQN (iSCSI Qualified Name) and the
        given participating volumes. Each
        volume will be configured as a LUN in the target.

        :param target_iqn: The target IQN.
        :param volumes: The participating volumes.
        :param managed_targets: The pool's existing managed targets.
        :return: The resulting target.
        """

        def find_managed_tpg(target: Target) -> TPG | None:
            """
            Searches for an existing managed TPG (Target Portal Group) within the
            given target. Currently, the first TPG
            is always managed by this program, and all other TPGs are considered
            invalid.

            :param target: The target to search for the TPG in.
            :return: The TPG, or None if no matching TPG was found.
            """

            return next(target.tpgs, None)

        def find_managed_portals(tpg: TPG, volumes: list[ZFSiSCSIVolume]) -> list[
            NetworkPortal]:
            """
            Searches for managed Network Portals within the given TPG (Target Portal
            Group). Managed portals are
            identified by matching their addresses and ports to the ones configured
            on the iSCSI volume properties. If
            no particular portals are configured, a default portal of 0.0.0.0:3260 is
            assumed.

            :param tpg: The TPG to search for the portals in.
            :param volumes: The iSCSI volume configurations to refer to.
            :return: The portals, or an empty list if no matching portals was found.
            """

            return [
                portal for portal in tpg.network_portals
                if any(
                    volume_portal[0] == portal.ip_address and volume_portal[
                        1] == portal.port
                    for volume in volumes
                    for volume_portal in volume.portals
                )
            ]

        def find_managed_lun(tpg: TPG, backstore: BlockStorageObject) -> LUN | None:
            """
            Searches for an existing managed LUN (Logical Unit) within the given TPG
            (Target Portal Group).

            :param tpg: The TPG to search for the LUN in.
            :param backstore: The backstore to match the LUN against.
            :return: The LUN, or None if no matching LUN was found.
            """

            return next(
                (lun for lun in tpg.luns if lun.storage_object == backstore),
                None
            )

        def is_lun_consistent(lun: LUN, volume: ZFSiSCSIVolume) -> bool:
            """
            Determines whether the configuration of the given LUN (Logical Unit) is
            consistent with the given ZFS
            volume. Consistency, in this case, is determined by comparing the LUN
            number with the one requested by the
            ZFS volume.

            :param lun: The LUN to check the consistency of.
            :param volume: The ZFS volume to check consistency against.
            :return: True if the LUN is consistent with the volume; otherwise, false.
            """

            return lun.lun == volume.lun

        volume_names = ', '.join([iscsi_volume.volume.name for iscsi_volume in volumes])

        managed_target = managed_targets.get(target_iqn)
        if not managed_target:
            logging.info(f"creating target {target_iqn} for {volume_names}")
            managed_target = Target(self._iscsi_module, target_iqn)

        managed_tpg = find_managed_tpg(managed_target)
        if not managed_tpg:
            managed_tpg = TPG(managed_target)

        # clean out other TPGs
        _ = [tpg.delete() for tpg in managed_target.tpgs if tpg != managed_tpg]

        managed_portals = find_managed_portals(managed_tpg, volumes)
        for volume in volumes:
            for portal in volume.portals:
                if not any(
                        portal[0] == managed_portal.ip_address and portal[
                            1] == managed_portal.port
                        for managed_portal in managed_portals
                ):
                    managed_portals.append(
                        managed_tpg.network_portal(portal[0], portal[1])
                    )

        # clean out other portals
        _ = [portal.delete() for portal in managed_tpg.network_portals if
             portal not in managed_portals]

        # configure portal ACLs
        acls = set([acl for volume in volumes for acl in volume.acls])
        managed_tpg.set_attribute("generate_node_acls", str(0 if any(acls) else 1))
        managed_tpg.set_attribute("demo_mode_write_protect", str(1 if any(acls) else 0))
        for acl in acls:
            managed_tpg.node_acl(acl)

        # clean out other ACLs
        _ = [acl.delete() for acl in managed_tpg.node_acls if acl.node_wwn not in acls]

        # configure portal authentication
        chap_volume = next((volume for volume in volumes if volume.use_chap), None)
        managed_tpg.set_attribute("authentication", str(1 if chap_volume else 0))

        if chap_volume:
            credentials = self._get_chap_credentials(chap_volume.chap_credentials)
            managed_tpg.chap_userid = credentials.username
            managed_tpg.chap_password = credentials.password

            # initiators with an ACL use its credentials instead of the TPG's
            for acl in managed_tpg.node_acls:
                acl.chap_userid = credentials.username
                acl.chap_password = credentials.password

        for iscsi_volume in volumes:
            iscsi_volume.iscsi_target = managed_target
            iscsi_volume.iscsi_tpg = managed_tpg
            iscsi_volume.iscsi_portals = managed_portals

            managed_lun = find_managed_lun(managed_tpg, iscsi_volume.iscsi_backstore)
            if managed_lun and not is_lun_consistent(managed_lun, iscsi_volume):
                # LUNs can't really be edited after creation, so we'll have to delete
                # it and recreate it
                logging.warning(
                    "found an existing LUN with mismatched data - deleting and "
                    "recreating"
                )

                managed_lun.delete()
                managed_lun = None

            if not managed_lun:
                managed_lun = iscsi_volume.iscsi_tpg.lun(
                    iscsi_volume.lun,
                    iscsi_volume.iscsi_backstore
                )

            iscsi_volume.iscsi_lun = managed_lun

        # initiators with an ACL can only see the LUNs that are mapped to it
        for acl in managed_tpg.node_acls:
            mapped_luns = {
                mapped.mapped_lun for mapped in acl.mapped_luns
            }

            for iscsi_volume in volumes:
                if iscsi_volume.lun not in mapped_luns:
                    acl.mapped_lun(iscsi_volume.lun, iscsi_volume.iscsi_lun)

        # don't let initiators log in until everything is in place. Otherwise, they may
        # see missing LUNs and fail their outstanding I/O.
        managed_tpg.enable = True

        return managed_target

    def _validate_volumes(self, volumes: list[ZFSiSCSIVolume]) -> None:
        """
        Validates the given volumes, raising an error if any of them have invalid
        configuration. This function should be called before making any changes to the
        iSCSI configuration.

        :param volumes: The volumes to validate.
        :raise ValueError: Raised when a volume has invalid configuration.
        """

        volumes_by_lun: dict[tuple[str, int], ZFSiSCSIVolume] = {}
        chap_volumes: dict[str, ZFSiSCSIVolume] = {}
        for volume in volumes:
            if not volume.enabled:
                # we skip disabled volumes so they don't bring down the entire
                # transaction
                continue

            volume.validate()
            if volume.use_chap:
                if not volume.chap_credentials.exists():
                    raise ValueError(
                        f"{volume} uses CHAP, but {volume.chap_credentials} doesn't "
                        f"exist"
                    )

                self._get_chap_credentials(volume.chap_credentials)

                # a target can only have one set of CHAP credentials, so different
                # settings for volumes in one target is invalid
                chap_volume = chap_volumes.setdefault(str(volume.target_iqn), volume)
                if chap_volume.chap_credentials != volume.chap_credentials:
                    raise ValueError(
                        f"{volume} and {chap_volume} use different CHAP credentials "
                        f"on the same target ({volume.target_iqn})"
                    )

            target_lun = (str(volume.target_iqn), volume.lun)
            other_volume = volumes_by_lun.setdefault(target_lun, volume)
            if other_volume is not volume:
                raise ValueError(
                    f"{volume} and {other_volume} both use LUN {volume.lun} on "
                    f"{volume.target_iqn}"
                )

    @staticmethod
    def _wait_for_devices(volumes: list[ZFSiSCSIVolume]) -> None:
        """
        Waits for the device nodes of all enabled volumes to appear. ZFS and udev create
        them asynchronously, so they may not exist yet if the pool has only just been
        imported.

        :param volumes: The volumes.
        :raise TimeoutError: Raised when some devices don't appear within 30 seconds.
        """

        deadline = time.monotonic() + 30
        missing = [volume.device for volume in volumes if volume.enabled]

        while missing := [device for device in missing if not device.exists()]:
            if time.monotonic() > deadline:
                raise TimeoutError(
                    f"timed out waiting for {', '.join(map(str, missing))}"
                )

            time.sleep(0.1)

    def _get_chap_credentials(self, path: Path) -> CHAPCredentials:
        """
        Gets the CHAP credentials in the file at the given path, searching in an
        internal cache before loading the file
        from disk again.

        :param path: The path to the credentials file.
        :return: The CHAP credentials.
        """

        if path not in self._credential_cache:
            self._credential_cache[path] = CHAPCredentials.load_from(path)

        return self._credential_cache[path]

    def _get_managed_targets(self, pool_name: str) -> Iterator[Target]:
        """
        Gets an iterator over existing targets which are managed by this program.
        Targets are identified by their backstore, since their names may not match the
        volumes they export.

        :return: The targets.
        """

        device_prefix = f"/dev/zvol/{pool_name}/"

        def _managed_targets() -> Iterator[Target]:
            for target in self._iscsi_module.targets:
                managed = [
                    lun.storage_object.name.startswith("iscsi-zfs:") and
                    lun.storage_object.udev_path.startswith(device_prefix)
                    for tpg in target.tpgs for lun in tpg.luns
                ]

                if any(managed) and not all(managed):
                    logging.warning(
                        f"target {target.wwn} has LUNs from outside {pool_name} - "
                        f"skipping"
                    )

                    continue

                if any(managed):
                    yield target

        return _managed_targets()

    def _get_zfs_iscsi_volumes(self, pool_name: str) -> list[ZFSiSCSIVolume]:
        """
        Recursively searches the named ZFS pool for ZFS volumes,
        loading their desired iSCSI configuration into usable objects. Volumes that
        aren't shared are marked as disabled.

        :param pool_name: The name of the ZFS pool to scan.
        :return: The ZFS volumes, if any.
        """

        logging.debug(f"scanning {pool_name} for volumes")
        # fetch the properties of the pool and everything beneath it in a single query,
        # caching it for future use

        datasets = {
            name: ZFSDataset(name, properties)
            for name, properties in ZFS.get_recursive_properties(pool_name).items()
        }

        # wire up the parent links from the dataset names so that each volume can
        # reach its pool's properties
        for name, dataset in datasets.items():
            parent_name, _, _ = name.rpartition("/")
            if not parent_name:
                continue

            if parent_name not in datasets:
                raise ValueError(
                    f"parent dataset {parent_name!r} of {name!r} not found in cache"
                )

            dataset.parent = datasets[parent_name]

        volumes = []
        for dataset in datasets.values():
            if dataset.properties.get("type", {}).get("value") != "volume":
                continue

            # volumes without the property are still included, since they might have
            # been iSCSI volumes in the past and would have a target from before it was
            # unset
            iscsi_share = dataset.properties.get("iscsi:share", {}).get("value")
            volumes.append(ZFSiSCSIVolume(dataset, iscsi_share == "on"))

        # a volume may still be exported by another target if it's been renamed or if
        # iscsi:target has changed
        for target in self._get_managed_targets(pool_name):
            wwns = {
                lun.storage_object.wwn for tpg in target.tpgs for lun in tpg.luns
            }

            for volume in volumes:
                if volume.wwn in wwns:
                    volume.current_target_iqns.add(target.wwn)

        return volumes


def activate(args: Namespace) -> int:
    return Program().activate(args.pool_or_dataset_name)


def deactivate(args: Namespace) -> int:
    return Program().deactivate(args.pool_or_dataset_name)


def reload(args: Namespace) -> int:
    return Program().reload(args.pool_or_dataset_name)


def main() -> int:
    parser = ArgumentParser(
        prog="iscsi-zfs",
        description="Controls ZFS-based iSCSI targets"
    )
    subparsers = parser.add_subparsers(help="sub-command help")

    activate_parser = subparsers.add_parser("activate", help="activate help")
    activate_parser.add_argument(
        'pool_or_dataset_name',
        help="The name of the pool or dataset to operate on"
    )
    activate_parser.set_defaults(func=activate)

    deactivate_parser = subparsers.add_parser("deactivate", help="deactivate help")
    deactivate_parser.add_argument(
        'pool_or_dataset_name',
        help="The name of the pool or dataset to operate on"
    )
    deactivate_parser.set_defaults(func=deactivate)

    reload_parser = subparsers.add_parser("reload", help="reload help")
    reload_parser.add_argument(
        'pool_or_dataset_name',
        help="The name of the pool or dataset to operate on"
    )
    reload_parser.set_defaults(func=reload)

    args = parser.parse_args(sys.argv[1:])
    if not hasattr(args, "func"):
        parser.error("a subcommand is required")

    # we use the same lockfile as targetcli, because we don't want step on each
    # other's toes. We'll wait for up to 60 seconds before bailing out.
    logging.info("acquiring lock")
    try:
        with FileLock("/var/run/targetcli.lock", timeout=60):
            return args.func(args)
    except Timeout:
        logging.error(
            "timed out while waiting for lock on /var/run/targetcli.lock. Is "
            "targetcli or another instance of iscsi-zfs running?"
        )

        return 1


if __name__ == '__main__':
    main()
