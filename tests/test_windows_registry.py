"""read_registry / write_registry (milestone 1.4; docs/phase-1-system-admin-design.md, "Registry", acceptance 5)."""

from __future__ import annotations

import ast
import os
import time
import uuid
from pathlib import Path
from typing import Any

import pytest

from contextbridge.computer import registry
from contextbridge.computer.audit import summarize_args
from contextbridge.computer.authz import (
    HostScopeDenied,
    host_authorize,
    load_host_scopes,
    tool_scopes,
)
from contextbridge.computer.dispatch import (
    REGISTRY_READ_TOOL,
    REGISTRY_WRITE_TOOL,
    Engine,
    available_tools,
)
from contextbridge.computer.policy import PolicyError, load_policy
from contextbridge.computer.registry import (
    Backend,
    KeyPath,
    RegistryDenied,
    RegistryNotFound,
    canonical_paths,
    key_denied,
    value_denied,
)
from contextbridge.computer.scopes import (
    ALL_SCOPES,
    LEGACY_SCOPES,
    SCOPE_ADMIN_WRITE,
    SCOPE_EXECUTE,
    SCOPE_REGISTRY_READ,
)
from contextbridge.oauth.provider import SCOPE_DESCRIPTIONS

windows_only = pytest.mark.skipif(os.name != "nt", reason="uses the real Windows registry")

SID = "S-1-5-21-1111-2222-3333-1001"
EVERY = frozenset(ALL_SCOPES)


# ------------------------------------------------------------------ an in-memory registry


class Node:
    def __init__(self, name: str) -> None:
        self.name = name
        self.values: dict[str, tuple[str, int, Any]] = {}  # folded name -> (name, type, data)
        self.children: dict[str, Node] = {}
        self.link: str | None = None


class Handle:
    def __init__(self, node: Node) -> None:
        self.node = node


class FakeRegistry(Backend):
    """HKLM and HKU, with links; ``on_open`` runs before each open (to change the registry mid-walk)."""

    def __init__(self) -> None:
        self.roots = {"HKLM": Node("HKLM"), "HKU": Node("HKU")}
        self.open_handles: set[int] = set()
        self.opened: list[str] = []
        self.on_open = None
        self.block_writes = False

    # building
    def _physical(self, path: str) -> list[str]:
        parts = [p for p in path.replace("/", "\\").split("\\") if p]
        root = parts[0].upper()
        if root == "HKCU":
            if [p.casefold() for p in parts[1:3]] == ["software", "classes"]:
                return ["HKU", f"{SID}_Classes", *parts[3:]]
            return ["HKU", SID, *parts[1:]]
        return [root, *parts[1:]]

    def node(self, path: str, *, create: bool = True) -> Node:
        parts = self._physical(path)
        node = self.roots[parts[0]]
        for part in parts[1:]:
            child = node.children.get(part.casefold())
            if child is None:
                if not create:
                    raise KeyError(path)
                child = node.children[part.casefold()] = Node(part)
            node = child
        return node

    def put(self, path: str, name: str, kind: int, data: Any) -> None:
        self.node(path).values[name.casefold()] = (name, kind, data)

    def make_link(self, path: str, target: str) -> None:
        self.node(path).link = target

    # Backend
    def user_sid(self) -> str | None:
        return SID

    def root(self, name: str) -> Any:
        return Handle(self.roots[name])

    def open(self, parent: Any, name: str, *, write: bool, final: bool) -> Any:
        if self.on_open is not None:
            self.on_open(parent.node, name)
        child = parent.node.children.get(name.casefold())
        if child is None:
            raise RegistryNotFound(f"No registry key {name!r}.")
        handle = Handle(child)
        self.open_handles.add(id(handle))
        self.opened.append(name)
        return handle

    def link_target(self, handle: Any) -> str | None:
        return handle.node.link

    def close(self, handle: Any) -> None:
        self.open_handles.discard(id(handle))

    def values(self, handle: Any):
        yield from list(handle.node.values.values())

    def subkeys(self, handle: Any):
        for child in list(handle.node.children.values()):
            yield child.name

    def query(self, handle: Any, name: str) -> tuple[int, Any]:
        found = handle.node.values.get(name.casefold())
        if found is None:
            raise RegistryNotFound(f"No registry value {name!r}.")
        return found[1], found[2]

    def set(self, handle: Any, name: str, kind: int, data: Any) -> None:
        if self.block_writes:
            time.sleep(1.5)
        handle.node.values[name.casefold()] = (name, kind, data)

    def delete(self, handle: Any, name: str) -> None:
        if handle.node.values.pop(name.casefold(), None) is None:
            raise RegistryNotFound(f"No registry value {name!r}.")


@pytest.fixture
def fake(monkeypatch):
    fake = FakeRegistry()
    monkeypatch.setattr(registry, "supported", lambda policy: True)
    monkeypatch.setattr(registry, "backend_for", lambda policy: fake)
    fake.put(r"HKCU\Software\MyApp", "Theme", registry.REG_SZ, "dark")
    fake.put(r"HKCU\Software\MyApp", "Count", registry.REG_DWORD, 3)
    fake.node(r"HKCU\Software\MyApp\Plugins")
    fake.put(r"HKLM\SOFTWARE\Vendor\Tool", "Version", registry.REG_SZ, "1.0")
    fake.put(r"HKLM\SOFTWARE\WOW6432Node\Vendor\Tool", "Version", registry.REG_SZ, "1.0 (32-bit)")
    fake.put(r"HKLM\SAM\SAM", "F", registry.REG_BINARY, b"\x01\x02")
    fake.put(r"HKLM\SECURITY\Policy", "Secret", registry.REG_BINARY, b"\x03")
    fake.put(r"HKLM\SYSTEM\ControlSet001\Control\Lsa", "LsaPid", registry.REG_DWORD, 600)
    fake.make_link(r"HKLM\SYSTEM\CurrentControlSet", r"\REGISTRY\MACHINE\SYSTEM\ControlSet001")
    fake.put(r"HKLM\SYSTEM\ControlSet001\Services\Foo\Parameters", "ApiToken", registry.REG_SZ, "tok-123")
    fake.put(r"HKLM\SYSTEM\ControlSet001\Services\Foo\Parameters", "Port", registry.REG_DWORD, 8080)
    winlogon = r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon"
    fake.put(winlogon, "DefaultPassword", registry.REG_SZ, "hunter2")
    fake.put(winlogon, "Shell", registry.REG_SZ, "explorer.exe")
    return fake


def policy_for(read_paths=(r"HKCU\Software\MyApp",), write_paths=(), *, read=True, write=None):
    admin: dict[str, Any] = {"read": read, "read_paths": list(read_paths)}
    if write_paths:
        admin.update(write=True if write is None else write, write_paths=list(write_paths))
    return load_policy({"filesystem": {"roots": [str(Path.cwd())]}, "admin": {"registry": admin}}, windows=True)


def read(fake, key, value=None, view="64", **policy):
    result = registry.read_registry(policy_for(**policy), key, value, view)
    assert not fake.open_handles, "every handle is closed"
    return result


# ------------------------------------------------------------------ scopes and catalogue


def test_registry_read_is_a_new_scope_and_writing_needs_execute():
    assert SCOPE_REGISTRY_READ in ALL_SCOPES and SCOPE_REGISTRY_READ not in LEGACY_SCOPES
    assert SCOPE_REGISTRY_READ not in load_host_scopes(None)
    assert SCOPE_DESCRIPTIONS[SCOPE_REGISTRY_READ] == (
        "Read registry values in allowed locations, which may include stored secrets"
    )
    assert tool_scopes(REGISTRY_READ_TOOL) == (SCOPE_REGISTRY_READ,)
    assert tool_scopes(REGISTRY_WRITE_TOOL) == (SCOPE_ADMIN_WRITE, SCOPE_EXECUTE)
    args = {"key": r"HKCU\Software\MyApp", "value": "x", "data": "y", "type": "REG_SZ"}
    for held in ((SCOPE_ADMIN_WRITE,), (SCOPE_EXECUTE,), (SCOPE_REGISTRY_READ, SCOPE_ADMIN_WRITE)):
        with pytest.raises(HostScopeDenied):
            host_authorize(REGISTRY_WRITE_TOOL, args, ceiling=EVERY, authorized=held)
    assert host_authorize(REGISTRY_WRITE_TOOL, args, ceiling=EVERY, authorized=(SCOPE_ADMIN_WRITE, SCOPE_EXECUTE)) == {}


def test_offered_only_on_windows_and_only_as_enabled(monkeypatch):
    linux = load_policy({"filesystem": {"roots": [str(Path.cwd())]}, "admin": {"registry": {
        "read": True, "read_paths": [r"HKCU\Software\MyApp"]}}}, windows=False)
    assert not {REGISTRY_READ_TOOL, REGISTRY_WRITE_TOOL} & available_tools(linux)  # a Linux policy, anywhere
    monkeypatch.setattr(registry, "supported", lambda policy: True)
    assert REGISTRY_READ_TOOL in available_tools(policy_for())
    assert REGISTRY_WRITE_TOOL not in available_tools(policy_for())
    assert REGISTRY_WRITE_TOOL in available_tools(policy_for(write_paths=[r"HKCU\Software\MyApp"]))
    assert not available_tools(load_policy({"filesystem": {"roots": [str(Path.cwd())]}}, windows=True)) & {
        REGISTRY_READ_TOOL, REGISTRY_WRITE_TOOL}


@pytest.mark.parametrize("admin, message", [
    ({"read": True}, "needs read_paths"),
    ({"write": True}, "needs write_paths"),
    ({"read": True, "read_paths": [r"HKLM\SAM"]}, "never opens"),
    ({"read": True, "read_paths": [r"hkey_local_machine/security/policy"]}, "never opens"),
    ({"read": True, "read_paths": [r"HKLM\SYSTEM\ControlSet003\Control\LSA"]}, "never opens"),
    ({"read": True, "read_paths": [r"HKLM"]}, "whole hive"),
    ({"read": True, "read_paths": [r"C:\Windows"]}, "not a registry root"),
    ({"read": "yes", "read_paths": [r"HKCU\Software"]}, "true or false"),
    ({"read": True, "read_paths": [r"HKCU\Software"], "deny_paths": []}, "unknown setting"),
])
def test_bad_registry_settings_fail_to_load(admin, message):
    with pytest.raises(PolicyError, match=message):
        load_policy({"filesystem": {"roots": [str(Path.cwd())]}, "admin": {"registry": admin}}, windows=True)


# ------------------------------------------------------------------ canonical paths (acceptance 5)


def key(text, view="64"):
    forms = canonical_paths(text, user_sid=SID, view=view)
    return [f.key for f in forms]


def test_aliases_case_and_separators_are_one_key():
    expected = key(r"HKLM\SOFTWARE\Vendor\Tool")
    for spelling in (r"hkey_local_machine\software\vendor\tool", "HKLM/SOFTWARE//Vendor/Tool/",
                     r"  HKLM\\SOFTWARE\Vendor\\Tool\\ ", r"HKEY_LOCAL_MACHINE/Software\VENDOR\tool"):
        assert key(spelling) == expected, spelling


def test_prefixes_match_only_on_a_separator(fake):
    with pytest.raises(RegistryDenied, match="allowed registry paths"):
        read(fake, r"HKCU\Software\MyApp2", read_paths=[r"HKCU\Software\MyApp"])
    with pytest.raises(RegistryDenied, match="allowed registry paths"):
        read(fake, r"HKCU\Software", read_paths=[r"HKCU\Software\MyApp"])
    assert read(fake, r"hkcu/software/myapp/plugins")["subkeys"] == []


def test_control_sets_compare_as_one_and_the_alternate_roots_map():
    assert key(r"HKLM\SYSTEM\CurrentControlSet\Services") == key(r"HKLM\SYSTEM\ControlSet002\Services")
    assert key(r"HKCC\Software") == key(r"HKLM\SYSTEM\CurrentControlSet\Hardware Profiles\Current\Software")
    assert key(r"HKCR\.txt") == [key(r"HKLM\SOFTWARE\Classes\.txt")[0], key(r"HKCU\Software\Classes\.txt")[0]]
    assert key(rf"HKU\{SID}\Software\MyApp") == key(r"HKCU\Software\MyApp")
    assert key(rf"HKEY_USERS\{SID.lower()}_Classes\.txt") == key(r"HKCU\Software\Classes\.txt")
    assert key(r"HKU\S-1-5-21-9-9-9-500\Software")[0][0] == "hku"  # another user's hive stays HKU


def test_both_views_and_wow6432node_spellings_are_one_key():
    assert key(r"HKLM\SOFTWARE\Vendor", view="32") == key(r"HKLM\SOFTWARE\WOW6432Node\Vendor")
    assert key(r"HKLM\Software\wow6432node\Vendor", view="32") == key(r"HKLM\SOFTWARE\WOW6432Node\Vendor")
    assert key(r"HKCU\Software\Classes\CLSID", view="32") == key(r"HKCU\Software\Classes\Wow6432Node\CLSID")
    assert key(r"HKCU\Software\MyApp", view="32") == key(r"HKCU\Software\MyApp")  # not redirected


def test_views_read_their_own_location(fake):
    paths = [r"HKLM\SOFTWARE\Vendor"]
    assert read(fake, r"HKLM\SOFTWARE\Vendor\Tool", "Version", read_paths=paths)["value"]["data"] == "1.0"
    with pytest.raises(RegistryDenied):  # the 32-bit location must be listed itself
        read(fake, r"HKLM\SOFTWARE\Vendor\Tool", "Version", view="32", read_paths=paths)
    both = [*paths, r"HKLM\SOFTWARE\WOW6432Node\Vendor"]
    assert read(fake, r"HKLM\SOFTWARE\Vendor\Tool", "Version", view="32", read_paths=both)["value"]["data"] == (
        "1.0 (32-bit)")


@pytest.mark.parametrize("path", [
    r"HKLM\SAM", r"hklm\sam\sam", r"HKEY_LOCAL_MACHINE/SECURITY/Policy", r"HKLM\SYSTEM\CurrentControlSet\Control\Lsa",
    r"HKLM\System\ControlSet001\control\LSA\Kerberos", r"HKLM\SYSTEM\ControlSet007\Control\Lsa",
    r"HKCC\..\SAM" if False else r"HKLM\SAM\Domains",
])
def test_always_denied_keys_in_every_spelling(path):
    for view in ("64", "32"):
        assert all(key_denied(f) for f in canonical_paths(path, user_sid=SID, view=view)), (path, view)


def test_always_denied_values():
    winlogon = canonical_paths(r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon", user_sid=SID)[0]
    for name in ("DefaultPassword", "AUTOADMINLOGON", "defaultusername", "AltDefaultPassword"):
        assert value_denied(winlogon, name)
    assert not value_denied(winlogon, "Shell")
    wow = canonical_paths(r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon", user_sid=SID, view="32")[0]
    assert value_denied(wow, "DefaultPassword")
    params = canonical_paths(r"HKLM\SYSTEM\CurrentControlSet\Services\Foo\Parameters", user_sid=SID)[0]
    for name in ("Password", "ClientSecret", "ApiToken", "LicenseKey", "keyfile"):
        assert value_denied(params, name), name
    assert not value_denied(params, "Port")
    assert not value_denied(canonical_paths(r"HKCU\Software\MyApp", user_sid=SID)[0], "Password")


def test_listing_always_denied_keys_is_refused_even_if_listed(fake):
    with pytest.raises(RegistryDenied, match="never read"):
        registry.read_registry(policy_for(read_paths=[r"HKLM\SYSTEM"]), r"HKLM\SYSTEM\ControlSet001\Control\Lsa")


def test_secret_values_are_withheld_when_a_key_is_listed(fake):
    result = read(fake, r"HKLM\SYSTEM\CurrentControlSet\Services\Foo\Parameters",
                  read_paths=[r"HKLM\SYSTEM\CurrentControlSet\Services"])
    shown = {v["name"]: v for v in result["values"]}
    assert shown["ApiToken"] == {"name": "ApiToken", "type": "REG_SZ", "withheld": True}
    assert shown["Port"]["data"] == 8080 and result["withheld"] == 1
    assert "tok-123" not in repr(result)
    assert result["links_followed"] == 1  # CurrentControlSet -> ControlSet001
    with pytest.raises(RegistryDenied, match="never read"):
        read(fake, r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon", "DefaultPassword",
             read_paths=[r"HKLM\SOFTWARE\Microsoft"])


# ------------------------------------------------------------------ links


def test_a_link_inside_an_allowed_key_to_a_denied_key_is_refused(fake):
    fake.make_link(r"HKCU\Software\MyApp\Sneaky", r"\REGISTRY\MACHINE\SAM\SAM")
    with pytest.raises(RegistryDenied, match="never read"):
        read(fake, r"HKCU\Software\MyApp\Sneaky")
    fake.make_link(r"HKCU\Software\MyApp\Elsewhere", r"\REGISTRY\MACHINE\SOFTWARE\Vendor")
    with pytest.raises(RegistryDenied, match="allowed registry paths"):
        read(fake, r"HKCU\Software\MyApp\Elsewhere\Tool")  # allowed by name, not where it leads
    assert "SAM" not in fake.opened[-1:] and "Vendor" not in fake.opened


def test_a_link_to_an_allowed_key_is_followed(fake):
    fake.make_link(r"HKCU\Software\MyApp\Shortcut", rf"\REGISTRY\USER\{SID}\Software\MyApp\Plugins")
    fake.put(r"HKCU\Software\MyApp\Plugins", "Enabled", registry.REG_DWORD, 1)
    result = read(fake, r"HKCU\Software\MyApp\Shortcut")
    assert result["key"] == r"HKCU\Software\MyApp\Plugins" and result["links_followed"] == 1
    assert result["values"] == [{"name": "Enabled", "type": "REG_DWORD", "data": 1}]


def test_writes_are_refused_through_a_link_to_a_denied_key_and_into_a_link(fake):
    fake.make_link(r"HKCU\Software\MyApp\Sneaky", r"\REGISTRY\MACHINE\SYSTEM\CurrentControlSet\Control\Lsa")
    policy = policy_for(write_paths=[r"HKCU\Software\MyApp"])
    with pytest.raises(RegistryDenied):
        registry.write_registry(policy, r"HKCU\Software\MyApp\Sneaky\Sub", "X", data=1, type="REG_DWORD")
    fake.make_link(r"HKCU\Software\MyApp\Mirror", rf"\REGISTRY\USER\{SID}\Software\MyApp\Plugins")
    with pytest.raises(RegistryDenied, match="is a registry link"):
        registry.write_registry(policy, r"HKCU\Software\MyApp\Mirror", "X", data=1, type="REG_DWORD")
    assert "x" not in fake.node(r"HKCU\Software\MyApp\Plugins").values
    assert not fake.open_handles


def test_long_link_chains_loops_and_foreign_targets_are_refused(fake):
    for i in range(9):
        fake.make_link(rf"HKCU\Software\MyApp\L{i}", rf"\REGISTRY\USER\{SID}\Software\MyApp\L{i + 1}")
    fake.node(r"HKCU\Software\MyApp\L9")
    with pytest.raises(RegistryDenied, match="more than 8"):
        read(fake, r"HKCU\Software\MyApp\L0")
    assert read(fake, r"HKCU\Software\MyApp\L1")["links_followed"] == 8  # exactly 8 is fine
    fake.make_link(r"HKCU\Software\MyApp\A", rf"\REGISTRY\USER\{SID}\Software\MyApp\B")
    fake.make_link(r"HKCU\Software\MyApp\B", rf"\REGISTRY\USER\{SID}\Software\MyApp\A")
    with pytest.raises(RegistryDenied, match="loop"):
        read(fake, r"HKCU\Software\MyApp\A")
    for target in (r"\??\C:\Windows", r"\REGISTRY\A\B", "relative\\path", r"\REGISTRY"):
        fake.make_link(r"HKCU\Software\MyApp\Odd", target)
        with pytest.raises(RegistryDenied):
            read(fake, r"HKCU\Software\MyApp\Odd")


def test_a_key_swapped_for_a_link_mid_walk_is_caught(fake):
    """A component replaced by a link between the check and the open is opened as the link, and refused."""

    def swap(parent, name):
        if name.casefold() == "plugins":
            parent.children["plugins"].link = r"\REGISTRY\MACHINE\SECURITY\Policy"

    fake.on_open = swap
    with pytest.raises(RegistryDenied, match="never read"):
        read(fake, r"HKCU\Software\MyApp\Plugins")


def test_reads_and_writes_use_the_validated_handle_not_the_path(fake, monkeypatch):
    """Once validated, the key is used through its handle: replacing the path afterwards changes nothing."""
    original = fake.values

    def values_after_swap(handle):
        app = fake.node(r"HKCU\Software")
        app.children["myapp"] = Node("MyApp")
        app.children["myapp"].link = r"\REGISTRY\MACHINE\SAM\SAM"
        return original(handle)

    monkeypatch.setattr(fake, "values", values_after_swap)
    names = [v["name"] for v in read(fake, r"HKCU\Software\MyApp")["values"]]
    assert names == ["Theme", "Count"]


# ------------------------------------------------------------------ limits


def test_aggregate_limits_truncate_and_mark(fake, monkeypatch):
    big = fake.node(r"HKCU\Software\MyApp\Big")
    for i in range(600):
        big.values[f"v{i}"] = (f"v{i}", registry.REG_DWORD, i)
    for i in range(510):
        big.children[f"k{i}"] = Node(f"k{i}")
    result = read(fake, r"HKCU\Software\MyApp\Big")
    assert len(result["values"]) == 500 and len(result["subkeys"]) == 500
    assert result["truncated"] is True and result["left_out"] == 110
    fake.put(r"HKCU\Software\MyApp", "Blob", registry.REG_BINARY, b"\xab" * 100_000)
    blob = read(fake, r"HKCU\Software\MyApp", "Blob")["value"]
    assert len(blob["data"]) == 2 * 64 * 1024 and blob["data_truncated"] is True
    monkeypatch.setattr(registry, "MAX_RESPONSE_BYTES", 2000)
    small = read(fake, r"HKCU\Software\MyApp\Big")
    assert small["truncated"] is True and len(small["values"]) < 100 and small["left_out"] > 500


# ------------------------------------------------------------------ writes


def test_writes_set_and_delete_only_allowed_values(fake):
    policy = policy_for(write_paths=[r"HKCU\Software\MyApp"])
    done = registry.write_registry(policy, r"HKCU\Software\MyApp", "Theme", data="light", type="REG_SZ")
    assert done["outcome"] == "completed" and fake.node(r"HKCU\Software\MyApp").values["theme"][2] == "light"
    registry.write_registry(policy, r"HKCU\Software\MyApp", "Paths", data=["a", "b"], type="REG_MULTI_SZ")
    registry.write_registry(policy, r"HKCU\Software\MyApp", "Big", data=2 ** 40, type="REG_QWORD")
    assert registry.write_registry(policy, r"HKCU\Software\MyApp", "Count", delete=True)["operation"] == "delete"
    assert "count" not in fake.node(r"HKCU\Software\MyApp").values
    with pytest.raises(RegistryDenied, match="allowed registry paths"):
        registry.write_registry(policy, r"HKCU\Software\Other", "X", data="y", type="REG_SZ")
    with pytest.raises(RegistryNotFound):  # keys are never created
        registry.write_registry(policy, r"HKCU\Software\MyApp\New", "X", data="y", type="REG_SZ")
    assert not fake.open_handles


@pytest.mark.parametrize("data, kind", [
    ("x", "REG_BINARY"), ("x", "REG_LINK"), (b"x", "REG_SZ"), ("a\x00b", "REG_SZ"), (2 ** 32, "REG_DWORD"),
    (-1, "REG_DWORD"), (True, "REG_DWORD"), (["a", ""], "REG_MULTI_SZ"), ("x" * 40_000, "REG_SZ"), ("x", None),
])
def test_bad_write_data_is_refused(fake, data, kind):
    policy = policy_for(write_paths=[r"HKCU\Software\MyApp"])
    with pytest.raises(RegistryDenied):
        registry.write_registry(policy, r"HKCU\Software\MyApp", "X", data=data, type=kind)


def test_secret_values_are_never_written(fake):
    policy = policy_for(write_paths=[r"HKLM\SYSTEM\CurrentControlSet\Services", r"HKLM\SOFTWARE\Microsoft"])
    with pytest.raises(RegistryDenied, match="never written"):
        registry.write_registry(policy, r"HKLM\SYSTEM\CurrentControlSet\Services\Foo\Parameters", "ApiToken",
                                data="x", type="REG_SZ")
    with pytest.raises(RegistryDenied, match="never written"):
        registry.write_registry(policy, r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon",
                                "AutoAdminLogon", data="1", type="REG_SZ")
    with pytest.raises(RegistryDenied, match="not HKCR"):
        registry.write_registry(policy_for(write_paths=[r"HKCR\.txt"]), r"HKCR\.txt", "X", data="y", type="REG_SZ")


def test_writing_needs_the_host_policy(fake):
    with pytest.raises(RegistryDenied, match="admin.registry.write"):
        registry.write_registry(policy_for(), r"HKCU\Software\MyApp", "Theme", data="x", type="REG_SZ")
    with pytest.raises(RegistryDenied, match="admin.registry.read"):
        registry.read_registry(policy_for(read=False, write_paths=[r"HKCU\Software\MyApp"]), r"HKCU\Software\MyApp")


def test_a_write_that_does_not_return_in_time_is_indeterminate(fake, monkeypatch):
    monkeypatch.setattr(registry, "DEADLINE_SECONDS", 0.3)
    fake.block_writes = True
    result = registry.write_registry(policy_for(write_paths=[r"HKCU\Software\MyApp"]), r"HKCU\Software\MyApp",
                                     "Theme", data="x", type="REG_SZ")
    assert result["outcome"] == "indeterminate" and "read_registry" in result["note"]


def test_registry_data_is_never_audited():
    fields = summarize_args({"key": r"HKCU\Software\MyApp", "value": "Token", "data": "s3cret", "type": "REG_SZ"})
    assert "s3cret" not in repr(fields) and fields["data_bytes"] == 6


def test_the_engine_routes_registry_tools(fake):
    engine = Engine(policy_for(write_paths=[r"HKCU\Software\MyApp"]))
    assert engine.execute(REGISTRY_READ_TOOL, {"key": r"HKCU\Software\MyApp", "value": "Count"})["value"]["data"] == 3
    out = engine.execute(REGISTRY_WRITE_TOOL, {"key": r"HKCU\Software\MyApp", "value": "Count", "data": 4,
                                               "type": "REG_DWORD"})
    assert out["outcome"] == "completed"


def test_registry_modules_never_call_subprocess_or_a_shell():
    src = Path(registry.__file__).parent
    for module in ("registry.py", "_winreg.py"):
        tree = ast.parse((src / module).read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if isinstance(node, ast.Name) and node.id == "subprocess":
                pytest.fail(f"{module} uses subprocess")
            if isinstance(node, ast.keyword) and node.arg == "shell":
                pytest.fail(f"{module} passes shell=")


def test_key_paths_render_and_compare():
    path = KeyPath("HKLM", ("SYSTEM", "ControlSet001", "Services"))
    assert str(path) == r"HKLM\SYSTEM\ControlSet001\Services" and path.key[2] == registry.CONTROL_SET
    assert path.exact[2] == "controlset001"


# ------------------------------------------------------------------ the real registry (Windows CI)


def _volatile_key(parent, name, *, link_to: str | None = None):  # pragma: no cover - Windows
    import ctypes
    from ctypes import wintypes

    advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)
    advapi32.RegCreateKeyExW.argtypes = [
        wintypes.HKEY, wintypes.LPCWSTR, wintypes.DWORD, wintypes.LPWSTR, wintypes.DWORD, wintypes.DWORD,
        ctypes.c_void_p, ctypes.POINTER(wintypes.HKEY), ctypes.POINTER(wintypes.DWORD),
    ]
    advapi32.RegSetValueExW.argtypes = [
        wintypes.HKEY, wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD, ctypes.c_void_p, wintypes.DWORD,
    ]
    options = 0x1 | (0x2 if link_to else 0)  # REG_OPTION_VOLATILE | REG_OPTION_CREATE_LINK
    access = 0xF003F | (0x20 if link_to else 0)  # KEY_ALL_ACCESS | KEY_CREATE_LINK
    handle = wintypes.HKEY()
    code = advapi32.RegCreateKeyExW(parent, name, 0, None, options, access, None, ctypes.byref(handle), None)
    assert code == 0, code
    if link_to:
        data = link_to.encode("utf-16-le")
        code = advapi32.RegSetValueExW(handle, "SymbolicLinkValue", 0, 6, data, len(data))
        assert code == 0, code
    return handle


@windows_only
def test_the_real_registry_refuses_a_link_to_a_key_outside_the_allowed_paths():  # pragma: no cover - Windows
    import winreg

    from contextbridge.computer._winreg import current_user_sid

    sid = current_user_sid()
    base = f"ContextBridgeTest-{uuid.uuid4().hex[:8]}"
    software = winreg.OpenKey(winreg.HKEY_CURRENT_USER, "Software", 0, winreg.KEY_ALL_ACCESS)
    root = _volatile_key(software.handle, base)
    allowed = _volatile_key(root, "Allowed")
    denied = _volatile_key(root, "Denied")
    winreg.SetValueEx(denied.value, "Hidden", 0, winreg.REG_SZ, "not for you")  # winreg takes the raw handle
    winreg.SetValueEx(allowed.value, "Shown", 0, winreg.REG_SZ, "hello")
    _volatile_key(allowed, "Sneaky", link_to=rf"\REGISTRY\USER\{sid}\Software\{base}\Denied")
    policy = load_policy({"filesystem": {"roots": [str(Path.cwd())]}, "admin": {"registry": {
        "read": True, "read_paths": [rf"HKCU\Software\{base}\Allowed"],
        "write": True, "write_paths": [rf"HKCU\Software\{base}\Allowed"],
    }}}, windows=True)
    result = registry.read_registry(policy, rf"HKCU\Software\{base}\Allowed")
    assert {v["name"]: v["data"] for v in result["values"]} == {"Shown": "hello"}
    assert "Sneaky" in result["subkeys"]
    with pytest.raises(RegistryDenied, match="allowed registry paths"):
        registry.read_registry(policy, rf"HKCU\Software\{base}\Allowed\Sneaky")
    with pytest.raises(RegistryDenied, match="registry link"):
        registry.write_registry(policy, rf"HKCU\Software\{base}\Allowed\Sneaky", "X", data="y", type="REG_SZ")
    registry.write_registry(policy, rf"HKCU\Software\{base}\Allowed", "Written", data=7, type="REG_DWORD")
    assert registry.read_registry(policy, rf"HKCU\Software\{base}\Allowed", "Written")["value"]["data"] == 7
    assert registry.read_registry(policy, rf"HKU\{sid}\Software\{base}\Allowed", "Shown")["value"]["data"] == "hello"


@windows_only
def test_the_real_registry_follows_current_control_set():  # pragma: no cover - Windows
    policy = load_policy({"filesystem": {"roots": [str(Path.cwd())]}, "admin": {"registry": {
        "read": True, "read_paths": [r"HKLM\SYSTEM\CurrentControlSet\Services\EventLog"],
    }}}, windows=True)
    result = registry.read_registry(policy, r"HKLM\SYSTEM\CurrentControlSet\Services\EventLog")
    assert result["links_followed"] >= 1 and "ControlSet00" in result["key"]
    assert "Application" in result["subkeys"]
