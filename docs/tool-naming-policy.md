# ContextBridge tool naming policy (proposal)

Status: **proposed, not accepted.** Documentation only. This document renames no tool and changes no code. Each rule marked [Proposed] needs the owner's acceptance; any code it implies needs its own authorization.

Labels: **[Verified]** is what the repository does today (at `21427a2`, `main`), with file and symbol. **[Reported]** is observed by the owner and not reproduced here. **[Proposed]** is new policy. **[Open]** is still to be decided.

## Why

New capability families are coming (a native browser engine first: `docs/browser-design.md` revision 3.1, on PR #155). Each should get a deliberate, stable name that says what it does, independent of the library behind it and of the gateway it is reached through. Naming is cheaper to settle before tools ship than to migrate after clients depend on them.

## Current state

- **Built-in tools are unprefixed snake_case, mostly verb first** [Verified]: for example `read_file`, `write_file`, `list_directory`, `list_processes`, `kill_process`, `run_command`, `start_process`, `list_windows`, `capture_screen`, `list_services`, `restart_service`, `read_registry`, `list_gpus`, `get_system_info`, `analyze_crash_dump` (the sets in `computer/dispatch.py` that make up `ENGINE_TOOLS`). A few groups share a leading word: `upload_*`, `direct_*`.
- **Reserved names** [Verified]: `RESERVED_TOOL_NAMES = ENGINE_TOOLS | {"list_devices"}` (`computer/dispatch.py`). A federated tool with a reserved or duplicate name is skipped and logged by the agent (`Federation._rebuild`) and dropped by the gateway (`tools_from_wire`), both in `computer/federation.py`.
- **Federated tools** [Verified]: exposed as `<server>_<tool>`; a tool already starting with that prefix keeps its name (`exposed_name`). Server names match `^[a-z][a-z0-9-]{0,23}$` (`SERVER_NAME`), tool names `^[A-Za-z0-9_-]{1,64}$` (`TOOL_NAME`).
- **Gateways add their own prefix** [Reported]: OmniLink ACP publishes ContextBridge tools as `cb__<name>` (for example `cb__run_command`), from the owner's audit of 2026-12-20.

## Rules

1. **Capability families for new capabilities** [Proposed]. A new capability with its own scope family is named `<family>_<operation>`: a noun for the capability, then a verb or verb and object (`browser_navigate`, `browser_tab_open`). The family prefix matches the scope namespace where one exists (`browser_*` ↔ `browser:observe`, `browser:act`).
2. **Implementation-independent** [Proposed]. Names describe what a tool does, never the library, runtime or vendor behind it (not `pw_*`, `playwright_*`, `chromium_*`). Replacing the implementation must not require a rename.
3. **Gateway-independent** [Proposed]. Canonical names carry no gateway prefix (no `cb_`). A gateway adds its own routing prefix (OmniLink's `cb__`) and must not otherwise rename, merge or re-describe tools.
4. **Existing names stay** [Proposed]. No existing tool is renamed under this policy. A rename needs a separate, approved migration that states the old and new names, any alias period, how clients are told, and when the old name is removed.
5. **No second name for an existing operation** [Proposed]. A new family must not re-expose something an existing tool already does: no `file_read` beside `read_file`, no `process_list` beside `list_processes`. New operations in an area that already has verb-first tools follow that area's existing style; a new family is only for a new capability with its own scopes.
6. **Reserve every family name** [Proposed]. Every canonical name a family defines, including tools not offered yet or not enabled on a device, is added to `RESERVED_TOOL_NAMES` on agents and gateways alike, with an automated test that a federated server cannot take any of them.
7. **Reserve family prefixes as federated server names** [Proposed; [Open] on migration]. Because `exposed_name` places a server's tools under `<server>_`, a federated server named after a family (`browser`) would publish into that family's namespace. A federated server name equal to a registered family prefix is refused at start. **This would break any existing configuration with such a server name**; the migration (refuse, or warn for one release first) is open.
8. **Length and characters** [Proposed]. Lowercase letters, digits and `_` only. Canonical names at most 48 characters, leaving room for a gateway prefix within the 64 characters `TOOL_NAME` allows. Whether MCP clients impose a lower limit is [Open].
9. **Families are registered** [Proposed]. Each family is recorded below before its first tool ships: prefix, scopes, owning design document, status. Adding a family is a design decision for the owner.

## Family registry

| Family prefix | Scopes | Design | Status |
|---|---|---|---|
| (none: existing verb-first tools) | `computer:*`, `desktop:*`, `media:discover`, and others in `computer/scopes.py` | existing designs | In use; names kept (rule 4) |
| `browser_` | `browser:observe`, `browser:act`, `browser:transfer`, `browser:script` | `docs/browser-design.md` revision 3.1, tool inventory (PR #155) | Proposed; naming agreed by the owner 2026-12-20; revision 3.1 not yet accepted; no implementation authorized |

Illustrative future families (network, hardware, services, containers and so on) are not registered here. Several obvious examples would break rule 5, because tools for files, processes, services and hardware already exist under verb-first names.

## Decisions requested

| # | Decision |
|---|---|
| N1 | Adopt rules 1 to 6, 8 and 9 as ContextBridge policy for new tools |
| N2 | Rule 7: whether to reserve family prefixes as federated server names, and the migration for an existing server so named |
| N3 | The 48-character limit for canonical names |

## Not in scope

- Renaming any existing tool, or adding aliases.
- Implementation of reservations or the server-name check (each needs its own authorization).
- The browser tool inventory itself, which is reviewed in `docs/browser-design.md` revision 3.1 on PR #155. That amendment does not depend on this policy.
