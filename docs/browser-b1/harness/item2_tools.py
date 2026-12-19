"""Item 2: tool list, schemas, annotations, for the default and the extra-capability configurations."""

import asyncio
import json

from pwmcp import B1, base_args, dump, session


async def tools(extra):
    async with session(base_args(*extra)) as s:
        listed = await s.list_tools()
        return [
            {
                "name": t.name,
                "annotations": t.annotations.model_dump(exclude_none=True) if t.annotations else None,
                "schema_bytes": len(json.dumps(t.inputSchema, separators=(",", ":"))),
                "required": t.inputSchema.get("required", []),
                "properties": sorted(t.inputSchema.get("properties", {})),
                "description": (t.description or "")[:300],
            }
            for t in listed.tools
        ]


async def main():
    out = {}
    for label, extra in {"default": [], "all_caps": ["--caps", "vision,pdf,devtools"]}.items():
        out[label] = await tools(extra)
        print(label, len(out[label]), [t["name"] for t in out[label]])
    dump(B1 / "logs/item2_tools.json", out)


asyncio.run(main())
