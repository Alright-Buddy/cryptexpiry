"""cryptexpiry merge: many CBOMs in, one organisation-wide CBOM out.

Each repository's CI writes its own CBOM (`cryptexpiry . -f cbom --name api`).
Merging them answers the questions an inventory is for: which projects still use
RSA, which ones pull in the same outdated library, where one certificate is
deployed.

The same thing in two inputs becomes one component, with the occurrences of
both, each location prefixed with its project ("api:src/keys.py"), and a
`cryptexpiry:source` property per project. "The same thing" means the same package
URL for libraries, otherwise the same type, name and crypto properties (and, for
certificates and keys, the same hash). CBOMs from other tools work too: their
references are renamed where they would clash.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import uuid
from datetime import datetime, timezone
from typing import Dict, List, Optional, Tuple

from . import __version__, safeio
from .scanner import printable

MAX_INPUT_SIZE = 200_000_000


class MergeError(ValueError):
    pass


def project_name(document: Dict, path: str) -> str:
    """The project a CBOM describes: its metadata.component name, else the file
    name without .cbom.json / .json."""
    component = (document.get("metadata") or {}).get("component") or {}
    name = component.get("name") if isinstance(component, dict) else None
    if isinstance(name, str) and name.strip():
        return printable(name.strip())[:100]
    base = os.path.basename(path)
    for suffix in (".cbom.json", ".cdx.json", ".json"):
        if base.lower().endswith(suffix):
            return base[: -len(suffix)] or base
    return base


def load(path: str) -> Dict:
    text = safeio.read_text(path, MAX_INPUT_SIZE, follow=True)
    if text is None:
        raise MergeError(f"{path}: not found or not a regular file")
    try:
        document = json.loads(text)
    except (ValueError, RecursionError):
        raise MergeError(f"{path}: not valid JSON") from None
    if not isinstance(document, dict) or document.get("bomFormat") != "CycloneDX":
        raise MergeError(f"{path}: not a CycloneDX document")
    if not isinstance(document.get("components", []), list):
        raise MergeError(f"{path}: 'components' is not a list")
    return document


def _identity(component: Dict) -> str:
    if component.get("purl"):
        return "purl:" + str(component["purl"])
    ref = str(component.get("bom-ref", ""))
    content_addressed = ref if ref.startswith(("cert/", "key/")) else ""
    return "content:" + json.dumps([component.get("type"), component.get("name"),
                                    component.get("cryptoProperties"), content_addressed],
                                   sort_keys=True)


def _add_property(component: Dict, name: str, value: str) -> None:
    properties = component.setdefault("properties", [])
    if {"name": name, "value": value} not in properties:
        properties.append({"name": name, "value": value})


def merge(documents: List[Tuple[str, Dict]], name: str = "merged") -> Dict:
    merged: Dict[str, Dict] = {}          # identity -> component
    used_refs: Dict[str, str] = {}        # bom-ref -> identity that owns it
    dependencies: Dict[str, List[str]] = {}
    for project, document in documents:
        ref_map: Dict[str, str] = {}
        for component in document.get("components") or []:
            if not isinstance(component, dict):
                continue
            identity = _identity(component)
            old_ref = str(component.get("bom-ref") or identity)
            if identity not in merged:
                copy = json.loads(json.dumps(component))  # don't change the input
                ref = old_ref
                if used_refs.get(ref, identity) != identity:
                    ref = f"{project}/{old_ref}"  # same reference, different thing
                copy["bom-ref"] = ref
                occurrences = (copy.get("evidence") or {}).get("occurrences") or []
                for occurrence in occurrences:
                    if isinstance(occurrence, dict) and "location" in occurrence:
                        occurrence["location"] = f"{project}:{occurrence['location']}"
                merged[identity] = copy
                used_refs[ref] = identity
            else:
                target = merged[identity]
                for occurrence in (component.get("evidence") or {}).get("occurrences") or []:
                    if isinstance(occurrence, dict):
                        occurrence = dict(occurrence)
                        if "location" in occurrence:
                            occurrence["location"] = f"{project}:{occurrence['location']}"
                        target.setdefault("evidence", {}).setdefault(
                            "occurrences", []).append(occurrence)
                for prop in component.get("properties") or []:
                    if isinstance(prop, dict) and prop.get("name") != "cryptexpiry:source":
                        _add_property(target, str(prop.get("name")), str(prop.get("value")))
            _add_property(merged[identity], "cryptexpiry:source", project)
            ref_map[old_ref] = merged[identity]["bom-ref"]
        for edge in document.get("dependencies") or []:
            if not isinstance(edge, dict) or edge.get("ref") not in ref_map:
                continue
            targets = dependencies.setdefault(ref_map[edge["ref"]], [])
            for dep in edge.get("dependsOn") or []:
                if dep in ref_map and ref_map[dep] not in targets:
                    targets.append(ref_map[dep])
    components = sorted(merged.values(), key=lambda c: (str(c.get("type")), str(c.get("name")),
                                                        str(c.get("bom-ref"))))
    result: Dict[str, object] = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "serialNumber": f"urn:uuid:{uuid.uuid4()}",
        "version": 1,
        "metadata": {
            "timestamp": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "tools": {"components": [
                {"type": "application", "name": "cryptexpiry", "version": __version__}]},
            "component": {"type": "application", "name": name, "bom-ref": "merged-root"},
            "properties": [{"name": "cryptexpiry:merged-from", "value": project}
                           for project, _ in documents],
        },
        "components": components,
    }
    if dependencies:
        result["dependencies"] = [{"ref": ref, "dependsOn": sorted(targets)}
                                  for ref, targets in sorted(dependencies.items())]
    return result


def _sources(component: Dict) -> List[str]:
    return [p["value"] for p in component.get("properties") or []
            if isinstance(p, dict) and p.get("name") == "cryptexpiry:source"]


def summary(result: Dict) -> str:
    """A table for people: what is used where, most widespread first."""
    projects = [p["value"] for p in result["metadata"]["properties"]]
    rows = []
    for component in result["components"]:
        sources = _sources(component)
        places = len((component.get("evidence") or {}).get("occurrences") or [])
        label = str(component.get("name", "?"))
        if component.get("version"):
            label += f" {component['version']}"
        # Names from another tool's CBOM are untrusted text headed for a terminal.
        rows.append((len(sources), printable(label), [printable(s) for s in sources], places))
    rows.sort(key=lambda r: (-r[0], r[1].lower()))
    out = [f"Merged {len(projects)} CBOMs: {', '.join(projects)}", ""]
    if not rows:
        return "\n".join(out + ["No crypto found in any of them."]) + "\n"
    width = min(max(len(r[1]) for r in rows), 48)
    out.append(f"{'Crypto / library':<{width}}  Places  Projects")
    for count, label, sources, places in rows:
        out.append(f"{label[:width]:<{width}}  {places:>6}  {', '.join(sources)}")
    shared = sum(1 for r in rows if r[0] > 1)
    out += ["", f"{len(rows)} items, {shared} used by more than one project."]
    return "\n".join(out) + "\n"


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        prog="cryptexpiry merge",
        description="Merge CBOMs from several projects into one inventory.",
        epilog="Example: cryptexpiry merge api.cbom.json web.cbom.json -o company.cbom.json")
    parser.add_argument("files", nargs="+", help="CycloneDX CBOM files (cryptexpiry -f cbom)")
    parser.add_argument("-o", "--output", help="write the merged CBOM here (default: stdout)")
    parser.add_argument("-f", "--format", choices=("cbom", "text"), default="cbom",
                        help="cbom (default) or text: a table of what is used where")
    parser.add_argument("--name", default="merged",
                        help="name of the merged inventory (default: merged)")
    args = parser.parse_args(argv)
    documents = []
    try:
        for path in args.files:
            document = load(path)
            documents.append((project_name(document, path), document))
    except MergeError as error:
        print(f"cryptexpiry merge: {printable(str(error))}", file=sys.stderr)
        return 2
    names = [name for name, _ in documents]
    for name in set(names):  # two inputs with the same name: tell them apart
        if names.count(name) > 1:
            for index, (current, document) in enumerate(documents):
                if current == name:
                    documents[index] = (f"{name}#{index + 1}", document)
    result = merge(documents, args.name)
    text = summary(result) if args.format == "text" else json.dumps(result, indent=2) + "\n"
    if args.output:
        try:
            safeio.write_text(args.output, text)
        except OSError as error:
            print(f"cryptexpiry merge: could not write {args.output}: {error.strerror}",
                  file=sys.stderr)
            return 2
        print(f"cryptexpiry merge: merged {len(documents)} CBOMs into {args.output} "
              f"({len(result['components'])} components)", file=sys.stderr)
    else:
        sys.stdout.write(text)
    return 0
