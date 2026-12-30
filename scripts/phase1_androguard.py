#!/usr/bin/env python3
"""DEX-native structural inventory and graph export for CampX Phase 1.

This script does NOT decompile Java or infer application/business semantics.
It exports structural facts directly from DEX: class hierarchy, method/field
inventories, cross-references, call/dependency graphs, and method CFGs.
"""
from __future__ import annotations

import argparse
import csv
import hashlib
import html
import json
import os
import sys
import time
import subprocess
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any

import networkx as nx
from androguard.core.analysis.analysis import Analysis
from androguard.core.dex import DEX
import androguard


def sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def safe_id(value: str) -> str:
    return hashlib.sha1(value.encode("utf-8", "replace")).hexdigest()[:18]


def desc_to_dot(value: Any) -> str:
    return str(value).replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n")


def write_csv(path: Path, rows: list[dict], fields: list[str] | None = None) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    if fields is None:
        fields = list(rows[0]) if rows else []
    with path.open("w", newline="", encoding="utf-8") as f:
        if fields:
            w = csv.DictWriter(f, fieldnames=fields, extrasaction="ignore")
            w.writeheader()
            w.writerows(rows)
        else:
            f.write("\n")


def graph_to_dot(graph: nx.Graph, path: Path, title: str, rankdir: str = "LR") -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    lines = ["digraph G {", f'  graph [label="{desc_to_dot(title)}", labelloc=t, rankdir={rankdir}, overlap=false, splines=true];',
             '  node [shape=box, style="rounded,filled", fillcolor="#eef3f8", color="#526579", fontname="Arial", fontsize=9];',
             '  edge [color="#8091a5", arrowsize=0.65, fontname="Arial", fontsize=8];']
    for node, attrs in graph.nodes(data=True):
        label = attrs.get("label", str(node))
        external = bool(attrs.get("external", False))
        fill = "#f7e8e8" if external else "#e8f1fa"
        shape = attrs.get("shape", "box")
        lines.append(f'  "{desc_to_dot(node)}" [label="{desc_to_dot(label)}", fillcolor="{fill}", shape="{shape}"];')
    for u, v, attrs in graph.edges(data=True):
        label = attrs.get("label", "")
        suffix = f' [label="{desc_to_dot(label)}"]' if label else ""
        lines.append(f'  "{desc_to_dot(u)}" -> "{desc_to_dot(v)}"{suffix};')
    lines.append("}")
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")


def export_graph(graph: nx.Graph, base: Path, title: str, render_svg: bool = False) -> None:
    base.parent.mkdir(parents=True, exist_ok=True)
    # GraphML and GEXF are the editable/interchange formats for Gephi and other tools.
    nx.write_graphml(graph, str(base.with_suffix(".graphml")))
    nx.write_gexf(graph, str(base.with_suffix(".gexf")))
    graph_to_dot(graph, base.with_suffix(".dot"), title)
    if render_svg and graph.number_of_nodes() <= 800:
        import subprocess
        subprocess.run(["dot", "-Tsvg", str(base.with_suffix(".dot")), "-o", str(base.with_suffix(".svg"))],
                       check=False, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=90)


def load_analysis(dex_files: list[Path], with_xrefs: bool) -> tuple[Analysis, list[DEX]]:
    dx = Analysis()
    vms: list[DEX] = []
    for path in dex_files:
        print(f"[Androguard] Parsing {path.name} ({path.stat().st_size:,} bytes)", flush=True)
        t0 = time.time()
        vm = DEX(path.read_bytes())
        print(f"[Androguard] DEX parsed in {time.time() - t0:.1f}s; indexing classes/methods and basic blocks...", flush=True)
        t1 = time.time()
        dx.add(vm)
        print(f"[Androguard] Indexed {len(vm.get_classes())} classes in {time.time() - t1:.1f}s", flush=True)
        vms.append(vm)
    if with_xrefs:
        print("[Androguard] Building cross-references; this scans DEX instructions.", flush=True)
        t0 = time.time()
        dx.create_xref()
        print(f"[Androguard] Cross-reference creation finished in {time.time() - t0:.1f}s", flush=True)
    return dx, vms


def method_signature(method_obj: Any) -> str:
    return f"{method_obj.get_class_name()}->{method_obj.get_name()}{method_obj.get_descriptor()}"


def package_of(descriptor: str) -> str:
    name = descriptor[1:-1].replace("/", ".") if descriptor.startswith("L") else descriptor.replace("/", ".")
    return name.rpartition(".")[0]


def make_package_tree(class_names: list[str]) -> tuple[dict, str]:
    tree: dict[str, Any] = {"packages": {}, "classes": []}
    by_package: dict[str, list[str]] = defaultdict(list)
    for desc in class_names:
        fq = desc[1:-1].replace("/", ".")
        pkg, _, simple = fq.rpartition(".")
        by_package[pkg].append(simple)
        cur = tree["packages"]
        if pkg:
            for part in pkg.split("."):
                cur = cur.setdefault(part, {"packages": {}, "classes": []})["packages"]
        parent = tree
        if pkg:
            cur2 = tree["packages"]
            for part in pkg.split("."):
                node = cur2[part]
                parent = node
                cur2 = node["packages"]
        parent["classes"].append(simple)
    for _, names in by_package.items():
        names.sort()
    def sort_tree(node: dict) -> None:
        node["classes"].sort()
        for child in node["packages"].values():
            sort_tree(child)
    sort_tree(tree)
    lines: list[str] = []
    def walk(node: dict, prefix: str = "") -> None:
        for name in sorted(node["packages"]):
            lines.append(prefix + name + "/")
            walk(node["packages"][name], prefix + "  ")
        for cls in node["classes"]:
            lines.append(prefix + cls)
    walk(tree)
    return {"root": tree, "classes_by_package": {k: v for k, v in sorted(by_package.items())}}, "\n".join(lines) + "\n"


def stage_inventory(dx: Analysis, dex_files: list[Path], vms: list[DEX], out: Path) -> None:
    started = time.time()
    classes = sorted(dx.get_internal_classes(), key=lambda c: c.name)
    class_rows: list[dict] = []
    method_rows: list[dict] = []
    field_rows: list[dict] = []
    class_names = []
    # Record the source DEX for each defined class. A class descriptor should
    # have one defining DEX; setdefault also makes duplicate definitions visible
    # through the duplicate-class report below rather than silently changing it.
    dex_source_by_class: dict[str, str] = {}
    duplicate_definitions: list[dict] = []
    for dex_path, vm in zip(dex_files, vms):
        for vm_class in vm.get_classes():
            descriptor = vm_class.get_name()
            source = str(dex_path)
            if descriptor in dex_source_by_class and dex_source_by_class[descriptor] != source:
                duplicate_definitions.append({"class_descriptor": descriptor,
                                              "first_dex": dex_source_by_class[descriptor],
                                              "duplicate_dex": source})
            else:
                dex_source_by_class.setdefault(descriptor, source)
    hierarchy = nx.DiGraph()
    package_counts = Counter()
    for class_index, ca in enumerate(classes, 1):
        if class_index % 250 == 0:
            print(f"[STAGE 01] Indexed {class_index}/{len(classes)} classes", flush=True)
        name = ca.name
        class_names.append(name)
        vmc = ca.get_vm_class()
        parent = str(ca.extends or "")
        interfaces = list(ca.implements or [])
        pkg = package_of(name)
        package_counts[pkg] += 1
        methods = list(vmc.get_methods())
        fields = list(vmc.get_fields())
        class_rows.append({
            "class_descriptor": name,
            "class_name": name[1:-1].replace("/", "."),
            "package": pkg,
            "access_flags": vmc.get_access_flags_string(),
            "superclass": parent,
            "interfaces": ";".join(map(str, interfaces)),
            "method_count": len(methods),
            "field_count": len(fields),
            "dex_source": dex_source_by_class.get(name, "UNMAPPED"),
        })
        hierarchy.add_node(name, label=name[1:-1].replace("/", "."), external=False)
        if parent and parent != "Ljava/lang/Object;":
            hierarchy.add_node(parent, label=parent[1:-1].replace("/", ".") if parent.startswith("L") else parent, external=dx.get_class_analysis(parent) is None or dx.get_class_analysis(parent).is_external())
            hierarchy.add_edge(name, parent, relation="extends")
        for iface in interfaces:
            iface = str(iface)
            ext = dx.get_class_analysis(iface)
            hierarchy.add_node(iface, label=iface[1:-1].replace("/", ".") if iface.startswith("L") else iface, external=ext is None or ext.is_external())
            hierarchy.add_edge(name, iface, relation="implements")
        for m in methods:
            code = m.get_code()
            ma = dx.get_method(m)
            blocks = list(ma.get_basic_blocks()) if ma and code else []
            ins_count = sum(1 for _ in m.get_instructions()) if code else 0
            method_rows.append({
                "class_descriptor": name,
                "method_name": m.get_name(),
                "descriptor": m.get_descriptor(),
                "signature": method_signature(m),
                "access_flags": m.get_access_flags_string(),
                "has_code": bool(code),
                "code_offset": m.get_code_off(),
                "register_count": code.get_registers_size() if code else 0,
                "instruction_count": ins_count,
                "basic_block_count": len(blocks),
            })
        for f in fields:
            field_rows.append({
                "class_descriptor": name,
                "field_name": f.get_name(),
                "descriptor": f.get_descriptor(),
                "access_flags": f.get_access_flags_string(),
            })
    tree_data, tree_text = make_package_tree(class_names)
    inv = out / "inventory"
    inv.mkdir(parents=True, exist_ok=True)
    write_csv(inv / "classes.csv", class_rows)
    write_csv(inv / "methods.csv", method_rows)
    write_csv(inv / "fields.csv", field_rows)
    write_csv(inv / "duplicate-class-definitions.csv", duplicate_definitions)
    write_csv(inv / "packages.csv", [{"package": p, "class_count": c} for p, c in sorted(package_counts.items())])
    (inv / "package-tree.json").write_text(json.dumps(tree_data, indent=2), encoding="utf-8")
    (inv / "package-tree.txt").write_text(tree_text, encoding="utf-8")
    export_graph(hierarchy, inv / "class-hierarchy", "CampX class hierarchy (edge: child to parent/interface)", render_svg=True)
    meta = {
        "phase": "Phase 1 — Structural Inspection & Graph Reconstruction",
        "stage": "01-inventory",
        "androguard_version": getattr(androguard, "__version__", "unknown"),
        "dex_files": [{"path": str(p), "sha256": sha256(p), "bytes": p.stat().st_size} for p in dex_files],
        "class_count": len(class_rows),
        "method_count": len(method_rows),
        "field_count": len(field_rows),
        "package_count": len(package_counts),
        "duplicate_class_definitions": len(duplicate_definitions),
        "elapsed_seconds": round(time.time() - started, 2),
        "scope_note": "Structural extraction only. No Java source reconstruction or business-logic interpretation.",
    }
    (inv / "summary.json").write_text(json.dumps(meta, indent=2), encoding="utf-8")
    (out / "STAGE-01-COMPLETE.txt").write_text(json.dumps(meta, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(meta, indent=2), flush=True)


def stage_relationships(dx: Analysis, out: Path) -> None:
    started = time.time()
    class_graph = nx.DiGraph()
    method_graph = nx.MultiDiGraph()
    package_graph = nx.DiGraph()
    for ca in dx.get_internal_classes():
        name = ca.name
        class_graph.add_node(name, label=name[1:-1].replace("/", "."), external=False)
    call_rows: list[dict] = []
    inst_rows: list[dict] = []
    const_rows: list[dict] = []
    for method_index, ma in enumerate(dx.get_internal_methods(), 1):
        if method_index % 1000 == 0:
            print(f"[STAGE 02] Processed {method_index} internal methods", flush=True)
        caller = ma.get_method()
        src_class = caller.get_class_name()
        src_sig = method_signature(caller)
        src_id = "M:" + safe_id(src_sig)
        method_graph.add_node(src_id, label=src_sig, class_name=src_class, method_name=caller.get_name(), descriptor=caller.get_descriptor(), external=False)
        for target_class, target_ma, offset in ma.get_xref_to():
            target = target_ma.get_method()
            target_sig = method_signature(target)
            target_class_name = target.get_class_name()
            target_id = "M:" + safe_id(target_sig)
            external = bool(target_ma.is_external())
            method_graph.add_node(target_id, label=target_sig, class_name=target_class_name, method_name=target.get_name(), descriptor=target.get_descriptor(), external=external)
            method_graph.add_edge(src_id, target_id, offset=int(offset), kind="invoke")
            call_rows.append({"caller_class": src_class, "caller_method": caller.get_name(), "caller_descriptor": caller.get_descriptor(), "callee_class": target_class_name, "callee_method": target.get_name(), "callee_descriptor": target.get_descriptor(), "offset": int(offset), "callee_external": external})
            if src_class != target_class_name:
                if target_class_name not in class_graph:
                    class_graph.add_node(target_class_name, label=target_class_name[1:-1].replace("/", ".") if target_class_name.startswith("L") else target_class_name, external=external)
                if class_graph.has_edge(src_class, target_class_name):
                    class_graph[src_class][target_class_name]["call_sites"] += 1
                else:
                    class_graph.add_edge(src_class, target_class_name, call_sites=1, relation="method-call")
        for target_class, offset in ma.get_xref_new_instance():
            tname = target_class.name
            inst_rows.append({"source_class": src_class, "source_method": caller.get_name(), "source_descriptor": caller.get_descriptor(), "target_class": tname, "offset": int(offset)})
            if src_class != tname:
                if tname not in class_graph:
                    class_graph.add_node(tname, label=tname[1:-1].replace("/", ".") if tname.startswith("L") else tname, external=target_class.is_external())
                if class_graph.has_edge(src_class, tname):
                    class_graph[src_class][tname]["instantiations"] = class_graph[src_class][tname].get("instantiations", 0) + 1
                else:
                    class_graph.add_edge(src_class, tname, call_sites=0, instantiations=1, relation="class-reference")
        for target_class, offset in ma.get_xref_const_class():
            tname = target_class.name
            const_rows.append({"source_class": src_class, "source_method": caller.get_name(), "source_descriptor": caller.get_descriptor(), "target_class": tname, "offset": int(offset)})
            if src_class != tname:
                if tname not in class_graph:
                    class_graph.add_node(tname, label=tname[1:-1].replace("/", ".") if tname.startswith("L") else tname, external=target_class.is_external())
                if class_graph.has_edge(src_class, tname):
                    class_graph[src_class][tname]["class_constants"] = class_graph[src_class][tname].get("class_constants", 0) + 1
                else:
                    class_graph.add_edge(src_class, tname, call_sites=0, class_constants=1, relation="class-reference")

    # Aggregate class edges to package edges without collapsing the class-level graph.
    for node, attrs in class_graph.nodes(data=True):
        package_graph.add_node(package_of(node), label=package_of(node) or "(default package)", external=False)
    for src, dst, attrs in class_graph.edges(data=True):
        sp, dp = package_of(src), package_of(dst)
        if sp and dp and sp != dp:
            if package_graph.has_edge(sp, dp):
                package_graph[sp][dp]["class_edges"] += 1
                package_graph[sp][dp]["call_sites"] += int(attrs.get("call_sites", 0))
            else:
                package_graph.add_edge(sp, dp, class_edges=1, call_sites=int(attrs.get("call_sites", 0)))

    # Field access xrefs provide relationships between methods/classes and shared state.
    field_rows: list[dict] = []
    field_graph = nx.MultiDiGraph()
    for fa in dx.get_fields():
        ef = fa.get_field()
        for ca, ma, off in fa.get_xref_read(with_offset=True):
            m = ma.get_method()
            field_rows.append({"field_class": ef.get_class_name(), "field_name": ef.get_name(), "field_descriptor": ef.get_descriptor(), "access": "READ", "accessing_class": m.get_class_name(), "accessing_method": m.get_name(), "method_descriptor": m.get_descriptor(), "offset": int(off)})
            method_node = "M:" + safe_id(method_signature(m))
            field_node = "F:" + safe_id(f"{ef.get_class_name()}->{ef.get_name()}:{ef.get_descriptor()}")
            field_graph.add_node(method_node, label=method_signature(m), node_type="method")
            field_graph.add_node(field_node, label=f"{ef.get_class_name()}->{ef.get_name()}:{ef.get_descriptor()}", node_type="field")
            field_graph.add_edge(method_node, field_node, access="READ", offset=int(off))
        for ca, ma, off in fa.get_xref_write(with_offset=True):
            m = ma.get_method()
            field_rows.append({"field_class": ef.get_class_name(), "field_name": ef.get_name(), "field_descriptor": ef.get_descriptor(), "access": "WRITE", "accessing_class": m.get_class_name(), "accessing_method": m.get_name(), "method_descriptor": m.get_descriptor(), "offset": int(off)})
            method_node = "M:" + safe_id(method_signature(m))
            field_node = "F:" + safe_id(f"{ef.get_class_name()}->{ef.get_name()}:{ef.get_descriptor()}")
            field_graph.add_node(method_node, label=method_signature(m), node_type="method")
            field_graph.add_node(field_node, label=f"{ef.get_class_name()}->{ef.get_name()}:{ef.get_descriptor()}", node_type="field")
            field_graph.add_edge(method_node, field_node, access="WRITE", offset=int(off))

    rel = out / "relationships"
    rel.mkdir(parents=True, exist_ok=True)
    write_csv(rel / "method-call-sites.csv", call_rows)
    write_csv(rel / "class-instantiations.csv", inst_rows)
    write_csv(rel / "class-constant-references.csv", const_rows)
    write_csv(rel / "field-access-sites.csv", field_rows)
    export_graph(class_graph, rel / "class-dependencies", "CampX class dependencies (method calls, instantiation and class references)", render_svg=True)
    export_graph(method_graph, rel / "method-call-graph", "CampX method call graph (parallel edges preserve call sites)", render_svg=False)
    export_graph(package_graph, rel / "package-dependencies", "CampX package dependencies", render_svg=True)
    export_graph(field_graph, rel / "field-access-graph", "CampX method-to-field read/write relationships", render_svg=False)
    internal_graph = nx.MultiDiGraph()
    for n, a in method_graph.nodes(data=True):
        if not a.get("external", False):
            internal_graph.add_node(n, **a)
    for u, v, k, a in method_graph.edges(keys=True, data=True):
        if u in internal_graph and v in internal_graph:
            internal_graph.add_edge(u, v, key=k, **a)
    export_graph(internal_graph, rel / "internal-method-call-graph", "CampX internal-only method call graph", render_svg=False)
    meta = {
        "stage": "02-relationships",
        "class_nodes": class_graph.number_of_nodes(), "class_edges": class_graph.number_of_edges(),
        "method_nodes_including_external": method_graph.number_of_nodes(), "method_call_sites": method_graph.number_of_edges(),
        "internal_method_nodes": internal_graph.number_of_nodes(), "internal_method_edges": internal_graph.number_of_edges(),
        "package_nodes": package_graph.number_of_nodes(), "package_edges": package_graph.number_of_edges(),
        "instantiation_sites": len(inst_rows), "class_constant_sites": len(const_rows), "field_access_sites": len(field_rows),
        "field_access_graph_nodes": field_graph.number_of_nodes(), "field_access_graph_edges": field_graph.number_of_edges(),
        "elapsed_seconds": round(time.time() - started, 2),
        "note": "XREF graphs are static references. Reflection, dynamic dispatch and runtime-generated edges may not be fully resolved.",
    }
    (rel / "summary.json").write_text(json.dumps(meta, indent=2), encoding="utf-8")
    (out / "STAGE-02-COMPLETE.txt").write_text(json.dumps(meta, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(meta, indent=2), flush=True)


def stage_cfg(dx: Analysis, out: Path, render_limit: int) -> None:
    started = time.time()
    cfg_root = out / "control-flow" / "dot"
    svg_root = out / "control-flow" / "svg"
    cfg_root.mkdir(parents=True, exist_ok=True)
    svg_root.mkdir(parents=True, exist_ok=True)
    index_rows: list[dict] = []
    render_candidates: list[tuple[int, str, Path]] = []
    block_total = 0
    edge_total = 0
    method_total = 0
    methods_with_cfg = 0
    errors: list[dict] = []
    for method_index, ma in enumerate(dx.get_internal_methods(), 1):
        if method_index % 500 == 0:
            print(f"[STAGE 03] Processed {method_index} internal methods", flush=True)
        method = ma.get_method()
        if method.get_code() is None:
            continue
        method_total += 1
        sig = method_signature(method)
        key = safe_id(sig)
        try:
            blocks = list(ma.get_basic_blocks())
            if not blocks:
                continue
            methods_with_cfg += 1
            block_total += len(blocks)
            dot_path = cfg_root / f"{key}.dot"
            lines = ["digraph CFG {", f'  graph [label="{desc_to_dot(sig)}", labelloc=t, rankdir=TB, splines=true];',
                     '  node [shape=box, style="rounded,filled", fillcolor="#eef3f8", color="#526579", fontname="Arial", fontsize=9];',
                     '  edge [color="#8091a5", arrowsize=0.65, fontname="Arial", fontsize=8];',
                     '  ENTRY [shape=Mdiamond, label="ENTRY", fillcolor="#d8f0df"];',
                     '  EXIT [shape=Msquare, label="EXIT", fillcolor="#f4e2e2"];']
            first = blocks[0]
            lines.append(f'  ENTRY -> "B{first.get_start():x}";')
            local_edges = 0
            for bb in blocks:
                bid = f"B{bb.get_start():x}"
                ops = [ins.get_name() for ins in bb.get_instructions()]
                last_op = ops[-1] if ops else "empty"
                label = f"BB 0x{bb.get_start():x}–0x{bb.get_end():x}\\n{len(ops)} instructions\\n" + ", ".join(ops[:7])
                if len(ops) > 7:
                    label += ", …"
                lines.append(f'  "{bid}" [label="{desc_to_dot(label)}"];')
                successors = list(bb.get_next())
                if not successors:
                    lines.append(f'  "{bid}" -> EXIT [label="{desc_to_dot(last_op)}"];')
                    local_edges += 1
                for edge in successors:
                    if isinstance(edge, tuple) and len(edge) >= 3:
                        from_off, to_off, target = edge[0], edge[1], edge[2]
                    else:
                        target = edge
                        from_off, to_off = bb.get_end(), target.get_start()
                    if target is None:
                        continue
                    tid = f"B{target.get_start():x}"
                    edge_label = f"{last_op} @0x{int(from_off):x}→0x{int(to_off):x}"
                    lines.append(f'  "{bid}" -> "{tid}" [label="{desc_to_dot(edge_label)}"];')
                    local_edges += 1
            lines.append("}")
            dot_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
            edge_total += local_edges
            index_rows.append({"class": method.get_class_name(), "method": method.get_name(), "descriptor": method.get_descriptor(), "signature": sig, "basic_blocks": len(blocks), "cfg_edges": local_edges, "dot_file": str(dot_path.relative_to(out))})
            if len(blocks) > 1:
                render_candidates.append((len(blocks), sig, dot_path))
        except Exception as exc:
            errors.append({"signature": sig, "error": repr(exc)})
    # Render only the largest/most informative CFGs as SVG; every method CFG remains available as DOT.
    import subprocess
    selected = sorted(render_candidates, key=lambda item: (item[0], item[1]), reverse=True)[:max(0, render_limit)]
    rendered = 0
    for _, sig, dot_path in selected:
        svg_path = svg_root / (dot_path.stem + ".svg")
        try:
            subprocess.run(["dot", "-Tsvg", str(dot_path), "-o", str(svg_path)], check=True, timeout=45,
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            rendered += 1
        except Exception as exc:
            errors.append({"signature": sig, "error": "SVG_RENDER: " + repr(exc)})
    cf = out / "control-flow"
    write_csv(cf / "index.csv", index_rows)
    write_csv(cf / "errors.csv", errors)
    meta = {
        "stage": "03-control-flow",
        "concrete_methods_with_code": method_total,
        "methods_with_basic_block_graph": methods_with_cfg,
        "basic_blocks": block_total,
        "cfg_edges_including_exit_edges": edge_total,
        "dot_graphs_written": len(index_rows),
        "svg_graphs_rendered": rendered,
        "svg_render_limit": render_limit,
        "errors": len(errors),
        "elapsed_seconds": round(time.time() - started, 2),
        "note": "Every generated method CFG is preserved as DOT. A bounded subset of the most complex CFGs is rendered to SVG for convenient browsing.",
    }
    (cf / "summary.json").write_text(json.dumps(meta, indent=2), encoding="utf-8")
    (out / "STAGE-03-COMPLETE.txt").write_text(json.dumps(meta, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(meta, indent=2), flush=True)


def upload_checkpoint(out: Path, stage_name: str, scope: str, run_id: str, repo: str, tag: str) -> None:
    """Package and immediately persist one completed stage as a GitHub Release asset."""
    artifacts = Path("persistent-checkpoints")
    artifacts.mkdir(exist_ok=True)
    archive = artifacts / f"phase1-{scope}-{run_id}-{stage_name}.tar.zst"
    members = []
    if stage_name == "stage01-inventory":
        members = ["inventory", "STAGE-01-COMPLETE.txt"]
    elif stage_name == "stage02-relationships":
        members = ["relationships", "STAGE-02-COMPLETE.txt"]
    elif stage_name == "stage03-control-flow":
        members = ["control-flow", "STAGE-03-COMPLETE.txt"]
    else:
        raise ValueError(f"Unknown checkpoint stage: {stage_name}")
    subprocess.run(["tar", "--zstd", "-cf", str(archive), "-C", str(out), *members], check=True)
    checksum = artifacts / (archive.name + ".sha256")
    digest = sha256(archive)
    checksum.write_text(f"{digest}  {archive.name}\n", encoding="utf-8")
    print(f"[PERSIST] Uploading {archive.name} ({archive.stat().st_size:,} bytes)", flush=True)
    subprocess.run(["gh", "release", "upload", tag, str(archive), str(checksum),
                    "--repo", repo, "--clobber"], check=True)
    print(f"[PERSIST] Saved checkpoint {stage_name}: sha256={digest}", flush=True)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--dex", action="append", required=True, help="DEX file path; repeat for multiple DEX files")
    ap.add_argument("--out", required=True)
    ap.add_argument("--render-limit", type=int, default=75)
    ap.add_argument("--scope", default="primary")
    ap.add_argument("--repo", default=os.environ.get("GITHUB_REPOSITORY", "prem-k-007/campx-recon"))
    ap.add_argument("--release-tag", default="phase1-structural-inspection")
    ap.add_argument("--run-id", default=os.environ.get("GITHUB_RUN_ID", "manual"))
    args = ap.parse_args()
    dex_files = [Path(x) for x in args.dex]
    for path in dex_files:
        if not path.is_file():
            raise SystemExit(f"DEX file does not exist: {path}")
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)

    print(f"Androguard {getattr(androguard, '__version__', 'unknown')} | DEX count={len(dex_files)}", flush=True)
    print("Selected DEX files:", flush=True)
    for path in dex_files:
        print(f"  {path} sha256={sha256(path)} bytes={path.stat().st_size}", flush=True)

    # Parse the selected DEX set only once. Inventory, XREF graphs and CFGs all
    # reuse this in-memory Analysis object. Cross-references are created exactly
    # once, after the class/method inventory has been checkpointed.
    dx, vms = load_analysis(dex_files, with_xrefs=False)
    started = time.time()
    stage_inventory(dx, dex_files, vms, out)
    upload_checkpoint(out, "stage01-inventory", args.scope, args.run_id, args.repo, args.release_tag)

    print("[STAGE 02] Building cross-DEX class/method/field references", flush=True)
    dx.create_xref()
    stage_relationships(dx, out)
    upload_checkpoint(out, "stage02-relationships", args.scope, args.run_id, args.repo, args.release_tag)

    print("[STAGE 03] Exporting method-level control-flow graphs", flush=True)
    stage_cfg(dx, out, args.render_limit)
    upload_checkpoint(out, "stage03-control-flow", args.scope, args.run_id, args.repo, args.release_tag)

    stage_summaries = []
    for stage_file in (out / "STAGE-01-COMPLETE.txt", out / "STAGE-02-COMPLETE.txt", out / "STAGE-03-COMPLETE.txt"):
        if stage_file.exists():
            stage_summaries.append(json.loads(stage_file.read_text(encoding="utf-8")))
    run_meta = {
        "phase": "Phase 1 — Structural Inspection & Graph Reconstruction",
        "scope": args.scope,
        "dex_files": [{"path": str(p), "sha256": sha256(p), "bytes": p.stat().st_size} for p in dex_files],
        "androguard_version": getattr(androguard, "__version__", "unknown"),
        "completed_stages": ["01-inventory", "02-relationships", "03-control-flow"],
        "stage_summaries": stage_summaries,
        "elapsed_seconds": round(time.time() - started, 2),
        "structural_only": True,
        "no_java_decompilation": True,
    }
    (out / "phase1-run-manifest.json").write_text(json.dumps(run_meta, indent=2), encoding="utf-8")
    (out / "README.md").write_text(
        "# CampX Phase 1 — Structural Inspection & Graph Reconstruction\n\n"
        "This checkpoint contains DEX-native structural analysis only. No Java source reconstruction, business-logic interpretation, timetable/API investigation or app patching is performed.\n\n"
        "See `inventory/`, `relationships/` and `control-flow/`. GraphML/GEXF can be opened in Gephi; DOT files can be rendered with Graphviz. `control-flow/index.csv` indexes every method CFG DOT file.\n\n"
        "Static call/reference graphs do not resolve every reflection, dynamic-dispatch or runtime-generated edge.\n",
        encoding="utf-8")
    artifacts = Path("persistent-checkpoints")
    artifacts.mkdir(exist_ok=True)
    full = artifacts / f"phase1-{args.scope}-{args.run_id}-complete.tar.zst"
    subprocess.run(["tar", "--zstd", "-cf", str(full), "-C", str(out), "."], check=True)
    full_digest = sha256(full)
    full_sum = artifacts / (full.name + ".sha256")
    full_sum.write_text(f"{full_digest}  {full.name}\n", encoding="utf-8")
    subprocess.run(["gh", "release", "upload", args.release_tag, str(full), str(full_sum),
                    "--repo", args.repo, "--clobber"], check=True)
    print("[PERSIST] Final complete snapshot uploaded:", full.name, full_digest, flush=True)
    print(json.dumps(run_meta, indent=2), flush=True)
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except Exception as exc:
        print(f"FATAL: {type(exc).__name__}: {exc}", file=sys.stderr, flush=True)
        raise
