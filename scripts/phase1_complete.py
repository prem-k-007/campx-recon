#!/usr/bin/env python3
"""Complete one-run CampX Phase 1 analysis across all seven original DEX files."""
from __future__ import annotations
import argparse, csv, heapq, json, os, platform, subprocess, sys, time
from collections import defaultdict, deque
from pathlib import Path
from typing import Any
import networkx as nx
import androguard
from androguard.core.apk import APK
from androguard.core.dex import determineException
from phase1_androguard import (
    load_analysis, stage_inventory, stage_relationships, method_signature,
    safe_id, sha256, write_csv, upload_checkpoint, desc_to_dot, graph_to_dot,
)

CALLBACKS = {
 "application": {"attachBaseContext","onCreate","onTerminate","onLowMemory","onTrimMemory","onConfigurationChanged"},
 "activity": {"onCreate","onStart","onResume","onPause","onStop","onDestroy","onRestart","onNewIntent","onActivityResult","onRequestPermissionsResult","onSaveInstanceState","onRestoreInstanceState","onCreateOptionsMenu","onPrepareOptionsMenu","onOptionsItemSelected","onBackPressed","onUserInteraction","onWindowFocusChanged"},
 "service": {"onCreate","onStart","onStartCommand","onBind","onUnbind","onRebind","onDestroy","onTaskRemoved"},
 "receiver": {"onReceive"},
 "provider": {"onCreate","query","getType","insert","delete","update","openFile","openAssetFile","call"},
}
DYNAMIC = {
 "reflection": ("Ljava/lang/Class;->forName","Ljava/lang/reflect/Method;->invoke","Ljava/lang/reflect/Constructor;->newInstance","Ljava/lang/reflect/Field;->get","Ljava/lang/reflect/Field;->set","Ljava/lang/reflect/Proxy;->newProxyInstance"),
 "dynamic-loading": ("Ljava/lang/ClassLoader;->loadClass","Ldalvik/system/DexClassLoader;","Ldalvik/system/PathClassLoader;","Ldalvik/system/InMemoryDexClassLoader;"),
 "method-handle": ("Ljava/lang/invoke/MethodHandle;","Ljava/lang/invoke/MethodHandles;","invoke-polymorphic","invoke-custom"),
 "jni/native-loading": ("Ljava/lang/System;->loadLibrary","Ljava/lang/System;->load","Ljava/lang/Runtime;->loadLibrary","Ljava/lang/Runtime;->load"),
}

def desc(package: str, name: str) -> str:
    name = (name or "").strip()
    if not name: return ""
    if name.startswith("L") and name.endswith(";"): return name
    if name.startswith("."): name = package + name
    elif "." not in name: name = package + "." + name if package else name
    return "L" + name.replace(".", "/") + ";"

def ins_output(ins: Any, off: int) -> str:
    try: return str(ins.get_output(off))
    except Exception:
        try: return str(ins.get_output())
        except Exception: return ""

def inner_class_candidates(vms: list[Any], out: Path) -> dict:
    """Extract DEX nesting annotations; use '$' names only as a marked fallback."""
    inventory_dir = out / "inventory"
    inventory_dir.mkdir(parents=True, exist_ok=True)
    defined = {
        vm_class.get_name()
        for vm in vms
        for vm_class in vm.get_classes()
    }
    annotation_types = {
        "Ldalvik/annotation/EnclosingClass;",
        "Ldalvik/annotation/EnclosingMethod;",
        "Ldalvik/annotation/InnerClass;",
        "Ldalvik/annotation/MemberClasses;",
    }
    evidence_rows: list[dict] = []
    parse_errors: list[dict] = []
    relationships: dict[str, list[tuple[str, str, str]]] = defaultdict(list)
    inner_metadata: dict[str, dict[str, str]] = {}
    annotation_count = 0
    relevant_annotation_count = 0
    member_class_links = 0

    def encoded_value(value: Any) -> Any:
        """Convert Androguard EncodedValue objects to JSON-safe structures."""
        try:
            raw = value.get_value()
        except Exception:
            raw = value
        if hasattr(raw, "get_values"):
            return [encoded_value(item) for item in raw.get_values()]
        if hasattr(raw, "get_class_name") and hasattr(raw, "get_name"):
            return {
                "class_descriptor": str(raw.get_class_name()),
                "method_name": str(raw.get_name()),
                "method_descriptor": str(raw.get_descriptor()),
            }
        if isinstance(raw, (str, int, float, bool)) or raw is None:
            return raw
        return str(raw)

    for vm in vms:
        cm = vm.get_class_manager()
        for vm_class in vm.get_classes():
            class_name = vm_class.get_name()
            try:
                annotations = vm_class._get_annotation_type_ids()
            except Exception as exc:
                parse_errors.append({"class_descriptor": class_name, "error": "ANNOTATION_ENUMERATION: " + repr(exc)})
                continue
            for annotation in annotations:
                annotation_count += 1
                try:
                    annotation_name = cm.get_type(annotation.get_type_idx())
                    if annotation_name not in annotation_types:
                        continue
                    relevant_annotation_count += 1
                    values: dict[str, Any] = {}
                    for element in annotation.get_elements():
                        element_name = cm.get_string(element.get_name_idx())
                        values[str(element_name)] = encoded_value(element.get_value())
                    evidence_rows.append({
                        "class_descriptor": class_name,
                        "annotation_descriptor": annotation_name,
                        "elements_json": json.dumps(values, sort_keys=True),
                    })

                    if annotation_name == "Ldalvik/annotation/EnclosingClass;":
                        parent = values.get("value")
                        if isinstance(parent, str) and parent.startswith("L"):
                            relationships[class_name].append((parent, "EnclosingClass", "explicit DEX annotation"))
                    elif annotation_name == "Ldalvik/annotation/EnclosingMethod;":
                        parent_data = values.get("value")
                        if isinstance(parent_data, dict):
                            parent = parent_data.get("class_descriptor", "")
                            if parent:
                                relationships[class_name].append((parent, "EnclosingMethod", "explicit DEX annotation"))
                    elif annotation_name == "Ldalvik/annotation/InnerClass;":
                        inner_metadata[class_name] = {
                            "simple_name": str(values.get("name", "")),
                            "access_flags": str(values.get("accessFlags", "")),
                        }
                    elif annotation_name == "Ldalvik/annotation/MemberClasses;":
                        children = values.get("value", [])
                        if isinstance(children, list):
                            for child in children:
                                if isinstance(child, str) and child.startswith("L"):
                                    relationships[child].append((class_name, "MemberClasses", "explicit DEX annotation"))
                                    member_class_links += 1
                except Exception as exc:
                    parse_errors.append({
                        "class_descriptor": class_name,
                        "error": "ANNOTATION_DECODE:" + repr(exc),
                    })

    # Fallback to binary '$' class-name patterns only when no explicit
    # parent relationship was recovered for that class.
    rows: list[dict] = []
    graph = nx.MultiDiGraph()
    explicit_relationship_count = 0
    heuristic_only_count = 0
    classes_to_report = set(relationships) | set(inner_metadata)
    classes_to_report.update(
        name for name in defined
        if name.startswith("L") and name.endswith(";") and "$" in name
    )

    for child in sorted(classes_to_report):
        found = relationships.get(child, [])
        if found:
            for parent, relation, basis in found:
                explicit_relationship_count += 1
                rows.append({
                    "child_class_descriptor": child,
                    "candidate_enclosing_class_descriptor": parent,
                    "candidate_parent_found_in_dex": parent in defined,
                    "relationship_evidence": relation,
                    "evidence_basis": basis,
                    "inner_simple_name": inner_metadata.get(child, {}).get("simple_name", ""),
                    "inner_access_flags": inner_metadata.get(child, {}).get("access_flags", ""),
                })
                graph.add_node(parent, label=parent, relation_role="enclosing-class")
                graph.add_node(child, label=child, relation_role="nested-class")
                graph.add_edge(parent, child, relation=relation, evidence=basis)
        elif child.startswith("L") and child.endswith(";") and "$" in child:
            body = child[1:-1]
            parts = body.split("$")
            parent = ""
            for split_at in range(len(parts) - 1, 0, -1):
                candidate = "L" + "$".join(parts[:split_at]) + ";"
                if candidate in defined:
                    parent = candidate
                    break
            heuristic_only_count += 1
            rows.append({
                "child_class_descriptor": child,
                "candidate_enclosing_class_descriptor": parent,
                "candidate_parent_found_in_dex": bool(parent),
                "relationship_evidence": "name-pattern fallback only",
                "evidence_basis": "binary '$' class-name heuristic; no explicit nesting relationship annotation",
                "inner_simple_name": inner_metadata.get(child, {}).get("simple_name", ""),
                "inner_access_flags": inner_metadata.get(child, {}).get("access_flags", ""),
            })
            graph.add_node(child, label=child, relation_role="nested-name-candidate")
            if parent:
                graph.add_node(parent, label=parent, relation_role="candidate-enclosing-class")
                graph.add_edge(parent, child, relation="name-pattern fallback", evidence="heuristic only")

    fields = [
        "child_class_descriptor", "candidate_enclosing_class_descriptor",
        "candidate_parent_found_in_dex", "relationship_evidence", "evidence_basis",
        "inner_simple_name", "inner_access_flags",
    ]
    write_csv(inventory_dir / "inner-class-candidates.csv", rows, fields)
    write_csv(inventory_dir / "inner-class-annotation-evidence.csv", evidence_rows, [
        "class_descriptor", "annotation_descriptor", "elements_json",
    ])
    write_csv(inventory_dir / "inner-class-annotation-errors.csv", parse_errors, [
        "class_descriptor", "error",
    ])
    nx.write_graphml(graph, str(inventory_dir / "inner-class-candidates.graphml"))
    nx.write_gexf(graph, str(inventory_dir / "inner-class-candidates.gexf"))
    graph_to_dot(
        graph, inventory_dir / "inner-class-candidates",
        "CampX nested-class relationships (explicit DEX annotations; heuristic fallback marked)",
    )
    meta = {
        "class_definitions_scanned": len(defined),
        "class_annotations_scanned": annotation_count,
        "relevant_nesting_annotations": relevant_annotation_count,
        "explicit_enclosing_relationships": explicit_relationship_count,
        "member_classes_child_links": member_class_links,
        "inner_class_annotation_records": len(inner_metadata),
        "heuristic_name_pattern_only_candidates": heuristic_only_count,
        "annotation_parse_errors": len(parse_errors),
        "relationship_evidence_priority": "EnclosingClass/EnclosingMethod/MemberClasses DEX annotations first; '$' class-name heuristic only when explicit parent metadata is absent",
    }
    (inventory_dir / "inner-class-candidates-summary.json").write_text(
        json.dumps(meta, indent=2), encoding="utf-8"
    )
    return meta

def manifest_seeds(apk_path: Path, dx: Any, out: Path) -> tuple[list[dict], dict]:
    apk = APK(str(apk_path))
    package = apk.get_package() or ""
    mains = {desc(package, x) for x in (apk.get_main_activities() or [])}
    aliases = apk.get_activity_aliases()
    launcher_activity_classes = set(mains)
    for alias in aliases:
        alias_descriptor = desc(package, alias.get("name", ""))
        target_descriptor = desc(package, alias.get("targetActivity", ""))
        if alias_descriptor in mains and target_descriptor:
            launcher_activity_classes.add(target_descriptor)

    comps: list[dict] = []
    def add(kind: str, names: list[str]) -> None:
        for raw in names:
            d = desc(package, raw)
            is_launcher = kind == "activity" and d in launcher_activity_classes
            if d: comps.append({"component_type":kind,"manifest_name":raw,"class_descriptor":d,"is_launcher_activity":is_launcher,"alias_target":""})
    add("activity", apk.get_activities())
    add("service", apk.get_services())
    add("receiver", apk.get_receivers())
    add("provider", apk.get_providers())
    for a in aliases:
        target = a.get("targetActivity", "") or a.get("name", "")
        alias_name = a.get("name", "")
        target_descriptor = desc(package, target)
        alias_descriptor = desc(package, alias_name)
        if target_descriptor:
            comps.append({
                "component_type": "activity-alias",
                "manifest_name": alias_name,
                "class_descriptor": target_descriptor,
                "is_launcher_activity": alias_descriptor in mains or target_descriptor in launcher_activity_classes,
                "alias_target": target,
            })
    try: app_names = list(apk.get_all_attribute_value("application", "name"))
    except Exception: app_names = []
    add("application", app_names)

    classes = {ca.name: ca for ca in dx.get_internal_classes()}
    methods_by_class: dict[str,list[Any]] = defaultdict(list)
    all_methods = list(dx.get_internal_methods())
    for ma in all_methods:
        m = ma.get_method()
        methods_by_class[m.get_class_name()].append(m)

    seeds, component_rows, seen = [], [], set()
    for comp in comps:
        kind = "activity" if comp["component_type"] == "activity-alias" else comp["component_type"]
        allowed = CALLBACKS.get(kind, set())
        current, visited, found = comp["class_descriptor"], set(), []
        class_found, depth = current in classes, 0
        while current and current not in visited and current in classes and depth < 64:
            visited.add(current)
            for m in methods_by_class.get(current, []):
                if m.get_name() in allowed:
                    sig = method_signature(m)
                    found.append(sig)
                    if sig not in seen:
                        seeds.append({"entrypoint_type":"manifest-"+kind+"-callback-candidate","component_class":comp["class_descriptor"],"declaring_class":current,"method_signature":sig,"is_launcher_activity":comp["is_launcher_activity"]})
                        seen.add(sig)
            parent = str(classes[current].extends or "")
            if not parent or parent == "Ljava/lang/Object;": break
            current, depth = parent, depth + 1
        component_rows.append({**comp,"class_found_in_dex":class_found,"app_defined_superclasses_walked":depth+1 if class_found else 0,"callback_methods_found":len(found),"callback_methods":";".join(found)})

    for ma in all_methods:
        m = ma.get_method()
        if m.get_name() == "main" and {"public","static"}.issubset(set(m.get_access_flags_string().split())):
            sig = method_signature(m)
            if sig not in seen:
                seeds.append({"entrypoint_type":"public-static-main-candidate","component_class":m.get_class_name(),"declaring_class":m.get_class_name(),"method_signature":sig,"is_launcher_activity":False})
                seen.add(sig)

    d = out / "entrypoints"; d.mkdir(parents=True, exist_ok=True)
    write_csv(d/"manifest-components.csv", component_rows, ["component_type","manifest_name","class_descriptor","is_launcher_activity","alias_target","class_found_in_dex","app_defined_superclasses_walked","callback_methods_found","callback_methods"])
    write_csv(d/"entrypoint-methods.csv", seeds, ["entrypoint_type","component_class","declaring_class","method_signature","is_launcher_activity"])
    meta = {"package":package,"activities":len(apk.get_activities()),"services":len(apk.get_services()),"receivers":len(apk.get_receivers()),"providers":len(apk.get_providers()),"activity_aliases":len(aliases),"application_classes":len(app_names),"launcher_activities":len(mains),"manifest_components":len(component_rows),"components_found_in_dex":sum(bool(x["class_found_in_dex"]) for x in component_rows),"manifest_callback_candidates":len(seeds),"callback_match_rule":"candidate match by known lifecycle method name; signatures/access semantics are not fully validated"}
    (d/"summary.json").write_text(json.dumps(meta,indent=2),encoding="utf-8")
    return seeds, meta

def reference_and_reachability(dx: Any, seeds: list[dict], out: Path) -> dict:
    """Build typed call references and static reachability with bounded row memory."""
    d = out / "analysis-depth"
    d.mkdir(parents=True, exist_ok=True)

    graph = nx.MultiDiGraph()
    field_xrefs: dict[tuple[str, int], str] = {}
    for fa in dx.get_fields():
        for _, ma, off in fa.get_xref_read(with_offset=True):
            field_xrefs[(method_signature(ma.get_method()), int(off))] = "READ"
        for _, ma, off in fa.get_xref_write(with_offset=True):
            field_xrefs[(method_signature(ma.get_method()), int(off))] = "WRITE"

    invoke_path = d / "typed-invocation-sites.csv"
    missing_invoke_path = d / "invocation-sites-without-xref.csv"
    missing_field_path = d / "field-access-sites-without-xref.csv"
    dynamic_path = d / "dynamic-dispatch-indicators.csv"
    invoke_fields = ["caller_signature", "offset", "invoke_opcode", "instruction", "xref_target_count", "xref_targets", "xref_status"]
    missing_invoke_fields = ["caller", "offset", "opcode", "instruction"]
    missing_field_fields = ["method", "offset", "opcode", "expected_access", "xref_access"]
    dynamic_fields = ["caller", "offset", "category", "opcode", "evidence"]

    raw_inv = matched_inv = custom_inv = poly_inv = 0
    raw_field = matched_field = 0
    missing_inv_count = missing_field_count = dynamic_count = 0

    # Write the potentially million-row instruction exports as they are found;
    # retaining a Python dict per instruction alongside the graph is wasteful.
    with invoke_path.open("w", newline="", encoding="utf-8") as invoke_f, \
         missing_invoke_path.open("w", newline="", encoding="utf-8") as missing_invoke_f, \
         missing_field_path.open("w", newline="", encoding="utf-8") as missing_field_f, \
         dynamic_path.open("w", newline="", encoding="utf-8") as dynamic_f:
        invoke_writer = csv.DictWriter(invoke_f, fieldnames=invoke_fields)
        missing_invoke_writer = csv.DictWriter(missing_invoke_f, fieldnames=missing_invoke_fields)
        missing_field_writer = csv.DictWriter(missing_field_f, fieldnames=missing_field_fields)
        dynamic_writer = csv.DictWriter(dynamic_f, fieldnames=dynamic_fields)
        for writer in (invoke_writer, missing_invoke_writer, missing_field_writer, dynamic_writer):
            writer.writeheader()

        for n, ma in enumerate(dx.get_internal_methods(), 1):
            if n % 5000 == 0:
                print(f"[Phase 1] Reference scan {n} methods", flush=True)
            m = ma.get_method()
            caller = method_signature(m)
            graph.add_node(caller, label=caller, external=False, class_name=m.get_class_name())
            at_offset: dict[int, list[tuple[str, bool]]] = defaultdict(list)
            for _, target_ma, off in ma.get_xref_to():
                tm = target_ma.get_method()
                target = method_signature(tm)
                ext = bool(target_ma.is_external())
                at_offset[int(off)].append((target, ext))
                graph.add_node(target, label=target, external=ext, class_name=tm.get_class_name())
                graph.add_edge(caller, target, offset=int(off), kind="invoke")

            for off, ins in m.get_instructions_idx():
                op = ins.get_name()
                instruction = ins_output(ins, off)
                if op.startswith("invoke-"):
                    raw_inv += 1
                    targets = at_offset.get(int(off), [])
                    if targets:
                        matched_inv += 1
                    elif op == "invoke-custom":
                        custom_inv += 1
                    else:
                        missing_inv_count += 1
                        missing_invoke_writer.writerow({
                            "caller": caller, "offset": int(off),
                            "opcode": op, "instruction": instruction,
                        })
                    if op == "invoke-polymorphic":
                        poly_inv += 1
                    invoke_writer.writerow({
                        "caller_signature": caller,
                        "offset": int(off),
                        "invoke_opcode": op,
                        "instruction": instruction,
                        "xref_target_count": len(targets),
                        "xref_targets": ";".join(x[0] for x in targets),
                        "xref_status": "MATCHED" if targets else (
                            "CUSTOM_CALLSITE" if op == "invoke-custom" else "NO_XREF_AT_OFFSET"
                        ),
                    })
                    for category, tokens in DYNAMIC.items():
                        if any(token in instruction or token in op for token in tokens):
                            dynamic_count += 1
                            dynamic_writer.writerow({
                                "caller": caller, "offset": int(off),
                                "category": category, "opcode": op,
                                "evidence": instruction,
                            })

                if op.startswith(("iget", "sget", "iput", "sput")):
                    raw_field += 1
                    expected = "READ" if op.startswith(("iget", "sget")) else "WRITE"
                    observed = field_xrefs.get((caller, int(off)))
                    if observed == expected:
                        matched_field += 1
                    else:
                        missing_field_count += 1
                        missing_field_writer.writerow({
                            "method": caller, "offset": int(off), "opcode": op,
                            "expected_access": expected,
                            "xref_access": observed or "NO_XREF",
                        })

                if op.startswith("const-string"):
                    lowered = instruction.lower()
                    if any(token in lowered for token in (
                        "java.lang.reflect", "method.invoke", "class.forname",
                        "dexclassloader", "pathclassloader", "methodhandle",
                    )):
                        dynamic_count += 1
                        dynamic_writer.writerow({
                            "caller": caller, "offset": int(off),
                            "category": "dynamic-related-string",
                            "opcode": op, "evidence": instruction,
                        })

    seed_signatures = [row["method_signature"] for row in seeds]
    resolved_seeds = [sig for sig in seed_signatures if sig in graph]
    reachable = set(resolved_seeds)
    queue = deque(resolved_seeds)
    while queue:
        source = queue.popleft()
        for target in graph.successors(source):
            if target not in reachable:
                reachable.add(target)
                queue.append(target)

    internal_methods = {method_signature(ma.get_method()) for ma in dx.get_internal_methods()}
    resolved_seed_set = set(resolved_seeds)
    reachability_path = d / "method-reachability.csv"
    with reachability_path.open("w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=[
            "method_signature", "reachable_from_static_entrypoint",
            "is_entrypoint_seed", "in_degree_xrefs", "out_degree_xrefs",
        ])
        writer.writeheader()
        for signature in sorted(internal_methods):
            writer.writerow({
                "method_signature": signature,
                "reachable_from_static_entrypoint": signature in reachable,
                "is_entrypoint_seed": signature in resolved_seed_set,
                "in_degree_xrefs": graph.in_degree(signature) if signature in graph else 0,
                "out_degree_xrefs": graph.out_degree(signature) if signature in graph else 0,
            })

    # A graph view exports reachable methods without duplicating the full graph
    # in memory; NetworkX writers accept this read-only view.
    reachable_view = nx.subgraph_view(graph, filter_node=reachable.__contains__)
    nx.write_graphml(reachable_view, str(d / "reachable-method-call-graph.graphml"))
    nx.write_gexf(reachable_view, str(d / "reachable-method-call-graph.gexf"))

    # Write weakly connected components one component at a time, rather than
    # creating a second dictionary that maps every method to its component.
    component_path = d / "call-graph-components.csv"
    weak_component_count = 0
    largest_weak_component = 0
    with component_path.open("w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=[
            "method_signature", "weak_component_id",
            "component_size_including_external", "reachable_from_static_entrypoint",
        ])
        writer.writeheader()
        for component_id, members in enumerate(nx.weakly_connected_components(graph), 1):
            weak_component_count += 1
            component_size = len(members)
            largest_weak_component = max(largest_weak_component, component_size)
            for member in members:
                if member in internal_methods:
                    writer.writerow({
                        "method_signature": member,
                        "weak_component_id": component_id,
                        "component_size_including_external": component_size,
                        "reachable_from_static_entrypoint": member in reachable,
                    })

    isolated_call_nodes = sum(1 for _, degree in graph.degree() if degree == 0)
    strong_component_count = nx.number_strongly_connected_components(graph) if graph.number_of_nodes() else 0

    native_path = d / "native-methods.csv"
    native_count = 0
    with native_path.open("w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=["method_signature", "access_flags"])
        writer.writeheader()
        for ma in dx.get_internal_methods():
            method = ma.get_method()
            flags = method.get_access_flags_string()
            if "native" in flags.split():
                native_count += 1
                writer.writerow({
                    "method_signature": method_signature(method),
                    "access_flags": flags,
                })

    call_graph_nodes = graph.number_of_nodes()
    call_graph_edges = graph.number_of_edges()
    reachable_internal_count = len(reachable.intersection(internal_methods))
    unreachable_internal_count = len(internal_methods - reachable)

    # Release the large call graph before loading the separate class graph.
    del reachable_view
    del graph

    class_graph_path = out / "relationships" / "class-dependencies.graphml"
    class_component_meta = {
        "nodes": 0, "edges": 0, "weakly_connected_components": 0,
        "largest_component_nodes": 0, "isolated_nodes": 0,
    }
    class_component_path = d / "class-dependency-components.csv"
    if class_graph_path.is_file():
        class_graph = nx.read_graphml(class_graph_path)
        components = list(nx.weakly_connected_components(class_graph))
        sizes = sorted((len(component) for component in components), reverse=True)
        with class_component_path.open("w", newline="", encoding="utf-8") as f:
            writer = csv.DictWriter(f, fieldnames=[
                "class_descriptor", "weak_component_id", "component_size",
            ])
            writer.writeheader()
            for component_id, members in enumerate(components, 1):
                for member in members:
                    writer.writerow({
                        "class_descriptor": member,
                        "weak_component_id": component_id,
                        "component_size": len(members),
                    })
        class_component_meta = {
            "nodes": class_graph.number_of_nodes(),
            "edges": class_graph.number_of_edges(),
            "weakly_connected_components": len(components),
            "largest_component_nodes": sizes[0] if sizes else 0,
            "isolated_nodes": sum(1 for _, degree in class_graph.degree() if degree == 0),
        }
        del components
        del class_graph
    else:
        write_csv(class_component_path, [], [
            "class_descriptor", "weak_component_id", "component_size",
        ])

    metrics = {
        "internal_method_nodes": len(internal_methods),
        "call_graph_nodes_including_external": call_graph_nodes,
        "call_graph_edges_including_call_sites": call_graph_edges,
        "entrypoint_seeds": len(seed_signatures),
        "entrypoint_seeds_resolved": len(resolved_seeds),
        "reachable_methods_including_external": len(reachable),
        "reachable_internal_methods": reachable_internal_count,
        "unreachable_internal_methods": unreachable_internal_count,
        "invoke_instruction_sites": raw_inv,
        "invoke_sites_with_xref_at_same_offset": matched_inv,
        "invoke_custom_sites_without_xref_expected": custom_inv,
        "invoke_polymorphic_sites": poly_inv,
        "invoke_sites_without_xref": missing_inv_count,
        "field_access_instruction_sites": raw_field,
        "field_sites_matched_to_xref": matched_field,
        "field_sites_without_matching_xref": missing_field_count,
        "dynamic_dispatch_indicators": dynamic_count,
        "native_methods": native_count,
        "call_graph_weakly_connected_components": weak_component_count,
        "call_graph_largest_weak_component_nodes": largest_weak_component,
        "call_graph_isolated_nodes": isolated_call_nodes,
        "call_graph_strongly_connected_components": strong_component_count,
        "class_dependency_connectivity": class_component_meta,
        "note": (
            "Static XREF reachability only. Virtual/interface dispatch, reflection, framework callbacks "
            "not represented as DEX calls, JNI and runtime-generated code may add edges. Unreachable "
            "is not proof of dead code. Invocation records are streamed to CSV to limit peak memory."
        ),
    }
    (d / "summary.json").write_text(json.dumps(metrics, indent=2), encoding="utf-8")
    return metrics

def detailed_cfg(dx: Any, out: Path, render_limit: int) -> dict:
    """Export every method CFG while streaming large CSVs and bounding SVG candidates."""
    cf = out / "control-flow"
    dots = cf / "dot"
    svgs = cf / "svg"
    dots.mkdir(parents=True, exist_ok=True)
    svgs.mkdir(parents=True, exist_ok=True)

    index_fields = [
        "class", "method", "descriptor", "signature", "basic_blocks",
        "cfg_edges", "exception_edges", "unreachable_basic_blocks", "dot_file",
    ]
    edge_fields = [
        "method_signature", "source_block", "target_block", "edge_kind",
        "edge_label", "is_back_edge", "source_offset", "target_offset",
        "source_instruction", "exception_type",
    ]
    error_fields = ["signature", "error"]

    code_methods = cfg_methods = blocks_total = 0
    normal_total = exception_total = exit_total = 0
    unreachable_total = back_edges_total = error_count = 0
    rendered = index_count = 0
    render_heap: list[tuple[int, str, str]] = []

    with (cf / "index.csv").open("w", newline="", encoding="utf-8") as index_f, \
         (cf / "edges.csv").open("w", newline="", encoding="utf-8") as edges_f, \
         (cf / "exception-edges.csv").open("w", newline="", encoding="utf-8") as exceptions_f, \
         (cf / "errors.csv").open("w", newline="", encoding="utf-8") as errors_f:
        index_writer = csv.DictWriter(index_f, fieldnames=index_fields)
        edge_writer = csv.DictWriter(edges_f, fieldnames=edge_fields)
        exception_writer = csv.DictWriter(exceptions_f, fieldnames=edge_fields)
        error_writer = csv.DictWriter(errors_f, fieldnames=error_fields)
        for writer in (index_writer, edge_writer, exception_writer, error_writer):
            writer.writeheader()

        for n, ma in enumerate(dx.get_internal_methods(), 1):
            if n % 5000 == 0:
                print(f"[Phase 1] CFG scan {n} methods", flush=True)
            method = ma.get_method()
            if method.get_code() is None:
                continue
            code_methods += 1
            signature = method_signature(method)
            try:
                blocks = list(ma.get_basic_blocks())
                if not blocks:
                    error_count += 1
                    error_writer.writerow({"signature": signature, "error": "NO_BASIC_BLOCKS"})
                    continue

                cfg_methods += 1
                blocks_total += len(blocks)
                block_by_start = {int(block.get_start()): block for block in blocks}
                all_adjacency: dict[int, set[int]] = defaultdict(set)
                normal_adjacency: dict[int, set[int]] = defaultdict(set)
                local_edges: list[dict] = []
                lines = [
                    "digraph CFG {",
                    f'  graph [label="{desc_to_dot(signature)}", labelloc=t, rankdir=TB, splines=true];',
                    '  node [shape=box, style="rounded,filled", fillcolor="#eef3f8", color="#526579", fontname="Arial", fontsize=9];',
                    '  edge [color="#8091a5", arrowsize=0.65, fontname="Arial", fontsize=8];',
                    '  ENTRY [shape=Mdiamond, label="ENTRY", fillcolor="#d8f0df"];',
                    '  EXIT [shape=Msquare, label="EXIT", fillcolor="#f4e2e2"];',
                ]
                first = blocks[0]
                lines.append(f'  ENTRY -> "B{int(first.get_start()):x}";')

                for block in blocks:
                    start = int(block.get_start())
                    instructions = list(block.get_instructions())
                    last = instructions[-1] if instructions else None
                    last_name = last.get_name() if last else "empty"
                    last_offset = int(block.get_end() - last.get_length()) if last else start
                    opcode = int(last.get_op_value()) if last else -1
                    disassembly = ins_output(last, last_offset) if last else ""
                    names = [instruction.get_name() for instruction in instructions]
                    label = (
                        f"BB 0x{start:x}–0x{int(block.get_end()):x}\\n"
                        f"{len(instructions)} instructions\\n" + ", ".join(names[:10])
                    )
                    if len(names) > 10:
                        label += ", …"
                    lines.append(f'  "B{start:x}" [label="{desc_to_dot(label)}"];')

                    successors = list(block.get_next())
                    payload = block.get_special_ins(last_offset) if last and opcode in (0x2B, 0x2C) else None
                    switch_values = list(payload.get_values()) if payload else []
                    for edge_index, edge in enumerate(successors):
                        if isinstance(edge, tuple) and len(edge) >= 3:
                            from_offset, to_offset, target = edge[0], edge[1], edge[2]
                        else:
                            target = edge
                            from_offset = last_offset
                            to_offset = target.get_start() if target else -1
                        if target is None:
                            continue
                        target_start = int(target.get_start())
                        all_adjacency[start].add(target_start)
                        normal_adjacency[start].add(target_start)

                        # Androguard's DEX determineNext() orders if-edges as
                        # fallthrough then taken-target; switch edges are
                        # fallthrough/default then payload cases in key order.
                        if 0x32 <= opcode <= 0x3D:
                            edge_kind = "conditional"
                            edge_label = "FALSE / fallthrough" if edge_index == 0 else "TRUE / branch-taken"
                        elif opcode in (0x2B, 0x2C):
                            edge_kind = "switch"
                            if edge_index == 0:
                                edge_label = "DEFAULT"
                            else:
                                value_index = edge_index - 1
                                edge_label = (
                                    f"CASE {switch_values[value_index]}"
                                    if value_index < len(switch_values)
                                    else f"CASE index {value_index} (value unavailable)"
                                )
                        elif 0x28 <= opcode <= 0x2A:
                            edge_kind, edge_label = "goto", "GOTO"
                        else:
                            edge_kind, edge_label = "normal", "FALLTHROUGH / CFG"
                        local_edges.append({
                            "method_signature": signature,
                            "source_block": start,
                            "target_block": target_start,
                            "edge_kind": edge_kind,
                            "edge_label": edge_label,
                            "is_back_edge": False,
                            "source_offset": int(from_offset),
                            "target_offset": int(to_offset),
                            "source_instruction": disassembly,
                            "exception_type": "",
                        })
                        normal_total += 1

                    if last_name.startswith("return") or last_name == "throw":
                        exit_label = "RETURN" if last_name.startswith("return") else "THROW"
                        lines.append(f'  "B{start:x}" -> EXIT [label="{exit_label}"];')
                        local_edges.append({
                            "method_signature": signature, "source_block": start,
                            "target_block": "EXIT", "edge_kind": "exit",
                            "edge_label": exit_label, "is_back_edge": False,
                            "source_offset": last_offset, "target_offset": -1,
                            "source_instruction": disassembly, "exception_type": "",
                        })
                        exit_total += 1
                    elif not successors:
                        lines.append(f'  "B{start:x}" -> EXIT [label="NO SUCCESSOR"];')
                        local_edges.append({
                            "method_signature": signature, "source_block": start,
                            "target_block": "EXIT", "edge_kind": "terminal-unclassified",
                            "edge_label": "NO SUCCESSOR", "is_back_edge": False,
                            "source_offset": last_offset, "target_offset": -1,
                            "source_instruction": disassembly, "exception_type": "",
                        })
                        exit_total += 1

                try:
                    exception_ranges = determineException(ma.get_vm(), method)
                except Exception as exc:
                    exception_ranges = []
                    error_count += 1
                    error_writer.writerow({"signature": signature, "error": "EXCEPTION_PARSE: " + repr(exc)})

                # DEX try ranges are byte-addressed; end is inclusive. Each
                # intersecting basic block is linked conservatively to each
                # declared handler for that protected range.
                for exception_range in exception_ranges:
                    if len(exception_range) < 3:
                        continue
                    try_start, try_end = int(exception_range[0]), int(exception_range[1])
                    for handler in exception_range[2:]:
                        if not isinstance(handler, (list, tuple)) or len(handler) < 2:
                            continue
                        exception_type, handler_offset = str(handler[0]), int(handler[1])
                        target_block = block_by_start.get(handler_offset)
                        if target_block is None:
                            error_count += 1
                            error_writer.writerow({
                                "signature": signature,
                                "error": f"EXCEPTION_HANDLER_BLOCK_NOT_FOUND:{handler_offset}",
                            })
                            continue
                        target_start = int(target_block.get_start())
                        for protected_block in blocks:
                            source_start = int(protected_block.get_start())
                            source_end = int(protected_block.get_end())
                            if source_start <= try_end and source_end > try_start:
                                all_adjacency[source_start].add(target_start)
                                local_edges.append({
                                    "method_signature": signature,
                                    "source_block": source_start,
                                    "target_block": target_start,
                                    "edge_kind": "exception",
                                    "edge_label": "EXCEPTION -> " + exception_type,
                                    "is_back_edge": False,
                                    "source_offset": max(source_start, try_start),
                                    "target_offset": handler_offset,
                                    "source_instruction": "try/catch protected range",
                                    "exception_type": exception_type,
                                })
                                exception_total += 1

                # Identify DFS back edges (edges to active ancestors), rather
                # than treating every lower bytecode address as a loop.
                colors: dict[int, int] = {}
                dfs_back_edges: set[tuple[int, int]] = set()
                for root in sorted(block_by_start):
                    if colors.get(root, 0) != 0:
                        continue
                    colors[root] = 1
                    stack = [(root, iter(sorted(normal_adjacency.get(root, set()))))]
                    while stack:
                        node, children = stack[-1]
                        try:
                            target_node = next(children)
                        except StopIteration:
                            colors[node] = 2
                            stack.pop()
                            continue
                        state = colors.get(target_node, 0)
                        if state == 0:
                            colors[target_node] = 1
                            stack.append((target_node, iter(sorted(normal_adjacency.get(target_node, set())))))
                        elif state == 1:
                            dfs_back_edges.add((node, target_node))

                # Draw edge lines only after classification, so DOT and CSV
                # agree exactly on loop/back-edge flags.
                exception_count_for_method = 0
                for row in local_edges:
                    source_block = int(row["source_block"])
                    if row["edge_kind"] in {"conditional", "switch", "goto", "normal"}:
                        target_block = int(row["target_block"])
                        if (source_block, target_block) in dfs_back_edges:
                            row["is_back_edge"] = True
                            row["edge_label"] += " [DFS BACK EDGE]"
                            back_edges_total += 1
                        if row["is_back_edge"]:
                            lines.append(
                                f'  "B{source_block:x}" -> "B{target_block:x}" '
                                f'[color="#b35b5b", penwidth=1.5, label="{desc_to_dot(row["edge_label"])}"];'
                            )
                        else:
                            lines.append(
                                f'  "B{source_block:x}" -> "B{target_block:x}" '
                                f'[label="{desc_to_dot(row["edge_label"])}"];'
                            )
                    elif row["edge_kind"] == "exception":
                        target_block = int(row["target_block"])
                        exception_count_for_method += 1
                        lines.append(
                            f'  "B{source_block:x}" -> "B{target_block:x}" '
                            f'[color="#b35b5b", style=dashed, label="{desc_to_dot(row["edge_label"])}"];'
                        )
                    edge_writer.writerow(row)
                    if row["edge_kind"] == "exception":
                        exception_writer.writerow(row)

                # CFG reachability includes exception flow; loop detection above
                # intentionally uses normal-flow edges only.
                seen = {int(first.get_start())}
                queue = deque(seen)
                while queue:
                    source = queue.popleft()
                    for target in all_adjacency.get(source, set()):
                        if target not in seen:
                            seen.add(target)
                            queue.append(target)
                unreachable = len(blocks) - len(seen)
                unreachable_total += unreachable
                for block in blocks:
                    block_start = int(block.get_start())
                    if block_start not in seen:
                        lines.append(f'  "B{block_start:x}" [fillcolor="#f4d7a7"];')
                lines.append("}")

                dot_path = dots / (safe_id(signature) + ".dot")
                dot_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
                exception_count_for_method = sum(
                    row["edge_kind"] == "exception" for row in local_edges
                )
                index_writer.writerow({
                    "class": method.get_class_name(),
                    "method": method.get_name(),
                    "descriptor": method.get_descriptor(),
                    "signature": signature,
                    "basic_blocks": len(blocks),
                    "cfg_edges": len(local_edges),
                    "exception_edges": exception_count_for_method,
                    "unreachable_basic_blocks": unreachable,
                    "dot_file": str(dot_path.relative_to(out)),
                })
                index_count += 1

                if render_limit > 0 and len(blocks) > 1:
                    candidate = (len(blocks), signature, str(dot_path))
                    if len(render_heap) < render_limit:
                        heapq.heappush(render_heap, candidate)
                    elif candidate > render_heap[0]:
                        heapq.heapreplace(render_heap, candidate)

            except Exception as exc:
                error_count += 1
                error_writer.writerow({"signature": signature, "error": repr(exc)})

    for _, signature, dot_name in sorted(render_heap, reverse=True):
        dot_path = Path(dot_name)
        svg_path = svgs / (dot_path.stem + ".svg")
        try:
            subprocess.run(
                ["dot", "-Tsvg", str(dot_path), "-o", str(svg_path)],
                check=True, timeout=60,
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            )
            rendered += 1
        except Exception as exc:
            error_count += 1
            with (cf / "errors.csv").open("a", newline="", encoding="utf-8") as errors_f:
                csv.DictWriter(errors_f, fieldnames=error_fields).writerow({
                    "signature": signature, "error": "SVG_RENDER: " + repr(exc),
                })

    metrics = {
        "concrete_methods_with_code": code_methods,
        "methods_with_basic_block_graph": cfg_methods,
        "basic_blocks": blocks_total,
        "normal_cfg_edges": normal_total,
        "exception_cfg_edges": exception_total,
        "exit_edges": exit_total,
        "all_cfg_edges": normal_total + exception_total + exit_total,
        "loop_back_edges": back_edges_total,
        "unreachable_basic_blocks_from_method_entry": unreachable_total,
        "dot_graphs_written": index_count,
        "svg_graphs_rendered": rendered,
        "svg_render_limit": render_limit,
        "errors": error_count,
        "note": (
            "True/false branch, switch case/default, explicit try/catch exceptional edges, DFS-proven "
            "cycle-closing back edges and intra-method unreachable blocks are recorded. Exception edges "
            "conservatively connect each protected basic block to each handler; this is an over-approximation, "
            "not an exact per-throw execution trace. Large CSVs are streamed and SVG selection is bounded."
        ),
    }
    (cf / "summary.json").write_text(json.dumps(metrics, indent=2), encoding="utf-8")
    (out / "STAGE-03-COMPLETE.txt").write_text(json.dumps(metrics, indent=2) + "\n", encoding="utf-8")
    return metrics

def validate(vms: list[Any], dex_files: list[Path], cfg: dict, rel: dict,
             deep: dict, manifest: dict, inner_meta: dict, out: Path) -> dict:
    inv = json.loads((out / "inventory" / "summary.json").read_text(encoding="utf-8"))
    source_classes = sum(len(vm.get_classes()) for vm in vms)
    source_methods = sum(len(list(cls.get_methods())) for vm in vms for cls in vm.get_classes())
    source_fields = sum(len(list(cls.get_fields())) for vm in vms for cls in vm.get_classes())

    invoke_accounted = (
        deep["invoke_sites_with_xref_at_same_offset"]
        + deep["invoke_sites_without_xref"]
        + deep["invoke_custom_sites_without_xref_expected"]
    )
    field_accounted = (
        deep["field_sites_matched_to_xref"]
        + deep["field_sites_without_matching_xref"]
    )
    checks = [
        {"name": "exactly_seven_original_dex_files", "status": "PASS" if len(dex_files) == 7 else "FAIL", "observed": len(dex_files), "expected": 7},
        {"name": "class_inventory_matches_source_dex", "status": "PASS" if inv["class_count"] == source_classes else "FAIL", "observed": inv["class_count"], "expected": source_classes},
        {"name": "method_inventory_matches_source_dex", "status": "PASS" if inv["method_count"] == source_methods else "FAIL", "observed": inv["method_count"], "expected": source_methods},
        {"name": "field_inventory_matches_source_dex", "status": "PASS" if inv["field_count"] == source_fields else "FAIL", "observed": inv["field_count"], "expected": source_fields},
        {"name": "method_call_graph_covers_every_internal_method", "status": "PASS" if deep["internal_method_nodes"] == source_methods else "FAIL", "observed": deep["internal_method_nodes"], "expected": source_methods},
        {"name": "invoke_instruction_site_accounting", "status": "PASS" if invoke_accounted == deep["invoke_instruction_sites"] else "FAIL", "observed": invoke_accounted, "expected": deep["invoke_instruction_sites"]},
        {"name": "field_instruction_site_accounting", "status": "PASS" if field_accounted == deep["field_access_instruction_sites"] else "FAIL", "observed": field_accounted, "expected": deep["field_access_instruction_sites"]},
        {"name": "no_duplicate_class_definitions", "status": "PASS" if inv["duplicate_class_definitions"] == 0 else "WARN", "observed": inv["duplicate_class_definitions"], "expected": 0},
        {"name": "nested_class_metadata_scan_covers_all_classes", "status": "PASS" if inner_meta["class_definitions_scanned"] == source_classes and inner_meta["annotation_parse_errors"] == 0 else "WARN", "observed": inner_meta["class_definitions_scanned"], "expected": source_classes},
        {"name": "every_code_method_has_cfg", "status": "PASS" if cfg["concrete_methods_with_code"] == cfg["methods_with_basic_block_graph"] else "WARN", "observed": cfg["methods_with_basic_block_graph"], "expected": cfg["concrete_methods_with_code"]},
        {"name": "cfg_extraction_has_no_errors", "status": "PASS" if cfg["errors"] == 0 else "WARN", "observed": cfg["errors"], "expected": 0},
        {"name": "manifest_entrypoint_seed_resolution", "status": "PASS" if deep["entrypoint_seeds"] > 0 and deep["entrypoint_seeds"] == deep["entrypoint_seeds_resolved"] else "WARN", "observed": deep["entrypoint_seeds_resolved"], "expected": deep["entrypoint_seeds"]},
        {"name": "all_non_custom_invocations_have_xref", "status": "PASS" if deep["invoke_sites_without_xref"] == 0 else "WARN", "observed": deep["invoke_sites_without_xref"], "expected": 0},
        {"name": "all_field_accesses_have_xref", "status": "PASS" if deep["field_sites_without_matching_xref"] == 0 else "WARN", "observed": deep["field_sites_without_matching_xref"], "expected": 0},
    ]
    failures = sum(check["status"] == "FAIL" for check in checks)
    warnings = sum(check["status"] == "WARN" for check in checks)
    result = {
        "status": "FAIL" if failures else ("PASS_WITH_WARNINGS" if warnings else "PASS"),
        "checks": checks,
        "source_dex_counts": {
            "dex_files": len(dex_files), "classes": source_classes,
            "methods": source_methods, "fields": source_fields,
        },
        "extracted_inventory": {
            "classes": inv["class_count"], "methods": inv["method_count"],
            "fields": inv["field_count"], "packages": inv["package_count"],
        },
        "reference_coverage": {
            "invoke_instruction_sites": deep["invoke_instruction_sites"],
            "invoke_sites_with_xref_at_same_offset": deep["invoke_sites_with_xref_at_same_offset"],
            "invoke_sites_without_xref": deep["invoke_sites_without_xref"],
            "invoke_custom_sites_without_xref_expected": deep["invoke_custom_sites_without_xref_expected"],
            "field_access_instruction_sites": deep["field_access_instruction_sites"],
            "field_sites_matched_to_xref": deep["field_sites_matched_to_xref"],
            "field_sites_without_matching_xref": deep["field_sites_without_matching_xref"],
        },
        "manifest_metrics": manifest,
        "nested_class_metadata_metrics": inner_meta,
        "relationship_metrics_present": bool(rel),
        "limitations": (
            "Static XREF and reachability cannot fully resolve reflection, virtual/interface dispatch, "
            "framework callbacks absent from DEX call instructions, JNI, runtime-generated or downloaded "
            "code. Manifest callback methods are candidates based on component inheritance and method "
            "names, not proof that the Android framework dispatches them. Unreachable methods are not proven dead."
        ),
    }
    (out / "validation.json").write_text(json.dumps(result, indent=2), encoding="utf-8")
    lines = [
        "# Phase 1 structural validation", "",
        f"Overall status: {result['status']}", "",
        "| Check | Status | Observed | Expected |",
        "|---|---:|---:|---:|",
    ]
    lines += [
        f"| {check['name']} | {check['status']} | {check['observed']} | {check['expected']} |"
        for check in checks
    ]
    lines += [
        "", "## Reference cross-checks", "",
        f"- Invoke instruction sites: {deep['invoke_instruction_sites']}",
        f"- Invoke sites matched by XREF at the same bytecode offset: {deep['invoke_sites_with_xref_at_same_offset']}",
        f"- Invoke sites without XREF (custom-call sites are counted separately): {deep['invoke_sites_without_xref']}",
        f"- Invoke-custom sites without a conventional XREF: {deep['invoke_custom_sites_without_xref_expected']}",
        f"- Field-access instruction sites: {deep['field_access_instruction_sites']}",
        f"- Field sites matched by XREF at the same bytecode offset: {deep['field_sites_matched_to_xref']}",
        f"- Field sites without matching XREF: {deep['field_sites_without_matching_xref']}",
        "", "## Limits", "",
        "Unreachable does not mean dead code. Reflection, unresolved dynamic dispatch, framework callbacks, JNI and runtime-generated code can add edges not visible to static DEX XREF analysis.",
        "",
    ]
    (out / "validation.md").write_text("\n".join(lines), encoding="utf-8")
    return result

def main() -> int:
    p=argparse.ArgumentParser()
    p.add_argument("--dex",action="append",required=True)
    p.add_argument("--apk",required=True)
    p.add_argument("--out",required=True)
    p.add_argument("--repo",default=os.environ.get("GITHUB_REPOSITORY","prem-k-007/campx-recon"))
    p.add_argument("--release-tag",default="phase1-structural-inspection")
    p.add_argument("--run-id",default=os.environ.get("GITHUB_RUN_ID","manual"))
    p.add_argument("--render-limit",type=int,default=75)
    a=p.parse_args(); dex_files=[Path(x) for x in a.dex]; apk=Path(a.apk); out=Path(a.out)
    if len(dex_files)!=7: raise SystemExit(f"Complete Phase 1 requires 7 DEX files; got {len(dex_files)}")
    if not apk.is_file(): raise SystemExit(f"Original base APK missing: {apk}")
    for f in dex_files:
        if not f.is_file(): raise SystemExit(f"DEX file missing: {f}")
    out.mkdir(parents=True,exist_ok=True); started=time.time()
    print(f"Androguard {getattr(androguard,'__version__','unknown')} | all seven DEX files",flush=True)
    print(f"APK manifest input sha256={sha256(apk)}",flush=True)
    for f in dex_files: print(f"{f} sha256={sha256(f)} bytes={f.stat().st_size}",flush=True)
    dx,vms=load_analysis(dex_files,with_xrefs=False)
    print("[1/7] Inventory and class hierarchy",flush=True)
    stage_inventory(dx,dex_files,vms,out)
    inner_meta=inner_class_candidates(vms,out)
    upload_checkpoint(out,"stage01-inventory","all",a.run_id,a.repo,a.release_tag)
    print("[2/7] Cross-reference graphs",flush=True)
    dx.create_xref(); stage_relationships(dx,out)
    rel=json.loads((out/"relationships"/"summary.json").read_text(encoding="utf-8"))
    upload_checkpoint(out,"stage02-relationships","all",a.run_id,a.repo,a.release_tag)
    print("[3/7] Branch/switch/exception-aware CFGs",flush=True)
    cfg=detailed_cfg(dx,out,a.render_limit)
    upload_checkpoint(out,"stage03-control-flow","all",a.run_id,a.repo,a.release_tag)
    print("[4-6/7] Manifest entry points, typed calls, dynamic indicators, reachability",flush=True)
    seeds,manifest=manifest_seeds(apk,dx,out)
    deep=reference_and_reachability(dx,seeds,out)
    print("[7/7] Structural validation",flush=True)
    validation=validate(vms,dex_files,cfg,rel,deep,manifest,inner_meta,out)
    stages=[json.loads((out/f).read_text(encoding="utf-8")) for f in ("STAGE-01-COMPLETE.txt","STAGE-02-COMPLETE.txt","STAGE-03-COMPLETE.txt")]
    run={"phase":"CampX Phase 1 — Complete Structural Inspection & Graph Reconstruction","scope":"all-seven-dex","dex_files":[{"path":str(f),"sha256":sha256(f),"bytes":f.stat().st_size} for f in dex_files],"apk":{"path":str(apk),"sha256":sha256(apk),"bytes":apk.stat().st_size},"androguard_version":getattr(androguard,"__version__","unknown"),
      "completed_stages":["01-inventory-and-hierarchy","02-class-method-field-relationships","03-branch-switch-exception-aware-cfgs","04-manifest-entrypoint-mapping","05-typed-invocation-and-reference-coverage","06-cross-dex-callgraph-and-static-reachability","07-structural-validation-and-limitations"],
      "stage_summaries":stages,"inner_class_candidates_summary":inner_meta,"manifest_summary":manifest,"deep_analysis_summary":deep,"cfg_summary":cfg,"validation_status":validation["status"],"validation":validation,"toolchain":{"python_version":platform.python_version(),"platform":platform.platform(),"androguard_version":getattr(androguard,"__version__","unknown"),"networkx_version":nx.__version__},"elapsed_seconds":round(time.time()-started,2),"structural_only":True,"no_java_decompilation":True,"no_business_logic_interpretation":True}
    (out/"phase1-run-manifest.json").write_text(json.dumps(run,indent=2),encoding="utf-8")
    (out/"README.md").write_text(
      "# CampX Phase 1 — Complete Structural Inspection & Graph Reconstruction\n\n"
      "One combined analysis of all seven original DEX files, with the original base APK manifest used for component entry-point mapping. No Java source reconstruction, business-logic interpretation, timetable/API investigation or app patching.\n\n"
      "## Contents\n\n"
      "- inventory/: classes, methods, fields, packages, hierarchy, class nesting annotations and clearly marked '$'-name fallback candidates.\n"
      "- relationships/: class, package, method-call and field-access graphs.\n"
      "- control-flow/: every method CFG in DOT, typed branch/switch/exception edge CSVs, loop back-edge indicators and unreachable basic-block counts.\n"
      "- entrypoints/: manifest components and manifest-derived callback candidates found in DEX (name-based candidates, not proof of framework dispatch).\n"
      "- analysis-depth/: typed invocation sites, unmatched XREF sites, dynamic-dispatch indicators, native methods, static reachability, disconnected call-graph components and reachable call graph.\n"
      "- validation.json and validation.md: structural completeness and cross-reference checks.\n\n"
      "Open GraphML/GEXF in Gephi; render DOT with Graphviz. Reachability remains static: reflection, dynamic dispatch, framework callbacks, JNI and runtime-generated code may add edges. Unreachable does not prove dead code.\n",
      encoding="utf-8")
    archive_dir=Path("persistent-checkpoints"); archive_dir.mkdir(exist_ok=True)
    full=archive_dir/f"phase1-all-{a.run_id}-complete.tar.zst"
    subprocess.run(["tar","--zstd","-cf",str(full),"-C",str(out),"."],check=True)
    digest=sha256(full); checksum=archive_dir/(full.name+".sha256")
    checksum.write_text(f"{digest}  {full.name}\n",encoding="utf-8")
    print(f"[PERSIST] Uploading {full.name} ({full.stat().st_size:,} bytes)",flush=True)
    subprocess.run(["gh","release","upload",a.release_tag,str(full),str(checksum),"--repo",a.repo,"--clobber"],check=True)
    print(json.dumps({"run_id":a.run_id,"validation_status":validation["status"],"elapsed_seconds":run["elapsed_seconds"],"archive":full.name,"archive_sha256":digest,"manifest":"phase1-run-manifest.json"},indent=2),flush=True)
    if validation["status"] == "FAIL":
        print("[PHASE 1 FINISHED WITH STRUCTURAL VALIDATION FAILURE] Results and manifest were persisted for review.", flush=True)
        return 2
    print("[PHASE 1 COMPLETE]",flush=True)
    return 0

if __name__=="__main__":
    try: raise SystemExit(main())
    except Exception as exc:
        print(f"FATAL: {type(exc).__name__}: {exc}",file=sys.stderr,flush=True)
        raise
