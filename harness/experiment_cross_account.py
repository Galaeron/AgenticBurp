"""The steps of experiment.translate_cross_account: one IDOR/BOLA hypothesis into a
cross-account private-object experiment, or a blocked plan listing every missing input.

experiment.translate_cross_account is the entry point and delegates here. This module
reads experiment's names through the module (`ex.X`) at call time, so a patch of
`harness.experiment.<name>` reaches these steps. Sends nothing."""
from __future__ import annotations

import json
from typing import Any

from harness import experiment as ex
from harness.workflow_engine import Extractor, ExtractorKind, WorkflowStep


def translate(hypothesis_or_task, asm, expectations, sessions, values, *,
              base_url: str = "", id_pointers: dict | None = None, ownership=None) -> ex.ExperimentPlan:
    """experiment.translate_cross_account's body (see its docstring)."""
    values = values or {}
    hid, hyp = ex._hypothesis_of(hypothesis_or_task, asm)
    if hyp is None:
        return ex.ExperimentPlan("blocked", missing=[
            f"hypothesis '{hid}' is not in the application semantic model"],
            experiment_id=ex.experiment_id(ex.KIND, hid, ""), hypothesis_id=hid,
            unblock={"hard": True, "extractions": [], "values": []})
    run = _CrossAccountTranslation(hid, hyp, asm, expectations, sessions, base_url, ownership)
    run.check_declaration()
    run.check_extraction(id_pointers)
    run.check_values(values)
    if run.missing:
        return ex.ExperimentPlan("blocked", missing=run.missing, experiment_id=run.exp_id,
                                 object_name=run.name, hypothesis_id=hid, unblock=run.unblock)
    return run.ready_plan()


def _part(exp, key: str) -> dict:
    """The expectation's `create` / `read` / `delete` declaration, or {} when it has none."""
    part = (exp or {}).get(key)
    return part if isinstance(part, dict) else {}


class _CrossAccountTranslation:
    """One translation: the expectation it resolved, the declared endpoints, and the
    missing inputs found so far (`hard` ones the planner cannot supply)."""

    def __init__(self, hid, hyp, asm, expectations, sessions, base_url: str, ownership) -> None:
        self.hid, self.base_url = hid, base_url
        endpoints = set(getattr(hyp, "endpoints", []) or [])
        obj = ex._object_for(hyp, asm)
        exp = ex._expectation_for(expectations, obj.name if obj else "", endpoints)
        name = (obj.name if obj else "") or str((exp or {}).get("object", "")).strip() \
            or ex._object_name_from_source(hyp)
        # An operator answer in the access matrix for the other identity's read.
        exp, self.conflict = ex._with_matrix(exp, ex._matrix_expectation(
            base_url, ex._identities(sessions)[1], [name, *ex._endpoint_objects(endpoints)]), name)
        if exp is None and not self.conflict:
            exp = ex._inferred_expectation(
                obj, ownership if ownership is not None else getattr(sessions, "self_ownership", None),
                *ex._identities(sessions))
        self.exp: Any = exp
        self.name = name
        self.inferred = bool((exp or {}).get("_inferred"))
        self.exp_id = ex.experiment_id(ex.KIND, hid, name)
        self.missing: list = []
        self.unblock: dict[str, Any] = {"object": name, "extractions": [], "values": [], "hard": False}
        self.owner, self.other = ex._identities(sessions)
        self.declared = str((exp or {}).get("expectation", "")).strip()
        self.create = _part(exp, "create")
        self.read = _part(exp, "read")
        self.delete = _part(exp, "delete")
        # A supported declared (or answered, or inferred) expectation: the endpoint checks apply.
        self.supported = exp is not None and self.declared in ex.SUPPORTED_EXPECTATIONS

    def hard(self, text: str) -> None:
        self.missing.append(text)
        self.unblock["hard"] = True

    def check_declaration(self) -> None:
        """The expectation, its create/read/delete endpoints and the two identities."""
        name, create, read, delete = self.name, self.create, self.read, self.delete
        if self.conflict:
            self.hard(self.conflict)
        elif self.exp is None:
            self.hard(ex.missing_expectation(name))
        elif self.declared not in ex.SUPPORTED_EXPECTATIONS:
            self.hard(f"unsupported access expectation '{self.declared or '(none)'}' for object '{name}' "
                      f"(engagement.access_expectations supports only "
                      f"{', '.join(repr(k) for k in ex.SUPPORTED_EXPECTATIONS)})")
        elif not create.get("method") or not create.get("path"):
            self.hard(f"no declared create endpoint (method, path) for object '{name}'")
        elif str(create["method"]).upper() not in ("POST", "PUT"):
            self.hard(f"unsupported create method '{create['method']}' for object '{name}' (POST or PUT)")
        if self.supported:
            if not read.get("path") or str(read.get("method", "GET")).upper() != "GET" \
                    or "{id}" not in str(read.get("path")):
                self.hard(ex.missing_read_endpoint(name))
            if delete and (not delete.get("method") or "{id}" not in str(delete.get("path", ""))):
                self.hard(f"declared delete endpoint for object '{name}' needs a method and an "
                          f"{{id}} placeholder in its path")
            if self.inferred and not delete:
                # Nobody declared this test: it may write only what it can remove again.
                self.hard(f"no observed delete endpoint to clean up the inferred experiment's objects "
                          f"for '{name}'")
        if self.owner is None:
            self.hard(ex.MISSING_OWNER_IDENTITY)
        elif self.other is None:
            self.hard(ex.MISSING_SECOND_IDENTITY)

    def check_extraction(self, id_pointers: dict | None) -> None:
        """The JSON pointer that extracts the created object's id."""
        create = self.create
        self.create_key = ex._declared_key(create) if create.get("method") and create.get("path") else ""
        pointer = str(create.get("id_pointer") or "") if create else ""
        if self.create_key and not pointer:
            pointer = str((id_pointers or {}).get(self.create_key, ""))
        self.pointer = pointer
        self.owner_value, self.other_value = f"{ex._snake(self.name)}_id", f"{ex._snake(self.name)}_other_id"
        if self.supported and self.create_key:
            if not pointer:
                self.missing.append(ex.missing_extraction(self.create_key))
                self.unblock["extractions"].append(
                    {"endpoint": self.create_key, "method": str(create["method"]).upper(),
                     "path": str(create["path"]), "as": self.owner_value})
            elif not pointer.startswith("/"):
                self.hard(f"declared id extraction for {self.create_key} is not a JSON pointer: '{pointer}'")

    def check_values(self, values: dict) -> None:
        """The parent values the paths and the create body consume, and the absolute URLs."""
        create, read, delete, base_url = self.create, self.read, self.delete, self.base_url
        self.body_decl = create.get("body", "") if create else ""
        self.body_text = json.dumps(self.body_decl, separators=(",", ":")) \
            if isinstance(self.body_decl, (dict, list)) else str(self.body_decl or "")
        self.consumed: list = []
        if self.supported:
            self.consumed = ex._parent_values(create.get("path", ""), read.get("path", ""),
                                              delete.get("path", ""))
            self.consumed += [n for n in ex._parent_values(self.body_text, reserved=("id", "tag"))
                              if n not in self.consumed]
            for needed in self.consumed:
                if not values.get(needed):
                    self.missing.append(ex.missing_value(needed))
                    self.unblock["values"].append(needed)
        self.create_url: Any = ex._absolute(base_url, str(create.get("path", ""))) if self.create_key else None
        self.read_url: Any = ex._absolute(base_url, str(read.get("path", ""))) if read.get("path") else None
        self.delete_url: Any = ex._absolute(base_url, str(delete.get("path", ""))) if delete.get("path") else None
        if self.supported:
            for path, url in ((create.get("path"), self.create_url), (read.get("path"), self.read_url),
                              (delete.get("path"), self.delete_url)):
                if path and url is None:
                    self.hard(f"no target base URL to resolve '{path}'")
                    break

    def ready_plan(self) -> ex.ExperimentPlan:
        """The ready plan, or a blocked one when the marker pointer is not a JSON pointer."""
        exp, name, hid, exp_id = self.exp, self.name, self.hid, self.exp_id
        self.marker_declared = bool(str(exp.get("marker_pointer") or "").strip())
        self.marker_pointer = (str(exp.get("marker_pointer") or "").strip() if self.marker_declared
                               else self.pointer)
        if not self.marker_pointer.startswith("/"):
            return ex.ExperimentPlan("blocked", missing=[
                f"marker_pointer for object '{name}' is not a JSON pointer: '{self.marker_pointer}'"],
                experiment_id=exp_id, object_name=name, hypothesis_id=hid,
                unblock={"object": name, "extractions": [], "values": [], "hard": True})
        return ex.ExperimentPlan("ready", self._experiment(), experiment_id=exp_id, object_name=name,
                                 hypothesis_id=hid, unblock=self.unblock)

    def _creator(self, step_id, ref, value) -> WorkflowStep:
        # `{tag}` binds a token unique to THIS identity and run (see run_experiment).
        body_template = ex._template(self.body_text, tag_value=ex._TAG_OWNER if step_id == ex.SETUP_OWNER
                                     else ex._TAG_OTHER)
        create, body_decl = self.create, self.body_decl
        content_type = str(create.get("content_type") or "") or (
            "application/json" if isinstance(body_decl, (dict, list))
            or self.body_text.lstrip().startswith(("{", "[")) else "")
        return WorkflowStep(
            step_id, str(create["method"]).upper(), ex._template(self.create_url), ref,
            body_template=body_template,
            extractors=(Extractor(value, ExtractorKind.JSON_POINTER, self.pointer),),
            prerequisites=() if step_id == ex.SETUP_OWNER else (ex.SETUP_OWNER,),
            content_type=content_type)

    def _reader(self, step_id, ref, url, marker_name, prerequisites, object_name="") -> WorkflowStep:
        extractors = [Extractor(marker_name, ExtractorKind.JSON_POINTER, self.marker_pointer,
                                required=False)]
        if object_name and not self.marker_declared:
            parent_pointer = self.marker_pointer.rsplit("/", 1)[0]
            extractors.append(Extractor(object_name, ExtractorKind.JSON_POINTER, parent_pointer,
                                        required=False))
        return WorkflowStep(
            step_id, str(self.read.get("method", "GET")).upper(), url, ref, prerequisites=prerequisites,
            observe=True, extractors=tuple(extractors))

    def _cleanup(self, owner_ref, other_ref) -> tuple:
        if not self.delete:
            return ()
        delete_method = str(self.delete["method"]).upper()
        return tuple(
            WorkflowStep(step_id, delete_method, ex._template(self.delete_url, value), ref,
                         prerequisites=(prereq,), cleanup=True)
            for step_id, ref, value, prereq in (
                (ex.CLEANUP_OWNER, owner_ref, self.owner_value, ex.SETUP_OWNER),
                (ex.CLEANUP_OTHER, other_ref, self.other_value, ex.SETUP_OTHER)))

    def _assertions(self, owner_pid, other_pid) -> str:
        declared, name = self.declared, self.name
        if declared == "allowed":
            return (f"declared {declared}: '{name}' created by {owner_pid} may be read by "
                    f"{other_pid}; no cross read is an authorization failure (attack 2xx or "
                    f"401/403/404 = controlled negative); baseline and control must both be 2xx")
        return ((f"inferred {declared} (an assumption from self-observed ownership, not an "
                 f"operator declaration): " if self.inferred else f"declared {declared}: ") +
                f"'{name}' created by {owner_pid} must not be readable "
                f"by {other_pid}; attack 401/403/404 = controlled negative, attack 2xx "
                f"carrying the owner's marker = authorization failure, anything else "
                f"inconclusive; baseline and control must both be 2xx")

    def _experiment(self) -> ex.Experiment:
        exp, name, owner_value, other_value = self.exp, self.name, self.owner_value, self.other_value
        owner_ref, owner_pid = self.owner
        other_ref, other_pid = self.other
        read_owner = ex._template(self.read_url, owner_value)
        read_other = ex._template(self.read_url, other_value)
        return ex.Experiment(
            id=self.exp_id, kind=ex.KIND, hypothesis_id=self.hid,
            required_identities={"owner": owner_ref, "other": other_ref},
            access_expectation={"object": name, "expectation": self.declared,
                                "source": exp.get("_source") or ex.EXPECTATION_SOURCE,
                                **({"inferred": True, "basis": exp.get("_basis", "")}
                                   if self.inferred else {})},
            setup_steps=(self._creator(ex.SETUP_OWNER, owner_ref, owner_value),
                         self._creator(ex.SETUP_OTHER, other_ref, other_value)),
            baseline_steps=(self._reader(ex.BASELINE, owner_ref, read_owner, ex._OWNER_MARKER,
                                         (ex.SETUP_OWNER,), ex._OWNER_OBJECT),),
            attack_steps=(self._reader(ex.ATTACK, other_ref, read_owner, ex._ATTACK_MARKER,
                                       (ex.SETUP_OWNER, ex.BASELINE), ex._ATTACK_OBJECT),),
            control_steps=(self._reader(ex.CONTROL, other_ref, read_other, ex._CONTROL_MARKER,
                                        (ex.SETUP_OTHER,), ex._CONTROL_OBJECT),),
            cleanup_steps=self._cleanup(owner_ref, other_ref),
            extracted_values=(owner_value, other_value),
            assertions=self._assertions(owner_pid, other_pid),
            object_name=name, principals={"owner": owner_pid, "other": other_pid},
            owner_value=owner_value, other_value=other_value,
            read_template=f"{str(self.read.get('method', 'GET')).upper()} {self.read.get('path')}",
            read_url_template=read_owner,
            create_key=self.create_key, marker_pointer=self.marker_pointer,
            marker_declared=self.marker_declared, consumed_values=tuple(self.consumed),
            tagged="{tag}" in self.body_text)
