"""The steps of experiment's browser mechanisms: compiling one declared browser binding
into a ready plan (or a blocked one naming the missing input), and running a plan.

experiment.translate_browser and experiment._run_browser_experiment are the entry
points and delegate here. This module reads
experiment's names through the module (`ex.X`) at call time, so a patch of
`harness.experiment.<name>` reaches these steps."""
from __future__ import annotations

import hashlib
import html
import json
import secrets
from dataclasses import replace
from urllib.parse import parse_qsl, quote, unquote_plus, urlsplit

from harness import experiment as ex
from harness.config_model import section_of
from harness.evidence import ProofRecord, Verdict
from harness.workflow_engine import WorkflowStep
from harness.workflow_steps import StepStatus


class _Blocked(Exception):
    """The browser plan cannot be compiled; args[0] is the missing input."""


def translate(hypothesis_id, asm, run_context, *, check_cost=True) -> "ex.ExperimentPlan":
    """experiment.translate_browser's body (see its docstring)."""
    bindings = [b for b in section_of(run_context.config, 'engagement').browser_bindings or [] if b.get('hypothesis_id') == hypothesis_id]
    kind = bindings[0].get('mechanism', '') if len(bindings) == 1 else ''
    eid = ex.experiment_id(kind, hypothesis_id, 'browser')
    try:
        return _BrowserTranslation(hypothesis_id, kind, eid, run_context).compile(asm, bindings, check_cost)
    except _Blocked as why:
        return ex.ExperimentPlan('blocked', missing=[why.args[0]], experiment_id=eid,
                                 hypothesis_id=hypothesis_id, object_name='browser', unblock={'hard':True})


class _BrowserTranslation:
    """One compilation: the binding it accepted, its session, and the URLs it sends to."""

    def __init__(self, hypothesis_id, kind: str, eid: str, run_context) -> None:
        self.hypothesis_id, self.kind, self.eid, self.run_context = hypothesis_id, kind, eid, run_context
        self.binding: dict = {}
        self.session_ref = ''
        self.session = None
        self.urls: list = []

    def compile(self, asm, bindings, check_cost):
        from harness import security
        from harness.run_context import ScopePolicy
        run_context, kind = self.run_context, self.kind
        self._accept_binding(asm, bindings)
        gate = run_context.gate.config
        if not gate.active_enabled:
            raise _Blocked('active browser testing disabled')
        route = self._route()
        phases = self._hash_phases(route) if kind == ex.BROWSER_HASH else self._stored_phases(route, gate)
        session = self.session
        if any(not run_context.scope.in_scope(url) or ScopePolicy.origin_of(url) not in session.allowed_origins for url in self.urls):
            raise _Blocked('browser binding outside scope or registered identity origins')
        exp = ex.Experiment(self.eid,kind,self.hypothesis_id,{'browser':self.session_ref},{},
            baseline_steps=phases[0],attack_steps=phases[1],control_steps=phases[2],
            principals={'browser':session.principal_id},read_template='GET '+security.sanitize_text(route),
            read_url_template=security.sanitize_text(route),binding=self.binding,
            assertions='computed nonce execution only in attack; baseline and escaped control silent')
        minimum = 6 if kind == ex.BROWSER_STORED else 3
        if check_cost and run_context.budget.remaining is not None and run_context.budget.remaining < minimum:
            raise _Blocked('insufficient request budget for complete browser protocol')
        if check_cost and kind == ex.BROWSER_STORED and run_context.gate.mutating_headroom(ex._browser_case(exp,run_context).case_id,'browser_stored_experiment')[0] < 3:
            raise _Blocked('insufficient same-case mutating allowance for three plants')
        return ex.ExperimentPlan('ready',exp,experiment_id=self.eid,hypothesis_id=self.hypothesis_id,object_name='browser')

    def _accept_binding(self, asm, bindings) -> None:
        """The hypothesis exists, its one binding is supported and its session is live."""
        kind = self.kind
        if self.hypothesis_id not in {h.id for h in getattr(asm, 'chaining_hypotheses', [])}:
            raise _Blocked('existing semantic hypothesis required')
        if len(bindings) != 1 or kind not in ex.BROWSER_KINDS:
            raise _Blocked('one explicit supported browser binding required')
        allowed = {'mechanism','hypothesis_id','session_ref'} | ({'route','location','parameter'} if kind == ex.BROWSER_HASH else {'write_capture','pointer','consumer_url'})
        if set(bindings[0]) - allowed:
            raise _Blocked('unsupported browser binding fields')
        self.binding = dict(bindings[0])
        self.session_ref = self.binding.get('session_ref', '')
        self.session = self.run_context.sessions.get(self.session_ref)
        if self.session is None or self.session.health == 'expired':
            raise _Blocked('registered nonexpired browser session required')

    def _route(self) -> str:
        """The consumer route, checked, hashed and stored sanitized on the binding."""
        from harness import security
        binding = self.binding
        route = binding.get('route', '') if self.kind == ex.BROWSER_HASH else binding.get('consumer_url', '')
        if not isinstance(route, str) or urlsplit(route).scheme not in ('http','https') or urlsplit(route).username is not None:
            raise _Blocked('explicit HTTP consumer route required')
        self.urls = [route]
        binding['route_sha256'] = hashlib.sha256(route.encode()).hexdigest()
        binding['route' if self.kind == ex.BROWSER_HASH else 'consumer_url'] = security.sanitize_text(route)
        return route

    def _hash_phases(self, route: str) -> list:
        parsed = urlsplit(route)
        fragment_path, separator, query = parsed.fragment.partition('?')
        pairs = parse_qsl(query, keep_blank_values=True)
        parameter = self.binding.get('parameter')
        if self.binding.get('location') != 'fragment_query' or not fragment_path or not separator or sum(k == parameter for k,v in pairs) != 1:
            raise _Blocked('existing unique fragment-query parameter required')
        phases = []
        public_base = ex._browser_url_base(route)
        for phase in (ex.BASELINE, ex.ATTACK, ex.CONTROL):
            url = public_base + '{{browser_url_suffix_' + phase + '}}'
            phases.append((WorkflowStep(phase,'GET',url,self.session_ref,action='browser_visit', observation_marker='{{browser_marker_'+phase+'}}'),))
        return phases

    def _stored_phases(self, route: str, gate) -> list:
        """A plant (the observed JSON write) and a consumer visit per phase, the write pinned."""
        from harness import security
        write = self._write_capture(gate)
        if urlsplit(write.url).username is not None:
            raise _Blocked('credential-bearing write URL unsupported')
        self.urls.append(write.url)
        # Pin the actual captured write binding for applicability; credentials omitted.
        self.binding['write'] = {'method':write.method.upper(),'url_sha256':hashlib.sha256(write.url.encode()).hexdigest(),'url':security.sanitize_text(write.url),
                                 'body_sha256':hashlib.sha256((write.request_body or '').encode()).hexdigest()}
        phases = []
        previous: tuple = ()
        for phase in (ex.BASELINE, ex.ATTACK, ex.CONTROL):
            plant = 'plant_' + phase
            body = '{{browser_body_' + phase + '}}'
            phases.append((WorkflowStep(plant,write.method.upper(),ex._browser_url_base(write.url)+'{{browser_write_suffix}}',self.session_ref,
                body_template=body,prerequisites=previous,content_type='application/json',require_success=True),
                WorkflowStep(phase,'GET',ex._browser_url_base(route)+'{{browser_consumer_suffix}}',self.session_ref,prerequisites=(plant,),action='browser_visit',observation_marker='{{browser_marker_'+phase+'}}')))
            previous = (phase,)
        return phases

    def _write_capture(self, gate):
        """The declared write capture: permitted, a JSON write, with a string at the pointer."""
        run_context, binding = self.run_context, self.binding
        if not gate.allow_mutating_replay:
            raise _Blocked('stored writes require mutating permission')
        ceiling = getattr(gate, 'mutating_ceiling_by_check', {}).get('browser_stored_experiment', 0)
        if ceiling < 3:
            raise _Blocked('explicit browser_stored_experiment mutating ceiling of at least 3 required')
        captures = (run_context.experiment_context or {}).get('captured', ())
        index = binding.get('write_capture')
        if isinstance(index,bool) or not isinstance(index,int) or not 0 <= index < len(captures):
            raise _Blocked('existing write capture index required')
        try:
            write = ex._browser_capture(run_context,index)
        except (ValueError,TypeError,KeyError,IndexError):
            raise _Blocked("valid observed write capture required") from None
        if write.method.upper() not in ('POST','PUT','PATCH'):
            raise _Blocked('stored mechanism supports JSON POST/PUT/PATCH only')
        headers = {str(k).lower():v for k,v in (write.request_headers or {}).items()}
        if 'application/json' not in str(headers.get('content-type','')).lower():
            raise _Blocked('observed JSON write content type required')
        try:
            data = json.loads(write.request_body or '')
            pointer = binding.get('pointer','')
            if not isinstance(pointer,str) or not pointer.startswith('/'):
                raise ValueError('pointer')
            tokens = [t.replace('~1','/').replace('~0','~') for t in pointer[1:].split('/')]
            container = data
            for token in tokens[:-1]:
                container = container[ex._array_index(token)] if isinstance(container,list) else container[token]
            key = ex._array_index(tokens[-1]) if isinstance(container,list) else tokens[-1]
            if not isinstance(container[key],str):
                raise ValueError('existing string')
            json.dumps(data)
        except (ValueError,TypeError,KeyError,IndexError):
            raise _Blocked('existing JSON string pointer required') from None
        return write


async def run(plan, run_context):
    """experiment._run_browser_experiment's body: plant (stored) and visit baseline,
    attack and escaped control under one case, then judge and persist the proof."""
    from harness import store
    a,b = secrets.randbelow(800)+100, secrets.randbelow(800)+100
    markers = {phase:'av_'+secrets.token_hex(12)+':'+phase+':' for phase in (ex.BASELINE,ex.ATTACK,ex.CONTROL)}
    def payload(phase):
        return '<img src=x onerror="alert(\'' + markers[phase] + "'+(" + str(a) + '*' + str(b) + '))">'
    raw = {ex.BASELINE:'baseline_'+markers[ex.BASELINE], ex.ATTACK:payload(ex.ATTACK), ex.CONTROL:html.escape(payload(ex.CONTROL),quote=True)}
    values = _phase_values(plan, run_context, raw, markers)
    case = ex._browser_case(plan,run_context)
    wf = _pinned_workflow(plan, run_context, case, values, raw)
    result = await ex.execute_workflow(wf,run_context,initial_values=values,
        capability='browser_stored_experiment' if plan.kind == ex.BROWSER_STORED else plan.kind)
    observations = {s.step_id:s for s in result.steps if s.step_id in (ex.BASELINE,ex.ATTACK,ex.CONTROL)}
    arts = {phase:observations[phase].artifact_id for phase in observations}
    verdict, reason = _verdict(result, observations, arts, markers, markers[ex.ATTACK]+str(a*b))
    from harness.store import stored_proof_artifacts_resolve
    if verdict in (Verdict.CONFIRMED,Verdict.CONTROLLED_NEGATIVE) and not stored_proof_artifacts_resolve({'case':case.to_dict(),'baseline_artifact_id':arts.get(ex.BASELINE,''),'attack_artifact_id':arts.get(ex.ATTACK,''),'control_artifact_ids':[arts.get(ex.CONTROL,'')]}):
        verdict,reason = Verdict.INCONCLUSIVE,'durable browser evidence unavailable'
    control_verified = (any(s.step_id == 'plant_control' and s.status == StepStatus.PASSED for s in result.steps)
                        and ex.CONTROL in observations and observations[ex.CONTROL].status == StepStatus.PASSED
                        and observations[ex.CONTROL].observation.get('marker_present',False))
    cleanup = ('none declared; final stored state is escaped control' if control_verified else
               'none declared; escaped control state unverified') if plan.kind == ex.BROWSER_STORED else 'none declared'
    proof = ProofRecord('',case,plan.kind,verdict,validator_version='1',
        baseline_artifact_id=arts.get(ex.BASELINE,''),attack_artifact_id=arts.get(ex.ATTACK,''),
        control_artifact_ids=(arts[ex.CONTROL],) if arts.get(ex.CONTROL) else (),
        expected_invariant=plan.assertions,observed_result=reason,limitation='cleanup: '+cleanup,
        executed=any(s.executed for s in result.steps))
    ok,why = store.persist_proof_record(proof)
    outcome = ex.CONFIRMED if verdict == Verdict.CONFIRMED else ex.NEGATIVE if verdict == Verdict.CONTROLLED_NEGATIVE else ex.INCONCLUSIVE
    if not ok:
        outcome,reason = ex.INCONCLUSIVE,'proof persistence failed: '+why
    return ex.ExperimentOutcome(outcome,reason,proof,ok,result,case,{},cleanup)


def _phase_values(plan, run_context, raw: dict, markers: dict) -> dict:
    """The workflow's initial values: each phase's input (URL- or JSON-escaped), its
    marker, and the route suffix the visits use (rechecked against the compiled route)."""
    values = {'browser_'+phase: (quote(value,safe='') if plan.kind == ex.BROWSER_HASH else json.dumps(value)[1:-1])
              for phase,value in raw.items()}
    private = ex._browser_private_binding(plan,run_context)
    route = private['route' if plan.kind == ex.BROWSER_HASH else 'consumer_url']
    values.update({'browser_marker_'+phase:marker for phase,marker in markers.items()})
    if plan.kind == ex.BROWSER_HASH:
        prefix, query = route.split('#',1)[1].split('?',1)
        for phase in (ex.BASELINE,ex.ATTACK,ex.CONTROL):
            pairs = query.split('&')
            replaced = [pair.split('=',1)[0]+'='+quote(raw[phase],safe='') if unquote_plus(pair.split('=',1)[0]) == private['parameter'] else pair for pair in pairs]
            values['browser_url_suffix_'+phase] = ('?'+route.split('#',1)[0].split('?',1)[1] if '?' in route.split('#',1)[0] else '')+'#'+prefix+'?'+'&'.join(replaced)
    else:
        values['browser_consumer_suffix'] = route[len(ex._browser_url_base(route)):]
    return values


def _pinned_workflow(plan, run_context, case, values: dict, raw: dict):
    """The plan's workflow under `case`, each plant's body the pinned write capture
    with the phase's input at the pointer (its value added to `values`)."""
    wf = plan.to_workflow(case.case_id)
    # The three plants share this exact case; policy cannot be reset by a phase label.
    steps=[]
    for step in wf.steps:
        if step.action == 'http':
            phase=step.id.removeprefix('plant_')
            capture = ex._browser_capture(run_context,plan.binding['write_capture'])
            pin = plan.binding['write']
            if (capture.method.upper() != pin['method'] or hashlib.sha256(capture.url.encode()).hexdigest() != pin['url_sha256'] or
                    hashlib.sha256((capture.request_body or '').encode()).hexdigest() != pin['body_sha256']):
                raise ValueError('declared write capture changed after compilation')
            values['browser_write_suffix'] = capture.url[len(ex._browser_url_base(capture.url)):]
            data=json.loads(capture.request_body)
            container=data
            tokens=[t.replace('~1','/').replace('~0','~') for t in plan.binding['pointer'][1:].split('/')]
            for token in tokens[:-1]:
                container=container[ex._array_index(token)] if isinstance(container,list) else container[token]
            key=ex._array_index(tokens[-1]) if isinstance(container,list) else tokens[-1]
            container[key]=raw[phase]
            name='browser_body_'+phase
            values[name]=json.dumps(data)
            step=replace(step,body_template='{{'+name+'}}')
        steps.append(replace(step,case_ref=case.case_id))
    return replace(wf,steps=tuple(steps))


def _verdict(result, observations: dict, arts: dict, markers: dict, expected: str):
    """CONFIRMED when the computed nonce ran only in the attack visit, CONTROLLED_NEGATIVE
    when no visit ran input; otherwise INCONCLUSIVE with the reason."""
    verdict,reason = Verdict.INCONCLUSIVE,'required browser writes/visits incomplete'
    if result.complete and len(arts) == 3 and len(set(arts.values())) == 3 and all(observations[p].observation.get('marker_present') for p in (ex.BASELINE,ex.ATTACK,ex.CONTROL)):
        dialogs = {phase:observations[phase].observation.get('dialogs',[]) for phase in observations}
        console = {phase:[text for text in observations[phase].observation.get('console',[]) if markers[phase] in text] for phase in observations}
        attack = dialogs[ex.ATTACK] == ['alert:'+expected] or (not dialogs[ex.ATTACK] and console[ex.ATTACK] == [expected])
        silent_controls = not dialogs[ex.BASELINE] and not dialogs[ex.CONTROL] and not console[ex.BASELINE] and not console[ex.CONTROL]
        if silent_controls and attack:
            verdict,reason = Verdict.CONFIRMED,'computed nonce executed only in attack visit'
        elif not any(dialogs.values()) and not any(console.values()):
            verdict,reason = Verdict.CONTROLLED_NEGATIVE,'all three observations completed without input execution'
        else:
            reason = 'unmatched or control browser signal; execution boundary inconclusive'
    return verdict, reason
