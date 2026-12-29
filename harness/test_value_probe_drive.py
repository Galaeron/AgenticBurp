"""code_eval, argument_option and page_directives through investigate_engagement's coverage drive:
one verdict per input when they are on, no request when they are off."""
import unittest
from urllib.parse import parse_qsl

from harness import test_param_dispatch_caller as caller
from harness.coverage_model import CellStatus
from harness.testing_fixtures import value_engines as engines
from harness.testing_fixtures.loopback_app import LoopbackApp

LEGS = {"code_eval": "AV-CODE-EVAL-01", "argument_option": "AV-ARG-OPTION-01", "page_directives": "WSTG-INJT-08"}


def _shop(method, path, headers, body):
    """`expr` is evaluated and `note` is read for includes; `name` is text."""
    fields = dict(parse_qsl(body, keep_blank_values=True))
    try:
        shown = engines.evaluate("js", f"'{fields.get('expr', '')}'")
    except engines.BadSource:
        return 500, {}, "<p>error</p>"
    return 200, {}, f"<p>{shown}</p>{engines.includes(fields.get('note', ''))}<i>{fields.get('name', '')}</i>"


class DriveTests(caller._LoopbackDrive):
    def drive(self, on):
        """(status by leg and input, the values the application was sent)."""
        settings = {n: {"enabled": on, "timeout": 0.1, "max_requests_per_input": 12, "max_inputs": 20} for n in LEGS}
        with LoopbackApp(_shop) as app:
            self.base = app.base
            _matrix, _key, cases = self._run(
                "/page", "expr=lamp&note=tea&name=ann", disable=("ssti", "open_redirect"), case_budget=40,
                validators_cfg={**settings, "mutating_ceiling_by_check": dict.fromkeys(LEGS, 20)})
        return ({leg: {name: r.status for name, r in cases(check).items()} for leg, check in LEGS.items()},
                [body for method, _path, body in app.sent if method == "POST"])

    def test_on_each_input_gets_its_own_verdict(self):
        status, sent = self.drive(True)
        self.assertEqual(status["code_eval"]["expr"], CellStatus.CONFIRMED)
        self.assertEqual(status["page_directives"]["note"], CellStatus.CONFIRMED)
        for leg, name in (("code_eval", "note"), ("code_eval", "name"), ("page_directives", "expr"),
                          ("page_directives", "name")):
            self.assertNotEqual(status[leg][name], CellStatus.CONFIRMED, (leg, name))
        # No input here has any sign of a program behind it.
        self.assertNotIn(CellStatus.CONFIRMED, status["argument_option"].values())
        self.assertFalse([body for body in sent if "version" in body])

    def test_off_nothing_is_sent(self):
        status, sent = self.drive(False)
        self.assertEqual(sent, [])
        for leg in LEGS:
            self.assertFalse({CellStatus.CONFIRMED, CellStatus.NOT_DETECTED} & set(status[leg].values()), leg)


if __name__ == "__main__":
    unittest.main()
