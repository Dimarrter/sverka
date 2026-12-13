import logging
import sys
import unittest

from runner_diagnostic import RunnerDiagnostic


class RunnerLogTest(unittest.TestCase):
    def test_delayed_error(self):
        try:
            raise ValueError("private-value")
        except ValueError:
            record = logging.LogRecord("runner", logging.ERROR, __file__, 1,
                                       "detail %s", ("private-value",), sys.exc_info(),
                                       sinfo="private-value")
        formatter = logging.Formatter()
        formatter.format(record)
        RunnerDiagnostic().filter(record)
        output = formatter.format(record)
        self.assertNotIn("private-value", output)
        self.assertIn("ValueError", output)
        self.assertIn("test_runner_log.py", output)

    def test_plain_error(self):
        record = logging.LogRecord("runner", logging.ERROR, __file__, 1,
                                   "status %s", (503,), None)
        RunnerDiagnostic().filter(record)
        self.assertEqual(record.getMessage(), "status 503")
