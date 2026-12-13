import logging
import sys
from pathlib import Path


class RunnerDiagnostic(logging.Filter):
    def filter(self, record):
        info = record.exc_info
        error = info[1] if info and info[1] is not None else sys.exc_info()[1]
        if record.levelno >= logging.ERROR and error is not None:
            tb = error.__traceback__
            while tb and tb.tb_next:
                tb = tb.tb_next
            location = ""
            if tb:
                code = tb.tb_frame.f_code
                location = f" {Path(code.co_filename).name}:{tb.tb_lineno} {code.co_name}"
            status = getattr(error, "status_code", None)
            if isinstance(status, int) and 100 <= status <= 599:
                location += f" (HTTP {status})"
            record.msg = f"Ошибка получения событий: {type(error).__name__}{location}"
            record.args = ()
            record.exc_info = record.exc_text = record.stack_info = None
        return True
