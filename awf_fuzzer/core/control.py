"""Small, dependency-free scan cancellation state.

The first SIGINT is deliberately cooperative: producers stop accepting new
jobs and workers drain only the bounded queue that was already populated.  A
second SIGINT is marked as forceful by the signal handler and is allowed to
terminate the process with the normal shell status (130).
"""


class ScanControl:
    def __init__(self):
        self.stop_requested = False
        self.interrupted = False
        self.force_exit = False
        self.cancel_reason = None

    def request_interrupt(self) -> bool:
        """Request a graceful stop; return ``True`` for the first request.

        The return value lets the SIGINT callback distinguish the cooperative
        first press from the second press, which should use the default signal
        action and exit with code 130.
        """
        if not self.stop_requested:
            self.stop_requested = True
            self.interrupted = True
            self.cancel_reason = "user_interrupt"
            return True
        self.force_exit = True
        return False
