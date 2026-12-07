import socket
import sys
import time
import unittest
from threading import Event, Timer
from boundedproc import ProcessCancelled
from probe_ipc import receive
from scanner import run

class ProbeCancellationTests(unittest.TestCase):
    def test_ipc_cancel_while_waiting(self):
        a,b=socket.socketpair()
        event=Event()
        timer=Timer(.1,event.set)
        timer.start()
        try:
            start=time.monotonic()
            with self.assertRaises(InterruptedError):
                receive(a,1024,start+10,cancel=event.is_set)
            self.assertLess(time.monotonic()-start,2)
        finally:
            timer.cancel()
            a.close()
            b.close()

    def test_scanner_subprocess_cancel(self):
        event=Event()
        timer=Timer(.1,event.set)
        timer.start()
        try:
            start=time.monotonic()
            with self.assertRaises(ProcessCancelled):
                run([sys.executable,"-c","import time; time.sleep(30)"],cancel=event.is_set)
            self.assertLess(time.monotonic()-start,2)
        finally:
            timer.cancel()
