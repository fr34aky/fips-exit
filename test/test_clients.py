"""The client list, as `fips-exit add` writes it and the script reads it.

    python3 -I -m unittest discover -s test

Standard library only. The list is a file in a directory of the test's own;
nothing is applied (`apply` is replaced), so no command reaches the system.
"""

import contextlib
import importlib.machinery
import importlib.util
import io
import ipaddress
import os
import tempfile
import unittest
import unittest.mock

HERE = os.path.dirname(os.path.abspath(__file__))
_loader = importlib.machinery.SourceFileLoader("fips_exit_clients", os.path.join(HERE, "..", "fips-exit"))
_spec = importlib.util.spec_from_loader("fips_exit_clients", _loader)
x = importlib.util.module_from_spec(_spec)
_loader.exec_module(x)

ONE = "fd11:2233:4455:6677::1"
TWO = "fd99:8877:6655:4433::2"


class ClientList(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.dir.cleanup)
        for name, value in (("DIR", self.dir.name), ("CLIENTS", os.path.join(self.dir.name, "clients"))):
            patch = unittest.mock.patch.object(x, name, value)
            patch.start()
            self.addCleanup(patch.stop)
        patch = unittest.mock.patch.object(x, "apply", lambda: None)
        patch.start()
        self.addCleanup(patch.stop)

    def add(self, who, name):
        """What `add` says: None when it added, else why not."""
        try:
            with contextlib.redirect_stdout(io.StringIO()):
                x.cmd_add(who, name)
        except SystemExit as refused:
            return str(refused.code)
        return None

    def text(self):
        with open(x.CLIENTS) as file:
            return file.read()

    def test_a_name_that_would_make_another_line_is_refused(self):
        for name in (f"phone\n{TWO}", f"phone\r{TWO}", f"phone\x0b{TWO}", f"phone\x1c{TWO}", f"phone\x85{TWO}",
                     f"phone {TWO}", "phone # with a comment", "tab\there", "nul\x00", "bell\x07",
                     "zero​width", "right‮to left", "nb space"):
            why = self.add(ONE, name)
            self.assertIsNotNone(why, repr(name))
            self.assertIn("not a name for a client", why)
        self.assertFalse(os.path.exists(x.CLIENTS), "nothing was written")

    def test_a_name_fips_ui_sends_is_taken(self):
        # fips-ui's server checks a name against /^[A-Za-z0-9][A-Za-z0-9._-]{0,39}$/ (EXIT_NAME_RE).
        self.assertIsNone(self.add(ONE, "alice-phone_2.home"))
        self.assertIsNone(self.add(TWO, "Café laptop"))
        self.assertEqual(x.load_clients(), [(ipaddress.IPv6Address(ONE), "alice-phone_2.home"),
                                            (ipaddress.IPv6Address(TWO), "Café laptop")])

    def test_a_line_that_is_not_a_client_is_skipped_as_the_daemon_skips_it(self):
        with open(x.CLIENTS, "w") as file:
            file.write(f"# a comment\n{ONE} phone\nnot-an-address laptop\n2001:db8::1 elsewhere\n"
                       f"{TWO}\x1cjunk\n\n   # indented comment\nfd55:aaaa:bbbb:cccc::3 x\x1c{TWO}\n")
        said = io.StringIO()
        with contextlib.redirect_stderr(said):
            clients = x.load_clients()
        # The daemon splits a line at a newline only, and its words where
        # Rust does: not at \x1c, so `<TWO>\x1cjunk` is no address to it.
        self.assertEqual(clients, [(ipaddress.IPv6Address(ONE), "phone"),
                                   (ipaddress.IPv6Address("fd55:aaaa:bbbb:cccc::3"), f"x\x1c{TWO}")])
        self.assertEqual(said.getvalue().count("not a fips address, skipped"), 3, said.getvalue())
        self.assertNotIn("\x1c", said.getvalue())

    def test_a_carriage_return_does_not_end_a_line(self):
        # The daemon's lines end at \n alone (Rust's lines(), which takes a
        # \r off only before one): a lone \r is space within a line, and
        # the address after it part of the first client's name.
        with open(x.CLIENTS, "w", newline="") as file:
            file.write(f"{ONE} phone\r{TWO}\nfd55:aaaa:bbbb:cccc::3 laptop\r\n")
        self.assertEqual(x.load_clients(), [(ipaddress.IPv6Address(ONE), f"phone {TWO}"),
                                            (ipaddress.IPv6Address("fd55:aaaa:bbbb:cccc::3"), "laptop")])
        # Written back, it is still no client of its own.
        with contextlib.redirect_stdout(io.StringIO()):
            x.cmd_remove("laptop")
        lines = self.text().split("\n")
        self.assertIn(f"{ONE} phone {TWO}", lines)
        self.assertFalse(any(line.startswith(TWO) for line in lines), lines)

    def test_add_and_remove_do_not_drop_a_line_they_cannot_read(self):
        with open(x.CLIENTS, "w") as file:
            file.write(f"{ONE} phone\nfd11::zz typo\n")
        before = self.text()
        self.assertIn("correct it or take it away first", self.add(TWO, "laptop"))
        with self.assertRaises(SystemExit):
            x.cmd_remove("phone")
        self.assertEqual(self.text(), before)


if __name__ == "__main__":
    unittest.main()
