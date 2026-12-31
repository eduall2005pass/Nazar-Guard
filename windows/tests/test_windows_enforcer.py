from __future__ import annotations

import logging
import subprocess
import sys
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from service.windows_enforcer import enforce_system_dns


class WindowsEnforcerTests(unittest.TestCase):
    def test_enforce_system_dns_checks_and_sets_ipv4_and_ipv6(self) -> None:
        logger = logging.getLogger("test_windows_enforcer")
        fake_res = subprocess.CompletedProcess(args=[], returncode=0, stdout="Wi-Fi\n", stderr="")
        with mock.patch("service.windows_enforcer.subprocess.run", return_value=fake_res) as m_run:
            enforce_system_dns("127.0.0.1", logger)

        self.assertEqual(m_run.call_count, 1)
        cmd = m_run.call_args[0][0]
        ps_script = cmd[-1]
        self.assertIn("-AddressFamily IPv4", ps_script)
        self.assertIn("-AddressFamily IPv6", ps_script)
        self.assertIn("$target4 = @('127.0.0.1')", ps_script)
        self.assertIn("$target6 = @('::1')", ps_script)
        self.assertIn("Set-DnsClientServerAddress -InterfaceIndex $a.ifIndex -ServerAddresses $target4", ps_script)
        self.assertIn("Set-DnsClientServerAddress -InterfaceIndex $a.ifIndex -ServerAddresses $target6", ps_script)
        self.assertIn("ms_tcpip6", ps_script)
        self.assertIn("Clear-DnsClientCache", ps_script)

    def test_enforce_system_dns_rejects_invalid_ipv4(self) -> None:
        logger = logging.getLogger("test_windows_enforcer")
        with mock.patch("service.windows_enforcer.subprocess.run") as m_run:
            enforce_system_dns("not-an-ip", logger)
        m_run.assert_not_called()

    def test_enforce_system_dns_falls_back_to_loopback_for_invalid_ipv6(self) -> None:
        logger = logging.getLogger("test_windows_enforcer")
        fake_res = subprocess.CompletedProcess(args=[], returncode=0, stdout="", stderr="")
        with mock.patch("service.windows_enforcer.subprocess.run", return_value=fake_res) as m_run:
            enforce_system_dns("127.0.0.1", logger, bind_ipv6="bad'; Remove-Item")
        ps_script = m_run.call_args[0][0][-1]
        self.assertIn("$target6 = @('::1')", ps_script)


if __name__ == "__main__":
    unittest.main()
