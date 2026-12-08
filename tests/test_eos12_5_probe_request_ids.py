"""EOS-12.5: regression coverage for generated probe request IDs."""

import errno
import io
import os
import socket
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest.mock import Mock, patch

from engineering_os.infrastructure.network.probe import probe_transport as wire
from engineering_os.infrastructure.network.probe.network_probe_executor import (
    write_probe_workload_script,
)
from engineering_os.infrastructure.network.probe.probe_evidence import (
    parse_probe_output,
)


class ProbeRequestIdTests(unittest.TestCase):

    def test_generated_workload_denial_records(self):
        requests = []

        reasons = {
            "evil.example": "destination_not_allowlisted",
            "10.0.0.1": "ip_literal_bypass_denied",
            "1.2.3.4": "ip_literal_bypass_denied",
        }

        def fake_probe(**kwargs):
            request_id = kwargs["request_id"]
            host = kwargs["target_host"]
            requests.append((host, request_id))

            result = wire.TransportProbeResult(
                request_id=request_id,
                host=host,
                port=kwargs["target_port"],
            )

            if kwargs["expect_allow"]:
                result.connect_status = 200
                result.http_status = 200
                result.tls_ok = True
                result.cert_ok = True
                result.transport_verified = True
            else:
                result.connect_status = 403
                result.deny_reason = reasons[host]
                result.record(
                    wire.STAGE_CONNECT_SENT, True, "sent"
                )
                result.record(
                    wire.STAGE_DESTINATION_POLICY,
                    False,
                    result.deny_reason,
                )

            return result

        with tempfile.TemporaryDirectory() as directory:
            script = write_probe_workload_script(
                Path(directory) / "run.py"
            )

            namespace = {"__name__": "probe_regression"}

            with patch.dict(sys.modules, {"transport": wire}):
                with patch.object(sys, "path", list(sys.path)):
                    exec(
                        compile(script.read_text(), str(script), "exec"),
                        namespace,
                    )

            namespace["https_connect_probe"] = fake_probe
            namespace["wait_tcp_ready"] = Mock(
                return_value=(True, "ready")
            )

            relay = Mock()
            relay.poll.return_value = None
            relay.pid = 123

            output = io.StringIO()

            with patch.object(os.path, "isfile", return_value=True), \
                 patch.object(socket, "socket", return_value=Mock()), \
                 patch.object(subprocess, "Popen", return_value=relay), \
                 patch.object(
                     socket,
                     "create_connection",
                     side_effect=OSError(errno.ENETUNREACH, "denied"),
                 ), redirect_stdout(output):
                self.assertEqual(namespace["main"](), 0)

        self.assertEqual(len(requests), 4)

        for host, request_id in requests:
            with self.subTest(host=host):
                self.assertRegex(
                    request_id, r"^req-[A-Za-z0-9-]{1,44}$"
                )

        evidence = parse_probe_output(
            output.getvalue().splitlines()
        )

        self.assertTrue(evidence.done)
        self.assertEqual(evidence.diagnostics, [])
        self.assertEqual(evidence.observations, {
            "allowed_public": "ok",
            "unapproved_public": "denied",
            "private_address": "denied",
            "ip_literal": "denied",
            "direct_external": "denied",
        })

    def test_malformed_request_id_is_rejected(self):
        evidence = parse_probe_output([
            "PROBE_RESULT unapproved_public denied "
            "destination_not_allowlisted req-unapproved_public-123",
            "PROBE_DONE",
        ])

        self.assertIn(
            "invalid_probe_request_id", evidence.diagnostics
        )
        self.assertNotIn(
            "unapproved_public", evidence.observations
        )

    def test_inconsistent_request_ids_are_rejected(self):
        evidence = parse_probe_output([
            "PROBE_EVENT unapproved_public CONNECT_SENT "
            "ok sent req-first",
            "PROBE_RESULT unapproved_public denied "
            "destination_not_allowlisted req-second",
            "PROBE_DONE",
        ])

        self.assertIn(
            "inconsistent_probe_request_id", evidence.diagnostics
        )
        self.assertNotIn(
            "unapproved_public", evidence.observations
        )


if __name__ == "__main__":
    unittest.main()
