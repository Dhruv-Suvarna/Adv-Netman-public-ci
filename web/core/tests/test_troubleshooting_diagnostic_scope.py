"""The isolated diagnostic worker's reach is derived from the registry (diagnostic_scope) and never uses an administrative key."""

from __future__ import annotations

from types import SimpleNamespace
from unittest import mock

from django.test import SimpleTestCase

from core import models
from core.services.management import probes
from core.services.troubleshooting import device_scope, diagnostic_scope
from core.services.troubleshooting import diagnostic_worker as worker
from core.services.troubleshooting.worker_ipc import IpcRefused


def ceos_identity(device="R1", **over):
    base = dict(account_kind=models.AccountKind.SERVICE, auth_method=models.DeviceAuthMethod.PASSWORD, account_role="network-operator",
                privilege_level=1, secret_ref=f"runtime://device-credentials/{device.lower()}-nmas-diag", ssh_key_ref="")
    return SimpleNamespace(**{**base, **over})


def path(name="R1", platform=models.Platform.ARISTA_CEOS, credential=None, address="192.168.200.1"):
    return SimpleNamespace(pk=4, endpoint_address=address, port=22, device=SimpleNamespace(name=name, platform=platform),
                           device_credential=credential)


ADMIN = SimpleNamespace(account_role="network-admin", privilege_level=15)


class IdentityContractTests(SimpleTestCase):
    def test_identity_problem_is_empty_for_the_exact_ceos_contract(self):
        self.assertEqual(worker.identity_problem(ceos_identity(), models.Platform.ARISTA_CEOS, "R1"), "")

    def test_identity_problem_refuses_a_privileged_or_foreign_identity(self):
        for bad in (None, ceos_identity(privilege_level=15), ceos_identity(account_role="network-admin"),
                    ceos_identity(secret_ref="runtime://device-credentials/r2-nmas-diag")):
            self.assertTrue(worker.identity_problem(bad, models.Platform.ARISTA_CEOS, "R1"))

    def test_privileged_path_credential_is_true_for_an_admin_key(self):
        self.assertTrue(worker.privileged_path_credential(path(credential=ADMIN)))

    def test_privileged_path_credential_is_false_without_a_credential(self):
        self.assertFalse(worker.privileged_path_credential(path()))

    def test_worker_never_falls_back_to_an_administrative_path_key(self):
        with mock.patch.object(probes, "auth_material") as fallback:
            with self.assertRaises(probes.CredentialUnavailable):
                worker._diagnostic_auth_material(path("R6", credential=ADMIN), credential_lookup=lambda d: None)  # pylint: disable=protected-access
        fallback.assert_not_called()


class DiagnosticScopeTests(SimpleTestCase):
    def test_device_row_returns_the_endpoint_and_identity_reference(self):
        with mock.patch.object(worker, "_active_path", return_value=path()), \
                mock.patch.object(diagnostic_scope, "_identity", return_value=ceos_identity()):
            row = diagnostic_scope.device_row("R1")
        self.assertEqual(row, {"device": "R1", "eligible": True, "path_id": "MPATH-4", "address": "192.168.200.1", "port": 22,
                               "credential_refs": ["runtime://device-credentials/r1-nmas-diag"]})

    def test_device_row_without_an_approved_path_is_not_eligible(self):
        with mock.patch.object(worker, "_active_path", side_effect=IpcRefused("NO_APPROVED_MANAGEMENT_PATH")):
            self.assertEqual(diagnostic_scope.device_row("R8"), {"device": "R8", "eligible": False, "reason": "NO_APPROVED_MANAGEMENT_PATH"})

    def test_device_row_with_only_an_admin_key_is_not_eligible(self):
        with mock.patch.object(worker, "_active_path", return_value=path("R6", credential=ADMIN, address="10.254.251.2")), \
                mock.patch.object(diagnostic_scope, "_identity", return_value=None):
            row = diagnostic_scope.device_row("R6")
        self.assertEqual((row["eligible"], row["reason"]), (False, "NO_LEAST_PRIVILEGE_DIAGNOSTIC_IDENTITY"))

    def test_device_row_of_an_unresolvable_device_is_not_eligible(self):
        with mock.patch.object(worker, "_active_path", side_effect=RuntimeError("db")):
            self.assertEqual(diagnostic_scope.device_row("R9")["reason"], "PATH_UNRESOLVABLE:RuntimeError")

    def test_scope_returns_targets_of_every_eligible_in_scope_device(self):
        rows = {"R1": {"device": "R1", "eligible": True, "address": "192.168.200.1", "port": 22,
                       "credential_refs": ["runtime://device-credentials/r1-nmas-diag"]},
                "R9": {"device": "R9", "eligible": True, "address": "10.9.9.9", "port": 22,
                       "credential_refs": ["runtime://device-credentials/r9-nmas-diag"]},
                "R8": {"device": "R8", "eligible": False, "reason": "NO_APPROVED_MANAGEMENT_PATH"}}
        with mock.patch.object(device_scope, "devices", return_value=("R1", "R8", "R9")), \
                mock.patch.object(diagnostic_scope, "device_row", side_effect=rows.get):
            doc = diagnostic_scope.scope()
        self.assertEqual((doc["schema"], doc["targets"], doc["credential_refs"]),
                         (diagnostic_scope.SCHEMA, ["10.9.9.9", "192.168.200.1"],
                          ["runtime://device-credentials/r1-nmas-diag", "runtime://device-credentials/r9-nmas-diag"]))
        with mock.patch.object(device_scope, "devices", return_value=("R1", "R8")), \
                mock.patch.object(diagnostic_scope, "device_row", side_effect=rows.get):
            self.assertEqual(diagnostic_scope.scope()["targets"], ["192.168.200.1"])          # a removed device loses reach

    def test_identity_returns_the_nmas_diag_row(self):
        with mock.patch.object(models.DeviceCredential.objects, "filter") as rows:
            rows.return_value.first.return_value = "ROW"
            self.assertEqual(diagnostic_scope._identity(SimpleNamespace(name="R1")), "ROW")  # pylint: disable=protected-access
        rows.assert_called_once_with(device_name="R1", username="nmas-diag")


class DiagnosticScopeCommandTests(SimpleTestCase):
    def test_command_handle_returns_the_scope_document_as_json(self):
        import io
        import json

        from django.core.management import call_command

        doc = {"schema": diagnostic_scope.SCHEMA, "devices": [], "targets": [], "credential_refs": []}
        out = io.StringIO()
        with mock.patch.object(diagnostic_scope, "scope", return_value=doc):
            call_command("nmas_ts_diagnostic_scope", stdout=out)
        self.assertEqual(json.loads(out.getvalue()), doc)

    def test_scope_without_eligible_devices_has_no_targets(self):
        with mock.patch.object(device_scope, "devices", return_value=("R8",)), \
                mock.patch.object(diagnostic_scope, "device_row", return_value={"device": "R8", "eligible": False, "reason": "NO_APPROVED_MANAGEMENT_PATH"}):
            doc = diagnostic_scope.scope()
        self.assertEqual((doc["targets"], doc["credential_refs"]), ([], []))
