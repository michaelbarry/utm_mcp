import asyncio
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client
from mcp.server.fastmcp.exceptions import ToolError

import utm_mcp


class UTM5Tests(unittest.IsolatedAsyncioTestCase):
    async def test_tools_over_stdio(self):
        with tempfile.TemporaryDirectory() as directory:
            fake = Path(directory) / "utmctl"
            calls = Path(directory) / "calls.jsonl"
            fake.write_text(f"#!{sys.executable}\n" + '''
import json
from pathlib import Path
import sys
import time

args = sys.argv[1:]
with Path(__file__).with_name('calls.jsonl').open('a') as stream:
    print(json.dumps(args), file=stream)
if args == ['version']:
    print('5.0.9')
elif args[:2] == ['snapshot', 'list']:
    result = {
        'empty': '[]', 'malformed': 'not json', 'wrong shape': '[{}]',
        'old': 'Error: Unknown subcommand \\'snapshot\\'',
    }.get(args[-1])
    if args[-1] == 'old':
        sys.exit(result)
    print(result if result is not None else json.dumps([
        {'id': 'snapshot-id', 'name': 'Before update', 'dataMissing': False},
    ]))
elif args[:2] == ['snapshot', 'create']:
    if args[-1] == 'slow':
        time.sleep(10)
    print('Assigned name')
elif args[:2] == ['snapshot', 'restore'] and '--snapshot=missing' in args:
    sys.exit('Snapshot not found.')
elif args[:2] == ['snapshot', 'rename']:
    print('Renamed')
elif '--provision-password-stdin' in args:
    password = sys.stdin.read()
    if password != '  guest-secret  \\n':
        sys.exit('Unexpected stdin')
    sys.exit('Guest refused password: ' + password)
''')
            fake.chmod(0o700)
            server = StdioServerParameters(command=sys.executable, args=[
                "-c", "import sys, utm_mcp; utm_mcp.UTMCTL_PATH = sys.argv[1]; "
                "utm_mcp._SNAPSHOT_MUTATION_TIMEOUT = 1; utm_mcp.main()", str(fake),
            ])
            with tempfile.TemporaryFile(mode="w+") as logs:
                async with stdio_client(server, errlog=logs) as (read, write):
                    async with ClientSession(read, write) as session:
                        await session.initialize()
                        tools = {tool.name: tool for tool in (await session.list_tools()).tools}
                        self.assertTrue(tools["utm_list_snapshots"].annotations.readOnlyHint)
                        for name in ("restore_snapshot", "overwrite_snapshot", "delete_snapshot", "discard_state"):
                            self.assertTrue(tools[f"utm_{name}"].annotations.destructiveHint)

                        async def call(tool_name, identifier=None, **params):
                            arguments = {} if identifier is None else {"params": dict(identifier=identifier, **params)}
                            return await asyncio.wait_for(session.call_tool(f"utm_{tool_name}", arguments), timeout=5)

                        vm = "-VM 'test'"
                        result = await call("list_snapshots", vm)
                        self.assertEqual(result.structuredContent["snapshots"][0]["id"], "snapshot-id")
                        self.assertEqual((await call("list_snapshots", "empty")).structuredContent, {"snapshots": []})
                        for target, error in (("malformed", "invalid snapshot JSON"), ("wrong shape", "IDs and names"), ("old", "requires UTM 5.0")):
                            result = await call("list_snapshots", target)
                            self.assertTrue(result.isError)
                            self.assertIn(error, result.content[0].text)
                        for operation, params in (
                            ("create_snapshot", {"name": "-Before update"}),
                            ("create_snapshot", {}),
                            ("restore_snapshot", {"snapshot": "snapshot-id"}),
                            ("overwrite_snapshot", {"snapshot": "Before update"}),
                            ("rename_snapshot", {"snapshot": "snapshot-id", "name": "-Renamed"}),
                            ("delete_snapshot", {"snapshot": "snapshot-id"}),
                            ("scan_snapshots", {}),
                        ):
                            self.assertFalse((await call(operation, vm, **params)).isError, operation)
                        for confirmation in ({}, {"confirm": False}, {"confirm": "true"}):
                            result = await call("discard_state", vm, **confirmation)
                            self.assertTrue(result.isError)
                        result = await call("discard_state", vm, confirm=True)
                        self.assertFalse(result.isError)
                        self.assertIn("Verify guest readiness", result.content[0].text)
                        result = await call("restore_snapshot", vm, snapshot="missing")
                        self.assertTrue(result.isError)
                        self.assertIn("Snapshot not found", result.content[0].text)
                        result = await call("create_snapshot", "slow")
                        self.assertTrue(result.isError)
                        self.assertIn("before retrying", result.content[0].text)
                        result = await call("provision_macos_guest", vm, username="testuser", password="  guest-secret  ",
                                            full_name="Guest User", auto_login=True, enable_ssh=True)
                        self.assertTrue(result.isError)
                        self.assertIn("[redacted]", result.content[0].text)
                        self.assertNotIn("guest-secret", result.content[0].text)
                        self.assertEqual((await call("get_version")).content[0].text, "5.0.9")
                        await call("start_vm", "Existing VM", disposable=True)
                        await call("suspend_vm", "Existing VM", save_state=True)
                        await call("get_ip_address", "Existing VM")
                        await call("connect_usb", "Existing VM", device="05AC:12A8")
                        await session.call_tool("utm_disconnect_usb", {"params": {"device": "4"}})
                logs.seek(0)
                self.assertNotIn("guest-secret", logs.read())

            args = [json.loads(line) for line in calls.read_text().splitlines()]
            self.assertIn(["snapshot", "list", "--json", "--", vm], args)
            self.assertIn(["snapshot", "create", "--name=-Before update", "--", vm], args)
            self.assertIn(["snapshot", "create", "--", vm], args)
            self.assertIn(["snapshot", "rename", "--snapshot=snapshot-id", "--to=-Renamed", "--", vm], args)
            self.assertIn(["snapshot", "overwrite", "--snapshot=Before update", "--", vm], args)
            self.assertEqual([call for call in args if call[0] == "discard-state"], [["discard-state", "--", vm]])
            self.assertIn(["start", "--provision-username=testuser", "--provision-password-stdin",
                           "--provision-full-name=Guest User", "--provision-auto-login", "--provision-ssh", "--", vm], args)
            self.assertNotIn("guest-secret", calls.read_text())
            self.assertIn(["start", "Existing VM", "--disposable"], args)
            self.assertIn(["suspend", "--hide", "Existing VM", "--save-state"], args)
            self.assertIn(["ip-address", "--hide", "Existing VM"], args)
            self.assertIn(["usb", "connect", "Existing VM", "05AC:12A8"], args)
            self.assertIn(["usb", "disconnect", "4"], args)

    async def test_suspend_with_disk_save_has_a_longer_timeout(self):
        with patch.object(utm_mcp, "_run_utmctl", return_value="") as cli:
            await utm_mcp.utm_suspend_vm(utm_mcp.SuspendVmInput(identifier="Debian", save_state=True))
            cli.assert_awaited_once_with("suspend", "Debian", "--save-state", timeout=utm_mcp._SUSPEND_SAVE_TIMEOUT)
            self.assertGreater(utm_mcp._SUSPEND_SAVE_TIMEOUT, utm_mcp._UTMCTL_TIMEOUT)

    async def test_applescript_arguments_and_results(self):
        uuid = "00000000-0000-4000-8000-00000000000A"
        vm = utm_mcp.VmUuidInput(identifier=uuid.lower())
        vlan = utm_mcp.QemuVlanInput(identifier=uuid, interface=2, ipv4_subnet="192.0.2.0/24",
                                     isolate_from_host=False)
        with patch.object(utm_mcp, "_run_process", return_value="") as process:
            await utm_mcp.utm_reload_configuration(vm)
            self.assertEqual(process.call_args.args[0], [
                "/usr/bin/osascript", "-e", utm_mcp._RELOAD_CONFIGURATION, "--", uuid,
            ])
            await utm_mcp.utm_update_qemu_vlan(vlan)
            self.assertEqual(process.call_args.args[0][3:], ["--", uuid, "2", "192.0.2.0/24", "", "", "", "false"])
            with self.assertRaisesRegex(ToolError, "at least one VLAN setting"):
                await utm_mcp.utm_update_qemu_vlan(utm_mcp.QemuVlanInput(identifier=uuid))
            await utm_mcp.utm_install_macos(vm)
            self.assertEqual(process.call_args.args[0][2:], [utm_mcp._INSTALL_MACOS, "--", uuid])
            process.return_value = "true\t0,5"
            self.assertEqual(await utm_mcp.utm_get_macos_install_progress(vm), {"installing": True, "progress": 0.5})
            process.return_value = "false\t2"
            with self.assertRaisesRegex(ToolError, "unexpected macOS installation progress"):
                await utm_mcp.utm_get_macos_install_progress(vm)
            process.return_value = uuid.lower()
            name = 'macOS "Test"'
            self.assertEqual(await utm_mcp.utm_create_macos_vm(utm_mcp.CreateMacVmInput(name=name)), {"identifier": uuid})
            self.assertEqual(process.call_args.args[0][3:], ["--", name, "8192", "65536", ""])
