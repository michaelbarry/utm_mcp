# UTM MCP Server

<!-- mcp-name: io.github.michaelbarry/utm-mcp -->

[![PyPI](https://img.shields.io/pypi/v/utm-mcp)](https://pypi.org/project/utm-mcp/)
[![MCP Registry](https://img.shields.io/badge/MCP_Registry-utm--mcp-blue)](https://registry.modelcontextprotocol.io/?q=io.github.michaelbarry/utm-mcp)

An MCP (Model Context Protocol) server that provides tools for managing [UTM](https://mac.getutm.app/) virtual machines via the `utmctl` CLI.

## Prerequisites

- macOS with [UTM](https://mac.getutm.app/) installed at `/Applications/UTM.app`
- Python 3.10+
- [uv](https://docs.astral.sh/uv/getting-started/installation/)
- UTM must be running in the current user session (`utmctl` uses Apple Events)

## Install from PyPI

No checkout is needed. `uvx` downloads and runs the published package.

Claude Code:

```bash
claude mcp add -s user utm -- uvx utm-mcp
```

Claude Desktop, in `~/Library/Application Support/Claude/claude_desktop_config.json`:

```json
{
  "mcpServers": {
    "utm": {
      "command": "uvx",
      "args": ["utm-mcp"]
    }
  }
}
```

If Claude Desktop cannot find `uvx`, use the full path printed by `which uvx`.

The server needs a logged-in macOS desktop session. It does not work over SSH or on a headless Mac.

## Setup from source

```bash
git clone https://github.com/michaelbarry/utm_mcp.git
cd utm_mcp
uv sync
```

## Running

```bash
uv run utm-mcp
```

The server uses stdio transport by default, suitable for use with Claude Code and other MCP clients.

## Claude Desktop Configuration

Run the helper script to automatically add the server to your Claude Desktop config:

```bash
uv run python add_to_claude_desktop.py

# Or specify the path to your utm_mcp checkout
uv run python add_to_claude_desktop.py /path/to/utm_mcp
```

Or manually add to `~/Library/Application Support/Claude/claude_desktop_config.json`:

```json
{
  "mcpServers": {
    "utm": {
      "command": "uv",
      "args": ["--directory", "/path/to/utm_mcp", "run", "utm-mcp"]
    }
  }
}
```

## Claude Code Configuration

```bash
claude mcp add -s user utm -- uv --directory /path/to/utm_mcp run utm-mcp
```

## Tools

### VM Lifecycle

| Tool | Description |
|------|-------------|
| `utm_list_vms` | List all registered virtual machines |
| `utm_get_status` | Query the status of a VM |
| `utm_start_vm` | Start or resume a VM (supports disposable and recovery mode) |
| `utm_suspend_vm` | Suspend a running VM to memory (optionally save state to disk) |
| `utm_stop_vm` | Shut down a VM (force, kill, or graceful request) |
| `utm_clone_vm` | Clone an existing VM (with disk space checks and warnings) |
| `utm_delete_vm` | Permanently delete a VM (irreversible) |
| `utm_get_ip_address` | List IP addresses on the guest |
| `utm_get_version` | Report the installed UTM version |
| `utm_discard_state` | Discard the on-disk suspend state (UTM 5, requires `confirm: true`) |
| `utm_provision_macos_guest` | Set up the first account on a freshly installed macOS guest (UTM 5.0.9 and macOS 27+ on host and guest) |

### Snapshots

Requires UTM 5. QEMU VMs support snapshots on macOS. Apple Virtualization VMs require macOS 27 or later and must be stopped for snapshot operations other than deletion.

| Tool | Description |
|------|-------------|
| `utm_list_snapshots` | List snapshots newest first with structured IDs, names, and metadata |
| `utm_create_snapshot` | Save the VM's current state and return the assigned snapshot name |
| `utm_restore_snapshot` | Replace the VM's current state with a snapshot |
| `utm_overwrite_snapshot` | Replace a snapshot's contents with the VM's current state |
| `utm_rename_snapshot` | Rename a snapshot and return the assigned name |
| `utm_delete_snapshot` | Delete a snapshot and its saved state |
| `utm_scan_snapshots` | Discover externally created snapshots and mark missing snapshot data |

Use the ID from `utm_list_snapshots` when targeting a snapshot. If a snapshot change times out, check the VM and snapshot state before retrying.

Before discarding saved state, verify a separate recovery snapshot. Choose one that includes running state if you need to recover the suspended session. A QEMU VM paused in memory can still resume from memory after the disk state is discarded. The discard response confirms completion of the UTM command. Start the VM separately and check the guest agent or console to verify that the guest booted.

### AppleScript configuration and installation

These tools require UTM 5 and macOS Automation permission for the app running the MCP server. macOS guests require Apple Silicon.

| Tool | Description |
|------|-------------|
| `utm_reload_configuration` | Reload a stopped VM's configuration from disk and discard unsaved settings |
| `utm_update_qemu_vlan` | Update selected VLAN settings on a stopped QEMU VM's shared or host interface |
| `utm_create_macos_vm` | Create an Apple Virtualization VM with an optional local recovery IPSW and return its UUID |
| `utm_install_macos` | Start installing macOS on a stopped Apple VM and erase its primary drive |
| `utm_get_macos_install_progress` | Query whether installation is in progress and get the completion fraction |

Pass the VM UUID for configuration updates and installation. Once the install completes on a compatible host and guest, call `utm_provision_macos_guest` for first boot. The server passes the password to `utmctl` over standard input.

### Guest Operations

Require the QEMU guest agent running inside the VM. See [Installing the QEMU Guest Agent](#installing-the-qemu-guest-agent) below.

| Tool | Description |
|------|-------------|
| `utm_exec_command` | Execute a command inside the guest |
| `utm_exec_script` | Push and execute a multi-line script on the guest |
| `utm_file_pull` | Fetch a file from the guest |
| `utm_file_push` | Upload text content to a file on the guest |

### USB

Apple Virtualization USB passthrough requires macOS 27 or later. QEMU USB sharing requires a VM configured for USB sharing.

| Tool | Description |
|------|-------------|
| `utm_list_usb` | List connected USB devices |
| `utm_connect_usb` | Connect a USB device to a VM |
| `utm_disconnect_usb` | Disconnect a USB device from a VM |

## Installing the QEMU Guest Agent

The guest agent is required for guest operations (`utm_exec_command`, `utm_exec_script`, `utm_file_pull`, `utm_file_push`). Install it **inside** each VM you want to manage:

### Linux

**Debian / Ubuntu:**
```bash
sudo apt update && sudo apt install -y qemu-guest-agent
sudo systemctl enable --now qemu-guest-agent
```

**Fedora / RHEL / CentOS:**
```bash
sudo dnf install -y qemu-guest-agent
sudo systemctl enable --now qemu-guest-agent
```

**Arch Linux:**
```bash
sudo pacman -S qemu-guest-agent
sudo systemctl enable --now qemu-guest-agent
```

**Alpine Linux:**
```bash
sudo apk add qemu-guest-agent
sudo rc-update add qemu-guest-agent
sudo service qemu-guest-agent start
```

**NixOS:**

Add to `configuration.nix`:
```nix
services.qemuGuest.enable = true;
```
Then rebuild:
```bash
sudo nixos-rebuild switch
```

### Windows

1. Download the [VirtIO guest tools ISO](https://fedorapeople.org/groups/virt/virtio-win/direct-downloads/stable-virtio/virtio-win.iso)
2. Mount the ISO in UTM (CD/DVD drive)
3. Run `guest-agent\qemu-ga-x86_64.msi` (or `qemu-ga-i386.msi` for 32-bit) from the mounted drive
4. The agent starts automatically as a Windows service

### Verifying the Agent

After installing, verify the agent is running by checking the VM status from the host:

```bash
/Applications/UTM.app/Contents/MacOS/utmctl exec <vm-name> -- echo "agent works"
```

If this returns `agent works`, guest operations are ready to use.

## Storage Notes

`utm_clone_vm` checks available disk space before cloning and warns if:

- UTM storage is on the local disk rather than external storage
- Free space would drop below 50 GB after the clone
- UTM's **Regenerate MAC addresses on clone** setting is disabled

UTM can be configured to store VMs on an external volume via UTM preferences. This is recommended for machines with limited internal storage.
For unique clone MAC addresses, enable **Settings > QEMU > Regenerate MAC addresses on clone** in UTM.
If MAC regeneration is disabled or a duplicate source/clone MAC is detected, `utm_clone_vm` returns a blocking remediation response (`BLOCKING`, `MANUAL_ACTION_REQUIRED`, `VALIDATE`, `GOING_FORWARD`). Treat that as a required fix before running source and clone together on the same network.

## Troubleshooting

### `utmctl` returns no VMs (OSStatus error -1743)

`utmctl` communicates with UTM.app via Apple Events. If the app running `utmctl` (Terminal, iTerm, VS Code, etc.) hasn't been granted Automation permission, macOS silently blocks the request and no VMs are returned.

**Fix:**

1. Run this command in your terminal to trigger the macOS permission prompt:

   ```bash
   osascript -e 'tell application "UTM" to get name of every virtual machine'
   ```

2. Approve the dialog that appears, granting your terminal app permission to control UTM.
3. You can verify or manage this permission in **System Settings → Privacy & Security → Automation**.

> **Note:** If you're using the App Store (sandboxed) version of UTM and continue to have issues, the [direct download](https://mac.getutm.app/) is known to work more reliably with `utmctl`.

## Limitations

- `utmctl` requires an active GUI session (Apple Events). It does not work over SSH.
- Guest operations require the QEMU/SPICE guest agent installed and running inside the VM.
- Clone operations copy the entire VM disk image and can take significant time and space.
- The UTM 5.0.9 CLI tested here does not expose `attach`. Use the UTM serial console for interactive serial access.

## Running tests

```bash
uv run --locked python -m unittest discover -s tests -v
```

The automated suite uses a fake CLI for MCP stdio calls. See [the upgrade plan](UTM_UPGRADE_PLAN.md) for the live UTM test matrix.

## License

UTM MCP is source-available under the [PolyForm Noncommercial License 1.0.0](LICENSE). For commercial licensing options, contact Michael Barry by [opening a GitHub issue](https://github.com/michaelbarry/utm_mcp/issues/new) to request a private follow-up. Keep confidential details out of the issue.

The last MIT-licensed project revision was [`206569b`](https://github.com/michaelbarry/utm_mcp/tree/206569b). Previously distributed copies retain their original terms. The [third-party notices](THIRD-PARTY-NOTICES) preserve the MIT terms for material carried forward from the `uv` migration.
