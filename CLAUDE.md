# CLAUDE.md

This file provides guidance to Claude Code when working with this repository.

## Purpose

MCP server that exposes UTM virtual machine management tools via the `utmctl` CLI. Used by Claude Code and Claude Desktop to manage VMs conversationally.

## Troubleshooting Guides

If you have a local **openclaw** checkout, review the relevant guide in its `guides/` directory before troubleshooting.

| Guide | Path | When to use |
|-------|------|-------------|
| UTM bridged networking failures | `openclaw/guides/utm-networking-troubleshooting.md` | VMs lose network, DHCP fails, bridge is stuck |
| UTM Apple Events constraint | `openclaw/guides/utm-apple-events-constraint.md` | `utmctl` fails over SSH or headless |
| QEMU guest agent tips | `openclaw/guides/utm-guest-agent-tips.md` | Guest agent stdout issues, when to use SSH instead |
| UTM VM setup | `openclaw/guides/openclaw-vm-setup-guide.md` | UTM automation and post-provisioning CLI reference |

### Network Bridge Failure (Quick Reference)

The most common operational issue. Full details in `utm-networking-troubleshooting.md`. Fix order:

1. **Force stop + cold start** the affected VM (rebuilds the virtual NIC)
2. **Stop ALL VMs** on the bridge, then restart one at a time (rebuilds the bridge itself)
3. **Toggle bridge mode** in UTM GUI settings (Bridged -> Shared -> Bridged) as a last resort

Things that do NOT work: suspend/resume, interface bounce, dhclient, nmcli down/up, static IP assignment.
