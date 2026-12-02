# UTM 5 MCP upgrade plan

Ship snapshot support first against UTM 5.0.9, then extend the remaining CLI tools and evaluate AppleScript automation. Use UTM 4.7.5 as the proposed regression baseline for existing tools.

## 1. Snapshot management

- Verify the shipped `utmctl snapshot` help for `list`, `create`, `restore`, `overwrite`, `rename`, `delete`, and `scan`. Record argument syntax, JSON fields, supported VM states, and backend constraints. [CLI reference](https://docs.getutm.app/scripting/scripting/) · [Snapshot guide](https://docs.getutm.app/advanced/snapshots/)
- Reuse `_run_utmctl` and the existing MCP input and error conventions. Add typed tools for listing, creating, and restoring snapshots first. Read the list via `--json` and return structured data with snapshot identifiers and names. Accept either identifier or name where the CLI supports it and prefer identifiers when selecting a snapshot from a list.
- Add overwrite, rename, delete, and scan after verifying their state and side effects. Describe the data impact of restore, overwrite, and delete in the tool descriptions and mark them destructive in MCP metadata. Check whether operations can outlive the CLI timeout and verify resulting state before retrying a timed-out mutation.
- Keep existing tool signatures compatible. Give an actionable error when the installed CLI lacks a new command. Preserve UTM’s error details when the VM or backend rejects an operation.

## 2. Remaining CLI support

- Expose `utm_get_version` and `utm_discard_state`. Require explicit confirmation for discard, direct callers to verify a separate recovery snapshot, and test that a later start performs a normal boot. Verify the version command against the compatibility baseline.
- Recheck the existing IP lookup, USB commands, and disposable and recovery boot options against UTM 5. Update descriptions with verified guest, backend, and macOS requirements. Check both USB device selector formats and verify the disconnect syntax from shipped help. [UTM 5 release notes](https://docs.getutm.app/updates/v5.0/)
- Evaluate first-boot macOS account provisioning on macOS 27 or later on both host and guest. If exposed, pass the password to `--provision-password-stdin` and test that it stays out of command arguments, logs, and errors. Handle serial `attach` as a separate design task because it requires an interactive session. [CLI reference](https://docs.getutm.app/scripting/scripting/)

## 3. AppleScript support

- Prototype config reload, VLAN settings, and creation and installation of macOS guests using the installed UTM scripting dictionary. Verify the configuration and VM state requirements for each operation.
- If the prototypes pass, expose typed operations that address VMs by UUID and pass arguments as data to a fixed script. Verify error reporting in a GUI session with Apple Events permission and test that configuration updates preserve unrelated settings. [AppleScript reference](https://docs.getutm.app/scripting/reference/)

## Verification and acceptance

| Environment | Checks |
| --- | --- |
| Automated tests with a fake `utmctl` | Verify MCP registration and calls over stdio, argument order and quoting for names with spaces or punctuation, snapshot JSON including an empty list, malformed output, unsupported commands, nonzero exits, and timeouts. Exercise existing start, suspend, IP, and USB command construction. |
| UTM 5.0.9 with a dedicated QEMU test VM | Create a guest file with known content, take a snapshot, change the file, then restore and confirm the original contents. Verify rename and overwrite with a second content change, delete the test snapshot, and verify scan behavior. Test missing snapshots, supported and rejected VM states, and saved-state discard. |
| UTM 5.0.9 with a dedicated Apple Virtualization VM on macOS 27 or later | Repeat the snapshot workflow and verify IP lookup, disposable boot, and USB passthrough with a spare device. Use a fresh macOS guest for provisioning if implemented. |
| UTM 4.7.5 and unsupported backend or host combinations | Smoke-test existing tools, verify capability errors for unavailable features, and confirm the server remains usable after errors. |

Record the UTM build, host OS, VM backend, and VM state for live results. Use dedicated test VMs for restore, overwrite, delete, and saved-state discard. Each phase is ready when its automated tests and applicable live checks pass, the README tool table and requirements are updated, and any unavailable test environment is recorded.

## Verification results

- Automated tests passed with the locked dependencies on Python 3.13. They cover MCP stdio, snapshot command arguments and error paths, first-boot password handling, and AppleScript argument and result handling.
- On UTM 5.0.9 and macOS 27.2.1, a stopped blank QEMU VM passed all seven snapshot operations over MCP, including the missing-snapshot error after deletion. The saved-state discard call also succeeded on the stopped VM. The reload and VLAN tools ran successfully, and AppleScript readback confirmed the subnet, DHCP range, and isolation settings.
- On the same host, MCP created a blank Apple Virtualization VM. Snapshot list, create, restore, and delete succeeded while the VM was stopped. Installation progress returned the expected UTM error before installation started. The two test VMs were removed afterward.
- On a Debian QEMU guest, a running snapshot restored the previous contents of a test file after a synced write changed it. A start from disk-saved state after stopping QEMU retained the original kernel boot ID. Discarding while QEMU was paused kept the live in-memory session resumable. Discarding after stopping succeeded and UTM started the VM, but the console stayed inactive and the guest agent never returned a new boot ID. The initial session was restored and verified by its boot ID, the test file was absent, and the VM was paused again. Test snapshots were deleted.
- A Debian disk save exceeded the original 30-second subprocess timeout. MCP now allows up to 600 seconds for suspend with disk save. Both subsequent disk saves succeeded.
- The MCP stdio test verifies that only boolean `confirm: true` reaches the discard command. Guest boot verification is separate from command completion.
- An isolated copy of the Debian guest cold-booted from the copied disk and EFI files. It reached the login screen and returned a guest kernel boot ID. The copy had networking disabled. A full discard-and-boot cycle on that copy remains unverified.
- The installed CLI did not expose `attach`. Remaining live acceptance includes a guest that completes a cold boot after discard, an IPSW installation and first boot, a spare USB device, and a UTM 4.7.5 host for compatibility testing.
