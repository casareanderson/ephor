# Optional LAN host recovery

`ephor-recovery` is a separate, opt-in management tool. Ephor's existing agent monitoring remains passive. Run this tool on an independent, always-on Linux system on the same broadcast network as the hosts. It cannot run on an ESP32; a separate ESPHome firmware implementation could perform the same task.

Create a TOML configuration (addresses are examples):

```toml
[guard]
host = "192.0.2.1"
ports = [80, 443]

[nodes.server1]
host = "192.0.2.10"
ports = [8006, 22]
mac = "02:00:00:00:00:10"
broadcast = "192.0.2.255"
auto_wake = false
```

Run `ephor-recovery --config recovery.toml status` to check TCP reachability, or `ephor-recovery --config recovery.toml wake server1` to send one magic packet. A sent packet does not prove a machine has booted. To automate, explicitly set `auto_wake = true` for each target and schedule `ephor-recovery --config recovery.toml check` with a systemd timer, for example every five minutes. Each invocation checks three times 20 seconds apart, requires the guard to be reachable, and sends at most one packet per unreachable node. Scheduling determines retry rate. Deliberately powered-off machines will be woken unless their automatic wake is disabled or the timer is stopped. TCP failures can reflect a service or network problem rather than power state.

Enable magic-packet wake on the target NIC and in firmware if required; ensure standby power and appropriate broadcast routing. Test a real shutdown and boot. Network reachability does not establish container health. Protect the configuration and management host from untrusted users.
