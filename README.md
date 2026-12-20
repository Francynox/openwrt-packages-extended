# OpenWrt Packages Extended

This repository contains extended and custom OpenWrt packages.

## Adding to OpenWrt

### 1. Download & Add Public Key

Download the signing key (`openwrt-packages-extended.pub`) to trust packages from this repository:

```bash
wget -O /etc/apk/keys/openwrt-packages-extended.pub https://francynox.github.io/openwrt-packages-extended/openwrt-packages-extended.pub
```

### 2. Configure Repository Source

Add the repository URL corresponding to your OpenWrt architecture:

```text
https://francynox.github.io/openwrt-packages-extended/packages/<architecture>/packages.adb
```

Update package lists:

```bash
apk update
```

---

## Included Packages

| Package | Description |
| ------- | ----------- |
| `luci-app-firewall-extended` | Extended LuCI Firewall UI for `firewall4-extended` (replaces `luci-app-firewall`) |
| `luci-app-firewall-hybrid` | Advanced Hybrid Firewall Status and Rules View for LuCI |
| `keepalived-failover` | Declarative UCI-driven VRRP failover service manager for Keepalived (replaces `keepalived-sync`) |
| `luci-app-keepalived-failover` | LuCI tab under Services → VRRP for managing failover services |
| `ha-filesync` | Standalone sender-to-receiver file and directory synchronization over SSH |
| `luci-app-ha-filesync` | LuCI web interface for managing HA File Sync status, files, keys, and peers |

### Package Details

#### `luci-app-firewall-extended`
- **Description:** Full `fw4`-only LuCI firewall interface supporting Zone Groups, multi-zone rules and forwardings, dual-zone NAT, tri-state NAT Reflection, granular DNAT filter rules, capsule UI, and structured filtering (`PROVIDES: luci-app-firewall`).
- **Dependencies:** `luci-base`, `firewall4`
- **Install / Replace:** `apk del luci-app-firewall && apk add luci-app-firewall-extended`

#### `luci-app-firewall-hybrid`
- **Description:** LuCI interface for managing OpenWrt firewall hybrid views (Port Forwards, Traffic Rules, SNATs, IP Sets).
- **Dependencies:** `luci-app-firewall`, `luci-base`

#### `keepalived-failover` & `luci-app-keepalived-failover`
- **Description:** Replaces `keepalived-sync`'s hardcoded hotplug scripts with a UCI-configured failover service manager (`PROVIDES: keepalived-sync`, `CONFLICTS: keepalived-sync`). Maps VRRP instance and sync group transitions (`MASTER`, `BACKUP`, `FAULT`, `STOP`) to ordered OpenWrt init script actions (`start`, `stop`, `restart`, `reload`, `start_or_restart`, `ignore`), supports optional reverse execution order on demotion, dry-run preview, stale-state protection when Keepalived is stopped, and adds a **Failover Services** tab under **Services → VRRP**.
- **Dependencies:** `keepalived`, `ucode`, `ucode-mod-fs`, `ucode-mod-uci` (`luci-app-keepalived-failover` also depends on `luci-app-keepalived`, `luci-base`)
- **Notes:**
  - Services configured with `on_backup = stop` should generally be disabled at boot (**System → Startup**) so a rebooting backup node does not briefly run active services before VRRP election settles.
  - Because `keepalived-failover` replaces `keepalived-sync`, the legacy sync fields in upstream `luci-app-keepalived`'s **Peers** tab remain visible as no-ops; use `ha-filesync` for file synchronization.

#### `ha-filesync` & `luci-app-ha-filesync`
- **Description:** Standalone sender-to-receiver file and directory synchronization over Dropbear/OpenSSH using pure `ucode` with two-step SHA-256 diffing, staged UCI validation, and a restricted forced-command agent. Supports per-file/directory sync status tracking, atomic updates, optional safe post-sync service reload/restart (only if running), periodic background sync (default 600s), and one-click SSH key generation and per-file force sync from **Services → HA File Sync**.
- **Dependencies:** `ucode`, `ucode-mod-digest`, `ucode-mod-fs`, `ucode-mod-log`, `ucode-mod-uci` (`luci-app-ha-filesync` also depends on `luci-base`)
