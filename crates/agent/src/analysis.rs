// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 Itay Glick

// Periodic full-device analysis. Every INTERVAL the agent runs its whole set of
// report + security commands, diffs the result against the previous snapshot,
// and pushes ONLY the changed sections to the hub — so the dashboard always has
// current data with no manual clicks, and the wire only carries deltas.
use std::collections::BTreeMap;
use std::sync::{mpsc, Arc};
use std::time::Duration;

use crate::relaycred::{auth_query, RelayCred};

use base64::Engine;

const INTERVAL: Duration = Duration::from_secs(300);
/// Re-send everything on this cadence even without changes, so a hub that
/// restarted (losing its in-memory store) recovers within one full cycle.
const FULL_EVERY: u32 = 6; // 6 * 5min = 30min

/// Wrap a PowerShell one-liner as `-EncodedCommand` (base64 of UTF-16LE) so its
/// quotes and pipes survive the cmd shell intact. A bare `-Command "…|…"` gets
/// mangled through the shell layers and echoed back instead of executed.
fn ps(script: &str) -> String {
    let utf16: Vec<u8> = script.encode_utf16().flat_map(|u| u.to_le_bytes()).collect();
    let b64 = base64::engine::general_purpose::STANDARD.encode(utf16);
    format!("powershell -NoProfile -EncodedCommand {b64}")
}

/// Every installed Linux package, one per line after a `#pkgs` header, tab-separated:
/// name, version, arch, kind (`manual` when a person installed it, `auto` for a dependency,
/// empty when the package manager does not say), source (deb, rpm, pacman, apk, snap,
/// flatpak). The hub's Live analysis reads it (hub 3.55.9+); older hubs show it as text.
/// Was `apt list --installed | head -60`, which cut the list at 60 packages.
pub(crate) const LINUX_PACKAGES: &str = r#"printf '#pkgs\tname\tversion\tarch\tkind\tsource\n'
if command -v dpkg-query >/dev/null 2>&1; then
  { command -v apt-mark >/dev/null 2>&1 && { echo H; apt-mark showmanual 2>/dev/null | sed 's/:.*//; s/^/M\t/'; }
    dpkg-query -W -f='P\t${Package}\t${Version}\t${Architecture}\t${db:Status-Status}\n' 2>/dev/null; } |
  awk -F'\t' '$1=="H"{h=1;next} $1=="M"{m[$2]=1;next} $1=="P"&&$5=="installed"{print $2"\t"$3"\t"$4"\t"(h?(m[$2]?"manual":"auto"):"")"\tdeb"}'
elif command -v rpm >/dev/null 2>&1; then
  rpm -qa --qf '%{NAME}\t%{VERSION}-%{RELEASE}\t%{ARCH}\t\trpm\n' 2>/dev/null
elif command -v pacman >/dev/null 2>&1; then
  { pacman -Qqe 2>/dev/null | sed 's/^/M /'; pacman -Q 2>/dev/null | sed 's/^/P /'; } |
  awk '$1=="M"{m[$2]=1;next} $1=="P"{print $2"\t"$3"\t\t"(m[$2]?"manual":"auto")"\tpacman"}'
elif command -v apk >/dev/null 2>&1; then
  { sed 's/[<>=~].*//; s/^/M /' /etc/apk/world 2>/dev/null; apk info -v 2>/dev/null | sed 's/^/P /'; } |
  awk '$1=="M"{m[$2]=1;next} $1=="P"&&match($2,/-[0-9]/){n=substr($2,1,RSTART-1); print n"\t"substr($2,RSTART+1)"\t\t"(m[n]?"manual":"auto")"\tapk"}'
fi
if command -v snap >/dev/null 2>&1; then
  snap list 2>/dev/null | awk 'NR>1{print $1"\t"$2"\t\t"(($NF~/base|core|snapd/)?"auto":"manual")"\tsnap"}'
fi
if command -v flatpak >/dev/null 2>&1; then
  flatpak list --app --columns=application,version,arch 2>/dev/null | awk -F'\t' '{print $1"\t"$2"\t"$3"\tmanual\tflatpak"}'
fi"#;

/// #21: local admins and login users, one `admin:`/`user:` line each, for the
/// hub's new-account / new-admin alert. Names only — no passwords or hashes.
const ACCOUNTS_MAC: &str = r#"dscl . -read /Groups/admin GroupMembership 2>/dev/null | awk '{for(i=2;i<=NF;i++) print "admin:"$i}'; dscl . -list /Users 2>/dev/null | grep -v '^_' | awk '{print "user:"$1}'"#;
const ACCOUNTS_LINUX: &str = r#"getent group sudo wheel 2>/dev/null | awk -F: '{n=split($4,a,","); for(i=1;i<=n;i++) if(a[i]!="") print "admin:"a[i]}'; getent passwd 2>/dev/null | awk -F: '$3>=1000 && $3<65534 {print "user:"$1}'"#;

/// #18: presence of private keys / credential files in the usual places — PATHS
/// and permission bits only, never contents. `.pub` keys are skipped.
const EXPOSED_UNIX: &str = r#"for f in $HOME/.ssh/id_rsa $HOME/.ssh/id_ed25519 $HOME/.ssh/id_ecdsa $HOME/.ssh/id_dsa $HOME/.aws/credentials $HOME/.kube/config $HOME/.docker/config.json; do [ -f "$f" ] && echo "key: $f (mode $(stat -c '%a' "$f" 2>/dev/null || stat -f '%Lp' "$f" 2>/dev/null))"; done; find $HOME -maxdepth 3 -type f -name '*.env' 2>/dev/null | head -20 | sed 's/^/env: /'"#;

/// #39: expiry of the device's own service/identity certificates — label and the
/// notAfter date, never key material. Scans the usual service-cert locations (Let's
/// Encrypt, nginx/apache) with openssl, deliberately NOT the system CA trust store.
const CERTS_UNIX: &str = r#"found=0; for f in /etc/letsencrypt/live/*/cert.pem /etc/letsencrypt/live/*/fullchain.pem /etc/ssl/private/*.pem /etc/nginx/ssl/*.crt /etc/nginx/ssl/*.pem /etc/apache2/ssl/*.crt /usr/local/etc/nginx/ssl/*.crt /usr/local/etc/ssl/*.crt; do [ -f "$f" ] || continue; e=$(openssl x509 -enddate -noout -in "$f" 2>/dev/null | cut -d= -f2); [ -n "$e" ] && { echo "cert: $f | expires $e"; found=1; }; done; [ "$found" = 0 ] && echo 'no service certificates found'"#;

/// The (section, command) set for this OS. Mirrors the hub's manual reports.
fn commands() -> Vec<(&'static str, String)> {
    match std::env::consts::OS {
        "windows" => vec![
            ("hardware", "systeminfo".into()),
            ("packages", "winget list".into()),
            ("services", ps("Get-Service | Where-Object {$_.Status -eq 'Running'} | Select-Object Name,DisplayName | Format-Table -Auto")),
            ("processes", "tasklist".into()),
            ("network", "arp -a".into()),
            ("updates", "winget upgrade".into()),
            ("app_updates", "winget upgrade".into()),
            ("encryption", "manage-bde -status C:".into()),
            ("firewall", "netsh advfirewall show allprofiles state".into()),
            ("av", ps("Get-MpComputerStatus | Select-Object AntivirusEnabled,RealTimeProtectionEnabled,AntivirusSignatureLastUpdated,AMRunningMode | Format-List")),
            ("ports", ps("Get-NetTCPConnection -State Listen | Select-Object LocalAddress,LocalPort,OwningProcess | Sort-Object LocalPort | Format-Table -Auto")),
            ("secure_boot", ps("try { 'Secure Boot enabled: ' + (Confirm-SecureBootUEFI) } catch { 'Secure Boot: not available (legacy BIOS or not queryable)' }")),
            ("disk_health", ps("Get-PhysicalDisk | Select-Object FriendlyName,MediaType,HealthStatus,OperationalStatus | Format-Table -Auto")),
            ("gpu", ps("Get-CimInstance Win32_VideoController | Select-Object Name,DriverVersion,AdapterRAM | Format-Table -Auto")),
            ("containers", "docker ps -a 2>nul || podman ps -a 2>nul || echo no docker/podman".into()),
            ("recovery_key", ps("try { (Get-BitLockerVolume).KeyProtector | Select-Object VolumeType,KeyProtectorType | Format-Table -Auto } catch { 'BitLocker not available' }")),
            ("ai_mcp", ps("@('claude','cursor','code','ollama') | ForEach-Object { if (Get-Command $_ -ErrorAction SilentlyContinue) { 'cli: ' + $_ } }; Get-ChildItem -Path $env:APPDATA,$env:USERPROFILE -Recurse -Depth 3 -Include *mcp*,claude_desktop_config.json -ErrorAction SilentlyContinue | Select-Object -First 20 -ExpandProperty FullName")),
            ("certs", ps("Get-ChildItem Cert:\\LocalMachine\\My,Cert:\\CurrentUser\\My -ErrorAction SilentlyContinue | ForEach-Object { 'cert: ' + $_.Subject + ' | expires ' + $_.NotAfter.ToString('yyyy-MM-dd') }; if (-not (Get-ChildItem Cert:\\LocalMachine\\My -ErrorAction SilentlyContinue)) { 'no personal certificates found' }")),
            ("accounts", ps("try { Get-LocalGroupMember -Group Administrators -ErrorAction Stop | ForEach-Object { 'admin:' + $_.Name } } catch { net localgroup administrators }; try { Get-LocalUser -ErrorAction Stop | ForEach-Object { 'user:' + $_.Name } } catch { }")),
            ("exposed_keys", ps("$ssh = $env:USERPROFILE + '/.ssh'; if (Test-Path $ssh) { Get-ChildItem $ssh -ErrorAction SilentlyContinue | Where-Object { ($_.Name -notlike '*.pub') -and ($_.Name -like 'id_*' -or $_.Name -like '*.pem' -or $_.Name -like '*.ppk') } | ForEach-Object { 'sshkey: ' + $_.FullName } }; foreach ($p in @('/.aws/credentials','/.docker/config.json','/.kube/config')) { $f = $env:USERPROFILE + $p; if (Test-Path $f) { 'cred: ' + $f } }")),
        ],
        "macos" => vec![
            ("hardware", "system_profiler SPHardwareDataType".into()),
            ("packages", "brew list --versions 2>/dev/null || ls /Applications".into()),
            ("services", "launchctl list | head -40".into()),
            ("processes", "ps aux 2>/dev/null | sort -rk3 | head -25".into()),
            ("network", "arp -a".into()),
            ("updates", "softwareupdate -l 2>&1 | head -40".into()),
            ("encryption", "fdesetup status".into()),
            ("firewall", "/usr/libexec/ApplicationFirewall/socketfilterfw --getglobalstate".into()),
            ("av", "echo 'Gatekeeper:'; spctl --status".into()),
            ("ports", "lsof -nP -iTCP -sTCP:LISTEN 2>/dev/null | awk 'NR==1||/LISTEN/' | head -60".into()),
            ("secure_boot", "echo 'System Integrity Protection:'; csrutil status 2>/dev/null || echo unknown".into()),
            ("disk_health", "diskutil info -all 2>/dev/null | grep -iE 'Media Name|SMART Status' || echo 'no SMART info'".into()),
            ("gpu", "system_profiler SPDisplaysDataType 2>/dev/null | grep -iE 'Chipset Model|VRAM|Metal|Vendor' || echo 'no GPU info'".into()),
            ("containers", "docker ps -a 2>/dev/null || podman ps -a 2>/dev/null || echo 'no docker/podman'".into()),
            ("recovery_key", "echo personal:; fdesetup haspersonalrecoverykey 2>/dev/null; echo institutional:; fdesetup hasinstitutionalrecoverykey 2>/dev/null".into()),
            ("ai_mcp", "ls -1 $HOME/.claude.json $HOME/.cursor/mcp.json 2>/dev/null; find $HOME/Library/Application\\ Support -maxdepth 3 -iname '*mcp*' 2>/dev/null | head -20; for c in claude cursor code codeium ollama; do command -v $c >/dev/null 2>&1 && echo cli:$c; done".into()),
            ("certs", CERTS_UNIX.into()),
            ("accounts", ACCOUNTS_MAC.into()),
            ("exposed_keys", EXPOSED_UNIX.into()),
        ],
        _ => vec![
            ("hardware", "lscpu; echo; free -h; echo; lsblk".into()),
            ("packages", LINUX_PACKAGES.into()),
            ("services", "systemctl list-units --type=service --state=running --no-pager | head -40".into()),
            ("processes", "ps aux 2>/dev/null | sort -rk3 | head -25".into()),
            ("network", "ip neigh".into()),
            ("updates", "apt list --upgradable 2>/dev/null".into()),
            ("encryption", "lsblk -o NAME,FSTYPE,MOUNTPOINT | grep -i crypt || echo 'no LUKS volumes detected'".into()),
            ("firewall", "ufw status 2>/dev/null || echo \"ufw is $(systemctl is-active ufw 2>/dev/null || echo not-installed)\"".into()),
            ("av", "clamscan --version 2>/dev/null || echo 'no clamav installed'".into()),
            ("ports", "ss -tulpn 2>/dev/null || netstat -tulpn 2>/dev/null || echo 'ss/netstat not available'".into()),
            ("secure_boot", "mokutil --sb-state 2>/dev/null || { [ -d /sys/firmware/efi ] && echo 'EFI present; mokutil not installed' || echo 'legacy BIOS / no EFI — Secure Boot not applicable'; }".into()),
            ("disk_health", "for d in $(lsblk -dno NAME,TYPE 2>/dev/null | awk '$2 ~ /disk/{print $1}'); do echo /dev/$d:; smartctl -H /dev/$d 2>/dev/null | grep -iE 'SMART overall|test result' || echo '  (smartmontools not installed)'; done".into()),
            ("gpu", "nvidia-smi --query-gpu=name,temperature.gpu,utilization.gpu,memory.used,memory.total --format=csv 2>/dev/null || { command -v tegrastats >/dev/null 2>&1 && echo 'NVIDIA Jetson detected (tegrastats available)'; } || echo 'no NVIDIA GPU detected'".into()),
            ("containers", "docker ps -a 2>/dev/null || podman ps -a 2>/dev/null || echo 'no docker/podman'".into()),
            ("recovery_key", "echo 'LUKS devices:'; lsblk -o NAME,FSTYPE -nr 2>/dev/null | awk '$2 ~ /crypto_LUKS/{print $1}'; echo '(recovery via LUKS key slots; no key material shown)'".into()),
            ("ai_mcp", "ls -1 $HOME/.claude.json $HOME/.cursor/mcp.json $HOME/.config/Claude/claude_desktop_config.json 2>/dev/null; find $HOME/.config -maxdepth 4 -iname '*mcp*' 2>/dev/null | head -20; for c in claude cursor code codeium ollama; do command -v $c >/dev/null 2>&1 && echo cli:$c; done".into()),
            ("certs", CERTS_UNIX.into()),
            ("accounts", ACCOUNTS_LINUX.into()),
            ("exposed_keys", EXPOSED_UNIX.into()),
        ],
    }
}

/// Run one command, capturing stdout+stderr, bounded by a timeout so a hung
/// command can't stall the whole analysis cycle.
fn run(cmd: &str) -> String {
    #[cfg(windows)]
    let cmd = &crate::wingetflags::noninteractive(cmd);
    let (prog, flag) = if cfg!(windows) { ("cmd", "/C") } else { ("sh", "-c") };
    let mut c = std::process::Command::new(prog);
    c.arg(flag)
        .arg(cmd)
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped());
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        c.creation_flags(0x0800_0000); // CREATE_NO_WINDOW — no flashing console per command
    }
    let child = c.spawn();
    let child = match child {
        Ok(c) => c,
        Err(e) => return format!("[error] {e}"),
    };
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        let _ = tx.send(child.wait_with_output());
    });
    match rx.recv_timeout(Duration::from_secs(45)) {
        Ok(Ok(o)) => {
            let mut s = String::from_utf8_lossy(&o.stdout).to_string();
            s.push_str(&String::from_utf8_lossy(&o.stderr));
            s.trim().to_string()
        }
        _ => "[error] timed out".to_string(),
    }
}

fn snapshot() -> BTreeMap<String, String> {
    let mut all: BTreeMap<String, String> = commands()
        .into_iter()
        .map(|(k, cmd)| {
            // On Windows the posture probes run as native WMI/shell32 code
            // (crates/agent/src/winprobe.rs) instead of shelling out to
            // PowerShell/manage-bde/netsh. The commands() strings stay in place
            // as the correct commands for the mac/linux arms (and keep ps()
            // referenced), but are never executed on Windows for these keys.
            #[cfg(windows)]
            {
                match k {
                    "av" => return (k.to_string(), crate::winprobe::av_status()),
                    "services" => return (k.to_string(), crate::winprobe::services_running()),
                    "encryption" => return (k.to_string(), crate::winprobe::encryption_status()),
                    "firewall" => return (k.to_string(), crate::winprobe::firewall_status()),
                    // OS updates come from the Windows Update Agent (the cached
                    // answer, never waited for); winget's app upgrades stay
                    // available under app_updates.
                    "updates" => return (k.to_string(), crate::winupdate::snapshot_updates()),
                    _ => {}
                }
            }
            #[cfg(target_os = "macos")]
            if k == "packages" {
                return (k.to_string(), crate::devcheck::mac_packages());
            }
            (k.to_string(), run(&cmd))
        })
        .collect();
    if let Some(t) = all.get_mut("network") {
        *t = crate::netname::report(t);
    }
    all.insert("devtools".into(), crate::devcheck::report());
    all
}

/// POST the given sections to the hub. Returns whether the hub wants a full
/// snapshot (it has no record for us — e.g. it restarted).
pub(crate) fn analysis_url(base: &str, relay_id: &str, token: &str) -> String {
    format!("{base}/relay/analysis?{}", auth_query(relay_id, token))
}

fn post(cred: &RelayCred, sections: &BTreeMap<String, String>, full: bool) -> bool {
    let relay_id = cred.relay_id();
    let url = analysis_url(&cred.base(), relay_id, &cred.token());
    let body = serde_json::json!({ "relay_id": relay_id, "sections": sections, "full": full }).to_string();
    let body = crate::relay_redirect::Body::Bytes(Some("application/json"), body.as_bytes());
    match crate::relay_redirect::post(cred, &url, body, Some(Duration::from_secs(20))) {
        Ok(r) => r
            .into_json::<serde_json::Value>()
            .ok()
            .and_then(|v| v.get("want_full").and_then(|x| x.as_bool()))
            .unwrap_or(false),
        Err(_) => false,
    }
}

/// Spawn the analysis loop: full snapshot now, then every INTERVAL push deltas.
pub fn start(cred: Arc<RelayCred>) {
    std::thread::spawn(move || {
        let mut last: BTreeMap<String, String> = BTreeMap::new();
        let mut cycle: u32 = 0;
        loop {
            let snap = snapshot();
            let full_due = last.is_empty() || cycle % FULL_EVERY == 0;
            let changed: BTreeMap<String, String> = if full_due {
                snap.clone()
            } else {
                snap.iter()
                    .filter(|(k, v)| last.get(*k) != Some(*v))
                    .map(|(k, v)| (k.clone(), v.clone()))
                    .collect()
            };
            // Always POST at least once (an empty ping still lets the hub ask for
            // a full resync if it lost our record); resend full if it does.
            let want_full = post(&cred, &changed, full_due);
            if want_full && !full_due {
                post(&cred, &snap, true);
            }
            last = snap;
            cycle = cycle.wrapping_add(1);
            std::thread::sleep(INTERVAL);
        }
    });
}

// main.rs declares winupdate on Windows only; its pure parts are built here so
// their tests also run on macOS and Linux.
#[cfg(all(test, not(windows)))]
#[path = "winupdate/format.rs"]
mod wua_format;
#[cfg(all(test, not(windows)))]
#[path = "winupdate/cache.rs"]
mod wua_cache;

#[cfg(all(test, target_os = "linux"))]
mod linux_packages_tests {
    /// The Linux package list is whole (not the old first 60) and tab-separated after its header.
    #[test]
    fn the_linux_package_list_is_complete() {
        let out = super::run(super::LINUX_PACKAGES);
        let mut it = out.lines();
        assert_eq!(it.next(), Some("#pkgs\tname\tversion\tarch\tkind\tsource"), "{out}");
        let rows: Vec<&str> = it.collect();
        assert!(rows.iter().all(|r| r.split('\t').count() == 5), "{out}");
        if let Ok(o) = std::process::Command::new("sh").arg("-c").arg("dpkg-query -W -f='${db:Status-Status}\\n' | grep -cx installed").output() {
            let n: usize = String::from_utf8_lossy(&o.stdout).trim().parse().unwrap_or(0);
            if n > 0 {
                assert_eq!(rows.iter().filter(|r| r.ends_with("\tdeb")).count(), n, "every installed deb is listed");
            }
        }
    }
}
