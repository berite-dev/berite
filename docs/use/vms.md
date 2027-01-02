---
revision_date: 2027-01-02
---

# VMs

Berite can check your servers for known vulnerabilities, whether they are virtual machines or not. Each server sends a short report once a day: its operating system, its running kernel and its installed packages, or for Windows its version and installed updates. Berite never logs in to a server, so it holds no SSH key or password for one.

Linux works on every install. [Windows](#windows) is an optional part you switch on.

## Add a VM

1. As an Admin, open **VMs**, type a name such as `web-1` and select **Add VM**.
2. Berite shows four commands. Run them on the VM. They store the address and token, install the [report script](#what-the-script-sends), have cron run it every day at 05:17, and send the first report.
3. The VM's row shows the report and, when its scan is done, the open findings.

The token is shown only once. It can send the report of this one VM and nothing else: it can't read a finding or start another scan. If you lose it, remove the VM and add it again under the same name.

The last command prints Berite's answer:

```console
$ sudo /usr/local/bin/berite-vm-report
{"id":3,"packages":322,"status":"queued"}
```

The script needs `curl`, and the VM must reach Berite at the address you see in the commands. Use HTTPS, as for the app: without it, anyone on the way can read the token.

## Which systems

| System | Checked with |
|---|---|
| Debian, Ubuntu, Raspbian | Grype |
| RHEL, CentOS, Rocky Linux, AlmaLinux, Oracle Linux, Scientific Linux, Fedora, Amazon Linux, SUSE Linux Enterprise, Azure Linux, CBL-Mariner, Photon OS | Grype |
| [Windows and Windows Server](#windows) | Vuls, if you switch it on |

Berite refuses the report of any other system, because it has no vulnerability data for it and the VM would look clean:

```json
{"error":"invalid report: there is no vulnerability data for \"arch\""}
```

We tested Linux on a Debian 12 virtual machine, and the script alone in containers of Debian 12, Ubuntu 22.04, Rocky Linux 9.3, CentOS 7, SUSE Linux Enterprise 15.6 and Amazon Linux 2023.

Only packages of the system's own package manager are checked. For software you installed another way, scan its [folder](scans.md) or [container image](container-images.md).

## The kernel

An old kernel has thousands of known vulnerabilities, and a server often keeps several kernels installed. So Berite checks only the kernel that is **running**, and shows all its vulnerabilities as one problem, `linux` or `kernel`.

Installing a newer kernel changes nothing until the server restarts. Berite says so in the VM's row: "Restart this VM: a newer kernel is installed but not running."

If the running kernel isn't an installed package, for example because you built it yourself or because the "server" is a container, the scan has a [coverage gap](coverage-gaps.md) that says the kernel wasn't checked.

## Servers that stop reporting

A server that is off, or whose script fails, keeps its last findings. After two days without a report, its row says "No report for two days. The findings may be out of date", and the top of the page counts such servers.

## Remove a VM

A Team lead or an Admin selects **Remove** in its row. Its token stops working at once and its open findings are marked fixed, as the server is gone. Delete the script and `/etc/berite-vm.conf` on the VM yourself, if it still exists.

## What the script sends

The script is a page of shell that you can read at `/app/vm-report.sh` on your Berite, or at `/app/vm-report.ps1` for Windows. It sends the name and version of the system, the running kernel, and each installed package with its version and source package. It sends no host name, address, user, file or process.

## Windows

For Windows, Berite uses [Vuls](https://github.com/future-architect/vuls), which knows which update fixes what. It is off by default, because its data takes more disk. To switch it on:

1. Add `windows` to your existing `COMPOSE_PROFILES` line in `.env`, and add this line:

    ```
    BERITE_VM_WINDOWS=on
    ```

2. Have **20 GB more free disk** where `BERITE_VULNDB_DIR` is. Each update of the data downloads 325 MB, unpacks it to 17 GB for about 3 minutes, and keeps 1 GB. With less room, `dbupdate` stops that step before it starts; the data for everything else is updated first.
3. Start the new container image and fetch the data:

    ```sh
    docker compose up -d --wait
    docker compose run --rm dbupdate
    ```

On Kubernetes, set `vm.windows: "on"` and give the `vulndb` claim 30 GB: see [Change settings](../run/helm/settings.md#turn-on-a-feature).

Then add the VM as above and pick **Windows**. Run the commands in PowerShell as an Administrator. They keep the script and token in `C:\ProgramData\Berite`, which only Administrators and the system can open, and add a daily scheduled task.

!!! warning "Not verified yet"
    We ran `dbupdate` and the scans directly, not through Docker Compose or the Helm chart with Windows switched on.

### Versions of Windows

| | Versions |
|---|---|
| Windows Server | 2016, 2019, 2022, 2025 |
| Windows 11 | 23H2, 24H2, 25H2, 26H1 |
| Windows 10 | 22H2, 21H2, 1809, 1607 |

Berite refuses the report of any other version, such as Windows Server 2012 R2 or Windows 10 1909. Microsoft no longer says which vulnerabilities those have, so even with every update installed they would look clean and not be safe. A version newer than these is refused too, until a Berite update knows it:

```json
{"error":"invalid report: there is no current vulnerability data for build 99999 of Windows"}
```

### Reading the results

A Windows server has two problems at most:

| Problem | What to do |
|---|---|
| `microsoft/windows` | Install the missing updates. Each vulnerability names the update that fixes it, such as KB5131090. The newest cumulative update includes the earlier ones, but the .NET Framework has a cumulative update of its own. |
| `microsoft/windows-settings` | No update fixes these. Microsoft names a setting to change or another step. Berite can't see whether you did it, so [ignore](triage.md) each one with a note when it is done. |

An update counts only after the restart it asks for. Until then, the VM's row says "Restart this VM: installed updates wait for it."

This is what we saw on a Windows Server 2022 from Microsoft's evaluation image:

| State of the server | Open findings |
|---|---|
| As installed, build 20348.587 of 2022 | 6,352 |
| Cumulative update of December 2026 (KB5143584) installed, not restarted | 6,352, and the note to restart |
| After the restart, build 20348.6019 | 89: 80 that the missing update of the .NET Framework fixes, 6 settings, and 3 that need an update of their own |

Findings of Windows have no "Known exploited" mark and no risk number. Vuls checks Windows itself and what its updates cover, not other programs on the server.
