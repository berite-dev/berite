---
revision_date: 2027-01-02
---

# VMs

Servers that send their own report. [VMs](../use/vms.md) shows the setup in the app.

## Add a VM

`POST /v1/vms` with a name and an Admin's token. The name has 1 to 63 letters, digits, dots, dashes or underscores. The answer is the only time the VM's token is shown.

```console
$ curl -s -i -H "$auth" -H 'Content-Type: application/json' -d '{"name":"db-1"}' http://127.0.0.1:8080/v1/vms
HTTP/1.1 201 Created
Content-Type: application/json

{"id":5,"name":"db-1","token":"brt_…"}
```

A name that is taken, in capitals or not, gets `409` and `{"error":"there is a VM of this name"}`.

## List VMs

`GET /v1/vms` returns the VMs by name:

```json
{
  "vms": [
    {
      "id": 3,
      "name": "web-1",
      "created_at": "2027-01-02T18:19:12.615895+03:00",
      "reported_at": "2027-01-02T18:34:25.291051+03:00",
      "stale": false,
      "scan_id": 4,
      "status": "done",
      "report": {"os": "debian 12", "kernel": "6.1.0-61-cloud-amd64", "reboot": false, "packages": 322, "kernel_package": "linux"},
      "findings": {"low": 838, "high": 1071, "medium": 1988, "critical": 106}
    }
  ],
  "windows": true
}
```

| Field | Meaning |
|---|---|
| `stale` | `true` after two days without a report |
| `scan_id`, `status` | The scan of the last report; `null` before the first one |
| `report.reboot` | A newer kernel, or an installed update of Windows, waits for a restart |
| `report.kernel_package` | The package of the running kernel; empty if it is none, and then it isn't checked |
| `report.windows` | Only for Windows: its build, revision and installed updates |
| `findings` | The open ones by severity; a severity without any is left out |
| `windows` | Whether this install takes reports of Windows (`BERITE_VM_WINDOWS`) |

The findings of a VM have the asset `vm://` and its name. Its scans are in [`GET /v1/scans?type=vm`](scans.md).

## Remove a VM

`DELETE /v1/vms/{id}` with the token of a Team lead or an Admin answers `204 No Content`. The VM's token stops working, its running scan is canceled and its open findings are marked fixed.

## Send a report

`POST /v1/vms/report` with the token of the VM. No other token works here, and that one works nowhere else. The body is plain text, at most 4 MiB: one fact per line, its fields separated by tabs.

| Line | Fields |
|---|---|
| `os` | `ID` and `VERSION_ID` of `/etc/os-release` |
| `kernel` | `uname -r` |
| `reboot` | none; only if a restart is pending |
| `deb` | name, status (`ii `), version, architecture, source package, source version |
| `rpm` | name, epoch, version, release, architecture, source RPM, and the module if `rpm` knows it |
| `windows` | name, build, revision, installation type (`Server` or `Client`), architecture (`AMD64` or `ARM64`); instead of `os` and `kernel` |
| `kb` | an installed update, such as `KB5133464` |

It answers `202 Accepted` and starts a scan:

```json
{"id":3,"packages":322,"status":"queued"}
```

A report replaces everything the last one said. So one without packages is refused, as it would mark every finding fixed:

| Status | `error` |
|---|---|
| `400` | `invalid report: it lists no packages` |
| `400` | `invalid report: there is no vulnerability data for "arch"` |
| `400` | `invalid report: there is no current vulnerability data for build 99999 of Windows` |
| `401` | `this is not the token of a VM` |
| `409` | `the check of Windows is off: an Admin sets BERITE_VM_WINDOWS=on` |
| `413` | `report over 4 MiB` |
| `429` | `the last report is less than a minute old; try again later` |
