/*
 * Copyright (c) 2026 Bryan C. Everly
 * SPDX-License-Identifier: BSD-2-Clause
 */
#include "winfo.h"

#include <stdlib.h>
#include <string.h>

#include "run.h"

#ifdef _WIN32

bool rs_winfo_json(const char *script, struct rs_jval *out, struct rs_buf *err)
{
    char                 *argv[8];
    struct rs_buf         text;
    struct rs_buf         errtext;
    struct rs_json_parser jp;
    int                   code = 0;
    bool                  ok;
    size_t                i;

    memset(out, 0, sizeof(*out));
    argv[0] = rs_xstrdup("powershell");
    argv[1] = rs_xstrdup("-NoProfile");
    argv[2] = rs_xstrdup("-NonInteractive");
    argv[3] = rs_xstrdup("-ExecutionPolicy");
    argv[4] = rs_xstrdup("Bypass");
    argv[5] = rs_xstrdup("-Command");
    /* UTF-8 out, whatever the console's code page. */
    argv[6] = rs_xasprintf("[Console]::OutputEncoding = [Text.Encoding]::UTF8; %s", script);
    argv[7] = NULL;
    rs_buf_init(&text);
    rs_buf_init(&errtext);
    ok = rs_run(RS_PROG_POWERSHELL, argv, &text, &errtext, &code, err) && code == 0;
    for (i = 0; argv[i]; i++)
    {
        free(argv[i]);
    }
    if (!ok && err->len == 0)
    {
        rs_buf_addf(err, "PowerShell failed: %s", errtext.data ? errtext.data : "");
    }
    if (ok)
    {
        rs_json_init(&jp, text.data ? text.data : "", text.len, err);
        ok = rs_json_value(&jp, out) && rs_json_at_end(&jp);
        if (!ok && err->len == 0)
        {
            rs_buf_addstr(err, "PowerShell's answer was not JSON");
        }
    }
    rs_buf_free(&text);
    rs_buf_free(&errtext);
    return ok;
}

/* `key` in `obj` made `v`'s copy, in place of what it was. */
static void put(struct rs_jval *obj, const char *key, const struct rs_jval *v)
{
    size_t i;

    if (!v || v->type == RS_JNULL)
    {
        return;
    }
    for (i = 0; i < obj->n; i++)
    {
        if (strcmp(obj->keys[i], key) == 0)
        {
            rs_jval_free(&obj->items[i]);
            rs_jval_copy(&obj->items[i], v);
            return;
        }
    }
    rs_jval_copy(rs_jobj_add(obj, key), v);
}

static struct rs_jval *object_member(struct rs_jval *obj, const char *key)
{
    struct rs_jval *v = (struct rs_jval *)(uintptr_t)rs_jobject_get(obj, key);

    if (!v)
    {
        v = rs_jobj_add(obj, key);
        rs_jval_set_object(v);
    }
    return v;
}

/* What Windows says of itself: the edition and version (the registry's
 * CurrentVersion), the machine and its processor (CIM), its firmware, its
 * local users, its physical network adapters, its disks, its volumes with
 * a drive letter, and which of them BitLocker protects. */
static const char machine_script[] =
    "$ErrorActionPreference = 'SilentlyContinue'; "
    "$cv = Get-ItemProperty 'HKLM:\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion'; "
    "$os = Get-CimInstance Win32_OperatingSystem; "
    "$cs = Get-CimInstance Win32_ComputerSystem; "
    "$cpu = @(Get-CimInstance Win32_Processor)[0]; "
    "$bios = Get-CimInstance Win32_BIOS; "
    "$fw = 'uefi'; $sb = $null; "
    "try { $sb = [bool](Confirm-SecureBootUEFI -ErrorAction Stop) } "
    "catch [System.PlatformNotSupportedException] { $fw = 'bios' } catch { }; "
    "[pscustomobject]@{ "
    "pretty_name = $os.Caption; edition = $cv.EditionID; display_version = $cv.DisplayVersion; "
    "build = \"$($cv.CurrentBuild).$($cv.UBR)\"; installation_type = $cv.InstallationType; "
    "hostname = $env:COMPUTERNAME; domain = $cs.Domain; part_of_domain = [bool]$cs.PartOfDomain; "
    "locale = (Get-Culture).Name; timezone = (Get-TimeZone).Id; "
    "users = @(Get-CimInstance Win32_UserAccount -Filter 'LocalAccount=True' | ForEach-Object { "
    "[pscustomobject]@{ name = $_.Name; sid = $_.SID; disabled = [bool]$_.Disabled } }); "
    "manufacturer = $cs.Manufacturer; model = $cs.Model; cpu = $cpu.Name; "
    "cpus = [int]$cs.NumberOfLogicalProcessors; memory = [uint64]$cs.TotalPhysicalMemory; "
    "firmware = $fw; secure_boot = $sb; bios_version = $bios.SMBIOSBIOSVersion; "
    "serial = \"$($bios.SerialNumber)\".Trim(); "
    "network = @(Get-NetAdapter -Physical | ForEach-Object { [pscustomobject]@{ "
    "name = $_.Name; mac = ($_.MacAddress -replace '-', ':').ToLower(); "
    "description = $_.InterfaceDescription } }); "
    "disks = @(Get-Disk | ForEach-Object { [pscustomobject]@{ number = [int]$_.Number; "
    "model = $_.FriendlyName; serial = \"$($_.SerialNumber)\".Trim(); size = [uint64]$_.Size; "
    "partition_style = \"$($_.PartitionStyle)\"; bus = \"$($_.BusType)\" } }); "
    "volumes = @(Get-Volume | Where-Object DriveLetter | ForEach-Object { "
    "[pscustomobject]@{ drive = \"$($_.DriveLetter):\"; filesystem = \"$($_.FileSystemType)\"; "
    "label = $_.FileSystemLabel; size = [uint64]$_.Size; free = [uint64]$_.SizeRemaining } }); "
    "bitlocker = @(Get-BitLockerVolume | ForEach-Object { [pscustomobject]@{ "
    "drive = $_.MountPoint; protection = \"$($_.ProtectionStatus)\" } }) "
    "} | ConvertTo-Json -Depth 4 -Compress";

void rs_winfo_machine(struct rs_jval *out)
{
    struct rs_jval  w;
    struct rs_buf   err;
    struct rs_jval *sys;
    struct rs_jval *hw;
    struct rs_jval *fw;
    const char     *type;

    rs_buf_init(&err);
    if (!rs_winfo_json(machine_script, &w, &err) || w.type != RS_JOBJECT)
    {
        struct rs_jval *notes = (struct rs_jval *)(uintptr_t)rs_jobject_get(out, "notes");

        if (notes)
        {
            char *n = rs_xasprintf("Windows' own description could not be read: %s",
                                   err.data ? err.data : "");

            rs_jval_set_string(rs_jarr_add(notes), n);
            free(n);
        }
        rs_buf_free(&err);
        rs_jval_free(&w);
        return;
    }
    rs_buf_free(&err);
    /* The system, as Linux's is described: its name, version, host name,
     * locale and time zone, its users, and whether it is a desktop. */
    sys = object_member(out, "system");
    put(sys, "pretty_name", rs_jobject_get(&w, "pretty_name"));
    put(sys, "edition", rs_jobject_get(&w, "edition"));
    put(sys, "version", rs_jobject_get(&w, "display_version"));
    put(sys, "build", rs_jobject_get(&w, "build"));
    put(sys, "hostname", rs_jobject_get(&w, "hostname"));
    put(sys, "domain", rs_jobject_get(&w, "domain"));
    put(sys, "part_of_domain", rs_jobject_get(&w, "part_of_domain"));
    put(sys, "locale", rs_jobject_get(&w, "locale"));
    put(sys, "timezone", rs_jobject_get(&w, "timezone"));
    put(sys, "install_date", rs_jobject_get(&w, "install_date"));
    put(sys, "users", rs_jobject_get(&w, "users"));
    type = rs_jobject_str(&w, "installation_type");
    if (type)
    {
        struct rs_jval t;
        char          *why = rs_xasprintf("Windows says its installation type is %s", type);

        memset(&t, 0, sizeof(t));
        rs_jval_set_string(&t, strcmp(type, "Client") == 0 ? "desktop" : "server");
        put(sys, "type", &t);
        rs_jval_free(&t);
        rs_jval_set_string(&t, why);
        put(sys, "type_evidence", &t);
        rs_jval_free(&t);
        free(why);
    }
    hw = object_member(out, "hardware");
    put(hw, "sys_vendor", rs_jobject_get(&w, "manufacturer"));
    put(hw, "product_name", rs_jobject_get(&w, "model"));
    put(hw, "cpu", rs_jobject_get(&w, "cpu"));
    put(hw, "cpus", rs_jobject_get(&w, "cpus"));
    put(hw, "memory", rs_jobject_get(&w, "memory"));
    put(hw, "serial", rs_jobject_get(&w, "serial"));
    put(hw, "network", rs_jobject_get(&w, "network"));
    fw = object_member(out, "firmware");
    put(fw, "type", rs_jobject_get(&w, "firmware"));
    put(fw, "secure_boot", rs_jobject_get(&w, "secure_boot"));
    put(fw, "version", rs_jobject_get(&w, "bios_version"));
    put(out, "disks", rs_jobject_get(&w, "disks"));
    put(out, "volumes", rs_jobject_get(&w, "volumes"));
    put(out, "bitlocker", rs_jobject_get(&w, "bitlocker"));
    rs_jval_free(&w);
}

#else

bool rs_winfo_json(const char *script, struct rs_jval *out, struct rs_buf *err)
{
    (void)script;
    memset(out, 0, sizeof(*out));
    rs_buf_addstr(err, "PowerShell is Windows'");
    return false;
}

void rs_winfo_machine(struct rs_jval *out)
{
    (void)out;
}

#endif
