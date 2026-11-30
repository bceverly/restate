/*
 * Copyright (c) 2026 Bryan C. Everly
 * SPDX-License-Identifier: BSD-2-Clause
 */
#include "winauto.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* What a FirstLogonCommands command line may hold, with room to spare:
 * Windows takes 1024 characters. */
#define CHUNK 900

/* Where the first sign-in puts what it is given, the Administrators' and
 * SYSTEM's alone, and removes when it is done. */
#define REBUILD_DIR "C:\\ProgramData\\restate\\rebuild"

static void xml(struct rs_buf *b, const char *s)
{
    for (; s && *s; s++)
    {
        switch (*s)
        {
        case '&':
            rs_buf_addstr(b, "&amp;");
            break;
        case '<':
            rs_buf_addstr(b, "&lt;");
            break;
        case '>':
            rs_buf_addstr(b, "&gt;");
            break;
        case '"':
            rs_buf_addstr(b, "&quot;");
            break;
        default:
            rs_buf_addc(b, *s);
            break;
        }
    }
}

/* `s` inside an XML comment, which may not hold "--": each made "- -". */
static void comment(struct rs_buf *b, const char *s)
{
    for (; s && *s; s++)
    {
        rs_buf_addc(b, *s);
        if (*s == '-' && s[1] == '-')
        {
            rs_buf_addc(b, ' ');
        }
    }
}

/* `s` as a PowerShell string in single quotes. */
static void ps_quote(struct rs_buf *b, const char *s)
{
    rs_buf_addc(b, '\'');
    for (; s && *s; s++)
    {
        if (*s == '\'')
        {
            rs_buf_addc(b, '\'');
        }
        rs_buf_addc(b, *s);
    }
    rs_buf_addc(b, '\'');
}

/* The edition Windows Setup is told to install, as its media names it:
 * "Windows 11 Pro" for a "Microsoft Windows 11 Pro" of EditionID
 * Professional. */
static char *edition_name(const struct rs_jval *sys)
{
    static const struct {
        const char *id;
        const char *name;
    } editions[] = {
        { "Core", "Home" },
        { "CoreSingleLanguage", "Home Single Language" },
        { "Professional", "Pro" },
        { "ProfessionalWorkstation", "Pro for Workstations" },
        { "ProfessionalEducation", "Pro Education" },
        { "Education", "Education" },
        { "Enterprise", "Enterprise" },
    };
    const char *pretty = rs_jobject_str(sys, "pretty_name");
    const char *id = rs_jobject_str(sys, "edition");
    const char *major = pretty && strstr(pretty, "Windows 10") ? "10" : "11";
    size_t      i;

    for (i = 0; id && i < sizeof(editions) / sizeof(editions[0]); i++)
    {
        if (strcmp(id, editions[i].id) == 0)
        {
            return rs_xasprintf("Windows %s %s", major, editions[i].name);
        }
    }
    return rs_xasprintf("Windows %s Pro", major);
}

static const char *component_arch(const struct rs_jval *sys)
{
    const char *arch = rs_jobject_str(sys, "arch");

    return arch && strcmp(arch, "aarch64") == 0 ? "arm64" : "amd64";
}

static void component(struct rs_buf *b, const char *name, const char *arch)
{
    rs_buf_addf(b,
                "    <component name=\"%s\" processorArchitecture=\"%s\" "
                "publicKeyToken=\"31bf3856ad364e35\" language=\"neutral\" "
                "versionScope=\"nonSxS\">\n",
                name, arch);
}

static void locales(struct rs_buf *b, const char *locale, bool pe)
{
    if (pe)
    {
        rs_buf_addstr(b, "      <SetupUILanguage><UILanguage>");
        xml(b, locale);
        rs_buf_addstr(b, "</UILanguage></SetupUILanguage>\n");
    }
    rs_buf_addstr(b, "      <InputLocale>");
    xml(b, locale);
    rs_buf_addstr(b, "</InputLocale>\n      <SystemLocale>");
    xml(b, locale);
    rs_buf_addstr(b, "</SystemLocale>\n      <UILanguage>");
    xml(b, locale);
    rs_buf_addstr(b, "</UILanguage>\n      <UserLocale>");
    xml(b, locale);
    rs_buf_addstr(b, "</UserLocale>\n");
}

/* A file the first sign-in writes, `name` in REBUILD_DIR, from base64. */
static void secret(struct rs_buf *ps, const char *name, const char *b64)
{
    rs_buf_addf(ps, "[IO.File]::WriteAllBytes('%s\\%s', [Convert]::FromBase64String('",
                REBUILD_DIR, name);
    rs_buf_addstr(ps, b64);
    rs_buf_addstr(ps, "'))\n");
}

/* What the first sign-in runs, as PowerShell: the features, restate, the
 * restore, the --first-boot files, and the rebuild's own files removed. */
static void rebuild_script(const struct rs_jval *machine, const struct rs_auto_opts *o,
                           struct rs_buf *ps)
{
    const struct rs_jval *sys = rs_jobject_get(machine, "system");
    const struct rs_jval *features = o->packages ? rs_jobject_get(o->packages, "features") : NULL;
    const char           *arch = rs_jobject_str(sys, "arch");
    size_t                i;

    rs_buf_addstr(ps, "$ErrorActionPreference = 'Continue'\n");
    rs_buf_addstr(ps, "Start-Transcript -Path 'C:\\Windows\\Temp\\restate-rebuild.log'\n");
    if (features && features->type == RS_JARRAY && features->n > 0)
    {
        rs_buf_addstr(ps, "Enable-WindowsOptionalFeature -Online -NoRestart -All -FeatureName @(");
        for (i = 0; i < features->n; i++)
        {
            const char *name = rs_jobject_str(&features->items[i], "name");

            if (name)
            {
                rs_buf_addstr(ps, i > 0 ? ", " : "");
                ps_quote(ps, name);
            }
        }
        rs_buf_addstr(ps, ") | Out-Null\n");
    }
    /* restate, from its package at the root of a drive: the installation
     * media's, beside this file. */
    rs_buf_addf(ps,
                "$msi = Get-PSDrive -PSProvider FileSystem | ForEach-Object { "
                "Get-ChildItem -Path $_.Root -Filter 'restate-*-windows-%s.msi' "
                "-ErrorAction SilentlyContinue } | Select-Object -First 1\n",
                arch && strcmp(arch, "aarch64") == 0 ? "aarch64" : "x86_64");
    rs_buf_addstr(ps, "if (-not $msi) { throw 'no restate-*-windows-*.msi at the root of any "
                      "drive: put it beside autounattend.xml' }\n");
    rs_buf_addstr(ps, "Start-Process msiexec.exe -Wait -ArgumentList '/i', "
                      "('\"' + $msi.FullName + '\"'), '/qn', '/norestart'\n");
    rs_buf_addstr(ps, "$restate = Join-Path $env:ProgramFiles 'restate\\restate.exe'\n");
    rs_buf_addf(ps, "New-Item -ItemType Directory -Force '%s' | Out-Null\n", REBUILD_DIR);
    rs_buf_addf(ps, "icacls '%s' /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' "
                    "'*S-1-5-32-544:(OI)(CI)F' | Out-Null\n",
                REBUILD_DIR);
    rs_buf_addstr(ps, "$restore = @('restore', '--root', 'C:\\', '--exclude', "
                      "'/Windows/System32/config')\n");
    if (o->trust && strcmp(o->trust, "--allow-unverified") == 0)
    {
        rs_buf_addstr(ps, "$restore += '--allow-unverified'\n");
    } else if (o->trust_keyring)
    {
        secret(ps, "trusted.gpg", o->trust_keyring);
        rs_buf_addf(ps, "$restore += @('--trusted-key', '%s\\trusted.gpg')\n", REBUILD_DIR);
    }
    if (o->from)
    {
        secret(ps, "token", o->from->token);
        rs_buf_addf(ps, "$restore += @('--repository-token-file', '%s\\token')\n", REBUILD_DIR);
        if (o->from->ca)
        {
            secret(ps, "ca.pem", o->from->ca);
            rs_buf_addf(ps, "$restore += @('--repository-ca-file', '%s\\ca.pem')\n", REBUILD_DIR);
        }
        for (i = 0; i < o->from->npins; i++)
        {
            rs_buf_addstr(ps, "$restore += @('--repository-pin-sha256', ");
            ps_quote(ps, o->from->pins[i]);
            rs_buf_addstr(ps, ")\n");
        }
        if (o->from->key)
        {
            secret(ps, "key.gpg", o->from->key);
            rs_buf_addf(ps, "$restore += @('--decrypt-with', '%s\\key.gpg')\n", REBUILD_DIR);
        }
        rs_buf_addstr(ps, "$restore += ");
        ps_quote(ps, o->from->ref);
        rs_buf_addstr(ps, "\n");
    } else
    {
        rs_buf_addstr(ps, "$restore += ");
        ps_quote(ps, o->image_at ? o->image_at : "CHANGE-ME: the image, as this machine sees it");
        rs_buf_addstr(ps, "\n");
    }
    rs_buf_addstr(ps, "& $restate @restore\n");
    for (i = 0; i < o->nfirst_boot; i++)
    {
        char         *name = rs_xasprintf("first-boot-%02zu-%s", i + 1, o->first_boot[i].name);
        bool          ps1 = strlen(name) > 4 && strcmp(name + strlen(name) - 4, ".ps1") == 0;
        struct rs_buf b64;

        rs_buf_init(&b64);
        rs_base64_encode(&b64, o->first_boot[i].text, strlen(o->first_boot[i].text));
        secret(ps, name, b64.data ? b64.data : "");
        rs_buf_free(&b64);
        if (ps1)
        {
            rs_buf_addf(ps, "& powershell -NoProfile -ExecutionPolicy Bypass -File '%s\\%s'\n",
                        REBUILD_DIR, name);
        } else
        {
            rs_buf_addf(ps, "& cmd.exe /c '%s\\%s'\n", REBUILD_DIR, name);
        }
        free(name);
    }
    rs_buf_addf(ps, "Remove-Item -Recurse -Force '%s'\n", REBUILD_DIR);
    rs_buf_addstr(ps, "Stop-Transcript\n");
}

/* The first sign-in's commands: the script, a piece at a time into a
 * file -- a command is at most 1024 characters -- then run. */
static void first_logon(struct rs_buf *b, const char *script)
{
    static const char stage[] = "C:\\Windows\\Temp\\restate-rebuild";
    struct rs_buf     b64;
    size_t            at;
    unsigned          order = 0;

    rs_buf_init(&b64);
    rs_base64_encode(&b64, script, strlen(script));
    rs_buf_addstr(b, "      <FirstLogonCommands>\n");
    for (at = 0; at < b64.len; at += CHUNK)
    {
        size_t n = b64.len - at < CHUNK ? b64.len - at : CHUNK;

        rs_buf_addf(b,
                    "        <SynchronousCommand wcm:action=\"add\"><Order>%u</Order>"
                    "<CommandLine>cmd /c echo %.*s&gt;&gt;%s.b64</CommandLine>"
                    "</SynchronousCommand>\n",
                    ++order, (int)n, b64.data + at, stage);
    }
    rs_buf_addf(b,
                "        <SynchronousCommand wcm:action=\"add\"><Order>%u</Order>"
                "<CommandLine>powershell -NoProfile -Command \"[IO.File]::WriteAllBytes("
                "'%s.ps1', [Convert]::FromBase64String(((Get-Content '%s.b64') -join '')))"
                "\"</CommandLine></SynchronousCommand>\n",
                ++order, stage, stage);
    rs_buf_addf(b,
                "        <SynchronousCommand wcm:action=\"add\"><Order>%u</Order>"
                "<CommandLine>powershell -NoProfile -ExecutionPolicy Bypass -File %s.ps1"
                "</CommandLine><Description>restate: features, restate itself, the restore"
                "</Description></SynchronousCommand>\n",
                ++order, stage);
    rs_buf_addf(b,
                "        <SynchronousCommand wcm:action=\"add\"><Order>%u</Order>"
                "<CommandLine>cmd /c del /q %s.b64 %s.ps1</CommandLine></SynchronousCommand>\n",
                ++order, stage, stage);
    rs_buf_addstr(b, "      </FirstLogonCommands>\n");
    rs_buf_free(&b64);
}

bool rs_winauto(const struct rs_jval *machine, const struct rs_auto_opts *o, struct rs_buf *out,
                struct rs_buf *err)
{
    const struct rs_jval *sys = rs_jobject_get(machine, "system");
    const struct rs_jval *fw = rs_jobject_get(machine, "firmware");
    const struct rs_jval *users = rs_jobject_get(sys, "users");
    const char           *host = rs_jobject_str(sys, "hostname");
    const char           *locale = rs_jobject_str(sys, "locale");
    const char           *tz = rs_jobject_str(sys, "timezone");
    const char           *arch = component_arch(sys);
    const char           *fwtype = o->firmware ? o->firmware : rs_jobject_str(fw, "type");
    bool                  uefi = !fwtype || strcmp(fwtype, "bios") != 0;
    const char           *first_admin = NULL;
    char                 *edition = edition_name(sys);
    struct rs_buf         ps;
    size_t                i;

    if (o->clones)
    {
        rs_buf_addstr(err, "--clones is for Ubuntu's autoinstall files: a Windows copy is "
                           "Sysprep's to make");
        free(edition);
        return false;
    }
    locale = locale ? locale : "en-US";
    rs_buf_addstr(out, "<?xml version=\"1.0\" encoding=\"utf-8\"?>\n<!--\n");
    comment(out, "  restate autoinstall: ");
    comment(out, host ? host : "(no host name recorded)");
    comment(out, ", ");
    comment(out, edition);
    comment(out, ", as autounattend.xml.\n  Made by restate ");
    comment(out, o->version);
    comment(out, " from ");
    comment(out, o->image ? o->image : "the running system");
    rs_buf_addstr(out, ".\n\n");
    rs_buf_addstr(out,
                  "  Put it at the root of Windows' installation media (a USB stick made with\n"
                  "  Microsoft's Media Creation Tool), with restate's package for this\n"
                  "  processor beside it, restate-VERSION-windows-ARCH.msi: Setup reads it,\n"
                  "  ERASES THE FIRST DISK, installs Windows, and at the first sign-in turns\n"
                  "  the optional features on, installs restate and restores the files.\n\n"
                  "  Before using it, replace every CHANGE-ME: each user's password, which\n"
                  "  is in this file as Setup needs it (keep the file as you would the\n"
                  "  passwords), and, for an image, where it is. The registry's hives are\n"
                  "  not restored into the running system (see restate buildsheet).\n-->\n");
    rs_buf_addstr(out, "<unattend xmlns=\"urn:schemas-microsoft-com:unattend\" "
                       "xmlns:wcm=\"http://schemas.microsoft.com/WMIConfig/2002/State\">\n");

    /* windowsPE: the language, the disk, the edition. */
    rs_buf_addstr(out, "  <settings pass=\"windowsPE\">\n");
    component(out, "Microsoft-Windows-International-Core-WinPE", arch);
    locales(out, locale, true);
    rs_buf_addstr(out, "    </component>\n");
    component(out, "Microsoft-Windows-Setup", arch);
    rs_buf_addstr(out, "      <DiskConfiguration>\n"
                       "        <Disk wcm:action=\"add\">\n"
                       "          <DiskID>0</DiskID>\n"
                       "          <WillWipeDisk>true</WillWipeDisk>\n"
                       "          <CreatePartitions>\n");
    if (uefi)
    {
        rs_buf_addstr(out,
                      "            <CreatePartition wcm:action=\"add\"><Order>1</Order>"
                      "<Type>EFI</Type><Size>260</Size></CreatePartition>\n"
                      "            <CreatePartition wcm:action=\"add\"><Order>2</Order>"
                      "<Type>MSR</Type><Size>16</Size></CreatePartition>\n"
                      "            <CreatePartition wcm:action=\"add\"><Order>3</Order>"
                      "<Type>Primary</Type><Extend>true</Extend></CreatePartition>\n"
                      "          </CreatePartitions>\n"
                      "          <ModifyPartitions>\n"
                      "            <ModifyPartition wcm:action=\"add\"><Order>1</Order>"
                      "<PartitionID>1</PartitionID><Format>FAT32</Format><Label>System</Label>"
                      "</ModifyPartition>\n"
                      "            <ModifyPartition wcm:action=\"add\"><Order>2</Order>"
                      "<PartitionID>3</PartitionID><Format>NTFS</Format><Label>Windows</Label>"
                      "<Letter>C</Letter></ModifyPartition>\n");
    } else
    {
        rs_buf_addstr(out,
                      "            <CreatePartition wcm:action=\"add\"><Order>1</Order>"
                      "<Type>Primary</Type><Size>500</Size></CreatePartition>\n"
                      "            <CreatePartition wcm:action=\"add\"><Order>2</Order>"
                      "<Type>Primary</Type><Extend>true</Extend></CreatePartition>\n"
                      "          </CreatePartitions>\n"
                      "          <ModifyPartitions>\n"
                      "            <ModifyPartition wcm:action=\"add\"><Order>1</Order>"
                      "<PartitionID>1</PartitionID><Format>NTFS</Format><Label>System</Label>"
                      "<Active>true</Active></ModifyPartition>\n"
                      "            <ModifyPartition wcm:action=\"add\"><Order>2</Order>"
                      "<PartitionID>2</PartitionID><Format>NTFS</Format><Label>Windows</Label>"
                      "<Letter>C</Letter></ModifyPartition>\n");
    }
    rs_buf_addf(out,
                "          </ModifyPartitions>\n"
                "        </Disk>\n"
                "      </DiskConfiguration>\n"
                "      <ImageInstall>\n"
                "        <OSImage>\n"
                "          <InstallFrom><MetaData wcm:action=\"add\"><Key>/IMAGE/NAME</Key>"
                "<Value>%s</Value></MetaData></InstallFrom>\n"
                "          <InstallTo><DiskID>0</DiskID><PartitionID>%d</PartitionID>"
                "</InstallTo>\n"
                "        </OSImage>\n"
                "      </ImageInstall>\n"
                "      <UserData><AcceptEula>true</AcceptEula></UserData>\n"
                "    </component>\n"
                "  </settings>\n",
                edition, uefi ? 3 : 2);

    /* specialize: its name and its time zone. */
    rs_buf_addstr(out, "  <settings pass=\"specialize\">\n");
    component(out, "Microsoft-Windows-Shell-Setup", arch);
    rs_buf_addstr(out, "      <ComputerName>");
    xml(out, host ? host : "*");
    rs_buf_addstr(out, "</ComputerName>\n");
    if (tz)
    {
        rs_buf_addstr(out, "      <TimeZone>");
        xml(out, tz);
        rs_buf_addstr(out, "</TimeZone>\n");
    }
    rs_buf_addstr(out, "    </component>\n  </settings>\n");

    /* oobeSystem: no questions, its users, and the first sign-in's work. */
    rs_buf_addstr(out, "  <settings pass=\"oobeSystem\">\n");
    component(out, "Microsoft-Windows-International-Core", arch);
    locales(out, locale, false);
    rs_buf_addstr(out, "    </component>\n");
    component(out, "Microsoft-Windows-Shell-Setup", arch);
    rs_buf_addstr(out, "      <OOBE>\n"
                       "        <HideEULAPage>true</HideEULAPage>\n"
                       "        <HideOnlineAccountScreens>true</HideOnlineAccountScreens>\n"
                       "        <HideWirelessSetupInOOBE>true</HideWirelessSetupInOOBE>\n"
                       "        <ProtectYourPC>3</ProtectYourPC>\n"
                       "      </OOBE>\n"
                       "      <UserAccounts>\n"
                       "        <LocalAccounts>\n");
    for (i = 0; users && users->type == RS_JARRAY && i < users->n; i++)
    {
        const struct rs_jval *u = &users->items[i];
        const struct rs_jval *off = rs_jobject_get(u, "disabled");
        const char           *name = rs_jobject_str(u, "name");

        if (!name || (off && off->type == RS_JBOOL && off->b))
        {
            continue;
        }
        /* The first who was able to sign in is an administrator, signed in
         * once to do the rest; the others, users, until they are made more. */
        rs_buf_addstr(out, "          <LocalAccount wcm:action=\"add\"><Name>");
        xml(out, name);
        rs_buf_addstr(out, "</Name><Group>");
        rs_buf_addstr(out, first_admin ? "Users" : "Administrators");
        rs_buf_addstr(out, "</Group><Password><Value>CHANGE-ME-");
        xml(out, name);
        rs_buf_addstr(out, "</Value><PlainText>true</PlainText></Password></LocalAccount>\n");
        first_admin = first_admin ? first_admin : name;
    }
    if (!first_admin)
    {
        first_admin = "restate";
        rs_buf_addstr(out, "          <LocalAccount wcm:action=\"add\"><Name>restate</Name>"
                           "<Group>Administrators</Group><Password><Value>CHANGE-ME-restate"
                           "</Value><PlainText>true</PlainText></Password></LocalAccount>\n");
    }
    rs_buf_addstr(out, "        </LocalAccounts>\n      </UserAccounts>\n"
                       "      <AutoLogon><Enabled>true</Enabled><LogonCount>1</LogonCount>"
                       "<Username>");
    xml(out, first_admin);
    rs_buf_addstr(out, "</Username><Password><Value>CHANGE-ME-");
    xml(out, first_admin);
    rs_buf_addstr(out, "</Value><PlainText>true</PlainText></Password></AutoLogon>\n");
    rs_buf_init(&ps);
    rebuild_script(machine, o, &ps);
    first_logon(out, ps.data ? ps.data : "");
    rs_buf_free(&ps);
    rs_buf_addstr(out, "    </component>\n  </settings>\n</unattend>\n");
    free(edition);
    return true;
}
