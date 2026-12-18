import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { build as tsupBuild } from "tsup";

const rootDir = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const outDir = path.join(rootDir, "dist-installers");
const pkg = JSON.parse(fs.readFileSync(path.join(rootDir, "package.json"), "utf8"));
const version = pkg.version;

function ensureDir(dir) {
  fs.mkdirSync(dir, { recursive: true });
}

function generateWixSource(ver) {
  // Normalized 3-part MSI ProductVersion (Major.Minor.Patch)
  const cleanVer = ver.replace(/[^0-9.]/g, "").split(".").slice(0, 3).join(".") || "0.2.10";
  return `<?xml version="1.0" encoding="UTF-8"?>
<Wix xmlns="http://schemas.microsoft.com/wix/2006/wi">
  <Product Id="*"
           Name="RitualDev AgentShield Endpoint Agent"
           Language="1033"
           Version="${cleanVer}"
           Manufacturer="RitualDev Lab"
           UpgradeCode="E4D8B9B2-7A42-4D5A-9C3E-2F4B8D51A801">
    <Package InstallerVersion="500" Compressed="yes" InstallScope="perMachine" Platform="x64" />
    <MajorUpgrade DowngradeErrorMessage="A newer version of RitualDev AgentShield is already installed." />
    <MediaTemplate EmbedCab="yes" />

    <Property Id="ORG_ID" Value="UNCONFIGURED" Secure="yes" />
    <Property Id="ENROLL_TOKEN" Value="UNCONFIGURED" Hidden="yes" Secure="yes" />
    <Property Id="ENDPOINT" Value="https://shield.ritualdev.in" Secure="yes" />

    <Directory Id="TARGETDIR" Name="SourceDir">
      <Directory Id="ProgramFiles64Folder">
        <Directory Id="RitualDevRoot" Name="RitualDev">
          <Directory Id="INSTALLFOLDER" Name="AgentShield">
            <Component Id="AgentShieldBinaryComponent" Guid="71C61C93-4F2C-40E8-9F83-102B8A67D001" Win64="yes">
              <File Id="AgentShieldExe" Source="agentshield.exe" KeyPath="yes" />
              <Environment Id="PATH" Name="PATH" Value="[INSTALLFOLDER]" Permanent="no" Part="last" Action="set" System="yes" />
            </Component>
          </Directory>
        </Directory>
      </Directory>
    </Directory>

    <CustomAction Id="WriteMdmEnrollJson"
                  Directory="INSTALLFOLDER"
                  ExeCommand="powershell.exe -NoProfile -ExecutionPolicy Bypass -Command &quot;New-Item -ItemType Directory -Force -Path ($env:ProgramData + '\\RitualDev') | Out-Null; if ('[ORG_ID]' -ne 'UNCONFIGURED' -and '[ENROLL_TOKEN]' -ne 'UNCONFIGURED') { @{ orgId='[ORG_ID]'; token='[ENROLL_TOKEN]'; endpoint='[ENDPOINT]'; managedBy='msi-intune' } | ConvertTo-Json | Set-Content -Path ($env:ProgramData + '\\RitualDev\\enroll.json') -Encoding UTF8 }&quot;"
                  Execute="deferred"
                  Impersonate="no"
                  Return="ignore" />

    <CustomAction Id="RunFleetEnroll"
                  FileKey="AgentShieldExe"
                  ExeCommand="fleet-enroll --all-users --quiet"
                  Execute="deferred"
                  Impersonate="no"
                  Return="ignore" />

    <CustomAction Id="InstallFleetDaemon"
                  FileKey="AgentShieldExe"
                  ExeCommand="fleet-daemon install --quiet"
                  Execute="deferred"
                  Impersonate="no"
                  Return="ignore" />

    <InstallExecuteSequence>
      <Custom Action="WriteMdmEnrollJson" After="InstallFiles">NOT Installed AND ORG_ID &lt;&gt; "UNCONFIGURED" AND ENROLL_TOKEN &lt;&gt; "UNCONFIGURED"</Custom>
      <Custom Action="RunFleetEnroll" After="WriteMdmEnrollJson">NOT Installed</Custom>
      <Custom Action="InstallFleetDaemon" After="RunFleetEnroll">NOT Installed</Custom>
    </InstallExecuteSequence>

    <Feature Id="ProductFeature" Title="RitualDev AgentShield" Level="1">
      <ComponentRef Id="AgentShieldBinaryComponent" />
    </Feature>
  </Product>
</Wix>
`;
}

function generateMacScripts() {
  const postinstall = `#!/usr/bin/env bash
set -euo pipefail
mkdir -p /etc/ritualdev /usr/local/bin
chmod 755 /usr/local/bin/agentshield

# Read Managed Preferences plist deployed by Jamf/Kandji if enroll.json doesn't exist yet
MANAGED_PLIST="/Library/Managed Preferences/in.ritualdev.agentshield.plist"
ENROLL_FILE="/etc/ritualdev/enroll.json"
if [[ ! -f "$ENROLL_FILE" && -f "$MANAGED_PLIST" ]]; then
  ORG_ID="$(/usr/libexec/PlistBuddy -c 'Print :OrgId' "$MANAGED_PLIST" 2>/dev/null || true)"
  TOKEN="$(/usr/libexec/PlistBuddy -c 'Print :EnrollToken' "$MANAGED_PLIST" 2>/dev/null || true)"
  ENDPOINT="$(/usr/libexec/PlistBuddy -c 'Print :Endpoint' "$MANAGED_PLIST" 2>/dev/null || echo 'https://shield.ritualdev.in')"
  if [[ -n "$ORG_ID" && -n "$TOKEN" ]]; then
    cat > "$ENROLL_FILE" <<EOF
{
  "orgId": "\${ORG_ID}",
  "token": "\${TOKEN}",
  "endpoint": "\${ENDPOINT}",
  "managedBy": "pkg-mdm"
}
EOF
    chmod 644 "$ENROLL_FILE"
  fi
fi

/usr/local/bin/agentshield fleet-enroll --all-users --quiet || true
/usr/local/bin/agentshield fleet-daemon install --quiet || true
exit 0
`;
  const distributionXml = `<?xml version="1.0" encoding="utf-8"?>
<installer-gui-script minSpecVersion="2">
  <title>RitualDev AgentShield Enterprise Agent</title>
  <options customize="never" require-scripts="false" hostArchitectures="x86_64,arm64"/>
  <choices-outline>
    <line choice="default">
      <line choice="in.ritualdev.agentshield"/>
    </line>
  </choices-outline>
  <choice id="default"/>
  <choice id="in.ritualdev.agentshield" visible="false">
    <pkg-ref id="in.ritualdev.agentshield"/>
  </choice>
  <pkg-ref id="in.ritualdev.agentshield" version="${version}" onConclusion="none">agentshield-component.pkg</pkg-ref>
</installer-gui-script>
`;
  return { postinstall, distributionXml };
}

function generateLinuxDebFiles(ver, arch = "amd64") {
  const cleanVer = ver.replace(/[^0-9A-Za-z.+~-]/g, "");
  const control = `Package: ritualdev-agentshield
Version: ${cleanVer}
Section: utils
Priority: optional
Architecture: ${arch}
Maintainer: RitualDev Lab <support@ritualdev.in>
Homepage: https://ritualdev.in/agentshield/
Description: Zero-leak AI secret redactor, sandbox & zero-touch MDM endpoint agent
 Standalone binary with multi-user AI IDE wiring, offline diagnostic spooling,
 and signed policy sync from https://shield.ritualdev.in.
`;
  const postinst = `#!/usr/bin/env bash
set -euo pipefail
chmod 755 /usr/local/bin/agentshield
/usr/local/bin/agentshield fleet-enroll --all-users --quiet || true
/usr/local/bin/agentshield fleet-daemon install --quiet || true
exit 0
`;
  const prerm = `#!/usr/bin/env bash
set -euo pipefail
if command -v systemctl >/dev/null 2>&1; then
  systemctl disable --now agentshield-fleet.timer >/dev/null 2>&1 || true
fi
exit 0
`;
  return { control, postinst, prerm };
}

async function main() {
  ensureDir(outDir);
  console.log(`🔨 Building self-contained AgentShield v${version} standalone bundle...`);

  await tsupBuild({
    entry: { agentshield: path.join(rootDir, "src/cli.ts") },
    outDir,
    format: ["cjs"],
    platform: "node",
    target: "node20",
    noExternal: [/.*/],
    splitting: false,
    sourcemap: false,
    minify: true,
    clean: true,
    shims: true,
    define: {
      __AGENTSHIELD_VERSION__: JSON.stringify(version),
    },
  });

  // Ensure emitted bundle uses .cjs extension cleanly regardless of package.json type=module
  const jsOut = path.join(outDir, "agentshield.js");
  const cjsOut = path.join(outDir, "agentshield.cjs");
  if (fs.existsSync(jsOut) && !fs.existsSync(cjsOut)) {
    fs.renameSync(jsOut, cjsOut);
  }

  fs.writeFileSync(
    path.join(outDir, "sea-config.json"),
    `${JSON.stringify(
      {
        main: "dist-installers/agentshield.cjs",
        output: "dist-installers/agentshield-sea.blob",
        disableExperimentalSEAWarning: true,
        useCodeCache: true,
      },
      null,
      2,
    )}\n`,
    "utf8",
  );

  // Windows MSI metadata
  const winDir = path.join(outDir, "windows");
  ensureDir(winDir);
  fs.writeFileSync(path.join(winDir, "RitualDevShield.wxs"), generateWixSource(version), "utf8");

  // macOS PKG scripts & distribution XML
  const macDir = path.join(outDir, "macos");
  ensureDir(path.join(macDir, "scripts"));
  const { postinstall, distributionXml } = generateMacScripts();
  fs.writeFileSync(path.join(macDir, "scripts", "postinstall"), postinstall, { encoding: "utf8", mode: 0o755 });
  fs.writeFileSync(path.join(macDir, "Distribution.xml"), distributionXml, "utf8");

  // Linux DEB control files
  for (const debArch of ["amd64", "arm64"]) {
    const debMetaDir = path.join(outDir, `linux-${debArch}`, "DEBIAN");
    ensureDir(debMetaDir);
    const { control, postinst, prerm } = generateLinuxDebFiles(version, debArch);
    fs.writeFileSync(path.join(debMetaDir, "control"), control, "utf8");
    fs.writeFileSync(path.join(debMetaDir, "postinst"), postinst, { encoding: "utf8", mode: 0o755 });
    fs.writeFileSync(path.join(debMetaDir, "prerm"), prerm, { encoding: "utf8", mode: 0o755 });
  }

  console.log(`✅ Standalone bundle & OS installer manifests written to ${outDir}`);
}

main().catch((err) => {
  console.error("❌ build-standalone failed:", err);
  process.exit(1);
});
