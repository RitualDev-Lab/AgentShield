# Charm VHS script — AgentShield 45-second real disaster prevented demo
# Install VHS: https://github.com/charmbracelet/vhs
# Run: vhs assets/demo.tape

Output assets/demo.gif

Set Shell "powershell"
Set FontSize 15
Set Width 1160
Set Height 680
Set Padding 24
Set Theme "TokyoNight"
Set TypingSpeed 30ms

Hide
Type "function prompt { '$ ' }"
Enter
Type "function agentshield { node dist/cli.js @args }"
Enter
Type "Clear-Host"
Enter
Sleep 500ms
Show

Type "# Disaster #1: Cursor / Claude Code tries to read .env + obfuscated cat .e""nv"
Enter
Sleep 400ms
Type "agentshield demo"
Enter
Sleep 5s

Type "# Disaster #2: Export auditor-ready SOC 2 / HIPAA / PCI-DSS / GDPR / EU AI Act evidence"
Enter
Sleep 400ms
Type "agentshield report --compliance soc2 --audit-pdf ./agentshield-soc2.pdf"
Enter
Sleep 3.5s
