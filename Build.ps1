Set-Location $PSScriptRoot; $fx='C:\Windows\Microsoft.NET\Framework64\v4.0.30319'; function Build-GateTool {param($kind,$out,$file) & "$fx\csc.exe" /nologo /platform:x64 /target:$kind /out:$out /r:"$fx\WPF\UIAutomationClient.dll" /r:"$fx\WPF\UIAutomationTypes.dll" /r:"$fx\WPF\WindowsBase.dll" $file Plugin.cs Options.cs NetworkType.cs /resource:asn.gz,asn.gz /resource:Split.ps1,Split.ps1 }
Build-GateTool winexe GateCheck5.exe GateCheck5.cs
if($LASTEXITCODE -ne 0){throw "Build failed"}


