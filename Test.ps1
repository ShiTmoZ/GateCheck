. "$PSScriptRoot\Build.ps1"
& "$fx\csc.exe" /nologo /target:exe /main:Verify /out:Verify.exe /r:"$fx\WPF\UIAutomationClient.dll" /r:"$fx\WPF\UIAutomationTypes.dll" /r:"$fx\WPF\WindowsBase.dll" Verify.cs GateCheck5.cs Plugin.cs Options.cs NetworkType.cs /resource:asn.gz,asn.gz /resource:Split.ps1,Split.ps1
if($LASTEXITCODE){throw "Test compilation failed"}
.\Verify.exe --sample
if($LASTEXITCODE){throw "Test failed"}

