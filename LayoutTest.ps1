Set-Location $PSScriptRoot
& "$env:windir\Microsoft.NET\Framework64\v4.0.30319\csc.exe" /nologo /out:LayoutTest.exe /r:GateCheck5.exe LayoutTest.cs
if($LASTEXITCODE){throw 'Compile failed'}
.\LayoutTest.exe
if($LASTEXITCODE){throw 'Layout failed'}
