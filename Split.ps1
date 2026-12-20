param([switch]$CheckOnly,[switch]$SelfTest,[string]$Config)
$rules=@()
$ir=$true
$ErrorActionPreference='Stop'
function Test-IranDomain([string]$domain){
 $domain=$domain.TrimEnd(".").ToLowerInvariant()
 foreach($rule in $rules){if($domain -eq $rule -or $domain.EndsWith("."+$rule)){return $true}}
 return $ir -and $domain.TrimEnd('.') -match '^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+ir$'
}
function Test-PublicAddress([string]$address){
 if($address -notmatch '^\d{1,3}(?:\.\d{1,3}){3}$'){return $false}
 $v=$null
 if(![ipaddress]::TryParse($address,[ref]$v) -or $v.ToString() -ne $address){return $false}
 $b=$v.GetAddressBytes()
 return !($b[0] -in 0,10,127 -or $b[0] -ge 224 -or ($b[0] -eq 192 -and $b[1] -in 0,168) -or ($b[0] -eq 169 -and $b[1] -eq 254) -or ($b[0] -eq 172 -and $b[1] -ge 16 -and $b[1] -le 31) -or ($b[0] -eq 100 -and $b[1] -ge 64 -and $b[1] -le 127) -or ($b[0] -eq 198 -and $b[1] -in 18,19))
}
function Get-Link {
 $vpn=@(Get-NetAdapter | Where-Object {$_.InterfaceDescription -like 'VPN Client Adapter*' -and $_.Status -eq 'Up'})
 $defaults=@(Get-NetRoute -DestinationPrefix '0.0.0.0/0' -AddressFamily IPv4)
 if($vpn.Count -ne 1 -or $vpn[0].ifIndex -notin $defaults.ifIndex){throw 'SoftEther default route not detected.'}
 $links=@(foreach($nic in Get-NetAdapter -Physical | Where-Object Status -eq Up){
  $key='HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces\'+$nic.InterfaceGuid
  $params=Get-ItemProperty -LiteralPath $key
  $gw=@($params.DhcpDefaultGateway)[0]
  if(!$gw){$gw=@($params.DefaultGateway)[0]}
  if(!$gw -or $gw -eq '0.0.0.0'){continue}
  $routes=@(Get-NetRoute -InterfaceIndex $nic.ifIndex -AddressFamily IPv4 | Where-Object NextHop -eq $gw)
  if($routes.Count){[pscustomobject]@{Index=$nic.ifIndex;Name=$nic.Name;Gateway=$gw;VPN=$vpn[0].ifIndex}}
 })
 if($links.Count -ne 1){throw 'No unique physical gateway. No routing changes.'}
 return $links[0]
}
function Get-Targets($records){
 $allowed=@{};$other=@{}
 foreach($rec in $records){
  $address=[string]$rec.Data
  if(!(Test-PublicAddress $address)){continue}
  $domain=[string]$rec.Entry
  if(!$domain){$domain=[string]$rec.Name}
  if(Test-IranDomain $domain){$allowed[$address]=$domain}else{$other[$address]=1}
 }
 foreach($address in $other.Keys){$allowed.Remove($address)}
 return $allowed
}
if($SelfTest){
 $test=Get-Targets @([pscustomobject]@{Entry='test.ir.';Data='8.8.8.8'},[pscustomobject]@{Entry='x.ir';Data='1.1.1.1'},[pscustomobject]@{Entry='a.net';Data='1.1.1.1'},[pscustomobject]@{Entry='x.ir';Data='10.0.0.1'},[pscustomobject]@{Entry='x.ir.net';Data='9.9.9.9'})
 if($test.Count -ne 1 -or !$test.ContainsKey('8.8.8.8')){throw 'Filter test failed'}
 $rules=@("example.com");$ir=$false
 if(!(Test-IranDomain "www.example.com") -or (Test-IranDomain "notexample.com") -or (Test-IranDomain "test.ir")){throw "Rule mismatch"}
 $hits=Get-Targets @([pscustomobject]@{Entry="www.example.com";Data="8.8.8.8"},[pscustomobject]@{Entry="test.ir";Data="9.9.9.9"})
 if($hits.Count -ne 1 -or !$hits.ContainsKey("8.8.8.8")){throw "Custom filter failed"}
 "Filter PASS";return
}
if($CheckOnly){Get-Link;return}
if(!$Config){throw "Start from GateCheck"}
$lines=@(Get-Content -LiteralPath $Config -Encoding UTF8)
$ir=$lines[0] -eq "IR"
$rules=@($lines | Select-Object -Skip 1 | Where-Object {$_ -match "^[a-z0-9.-]+$"})
$principal=New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if(!$principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)){
 throw "Administrator required"
 return
}
$mutex=New-Object Threading.Mutex($false,'Local\IranDirectSingle')
if(!$mutex.WaitOne(0)){Write-Host 'Already running';return}
$owned=@{};$manual=@{};$answers=@();$next=Get-Date
function Remove-Owned([string]$address){
 $row=$owned[$address]
 if(!$row){return}
 $match=Get-NetRoute -DestinationPrefix "$address/32" -InterfaceIndex $link.Index -NextHop $link.Gateway -PolicyStore ActiveStore -ErrorAction SilentlyContinue | Where-Object {$_.RouteMetric -eq 47 -and $_.InstanceID -eq $row.InstanceID}
 if($match){$match | Remove-NetRoute -Confirm:$false}
 $owned.Remove($address)
}
try{
 foreach($rule in $rules){$manual[$rule]=1}
 $link=Get-Link
 $Host.UI.RawUI.WindowTitle='IranDirect | .ir via Wi-Fi'
 Write-Host "GateCheck   IR=$ir    Custom=$($rules.Count)  ->  $($link.Name) / $($link.Gateway)" -ForegroundColor Cyan
 Write-Host '[A] Add a domain or URL    [Q] Stop and restore    |   Refresh the browser after adding'
 while($true){
  if([Console]::KeyAvailable){
   $key=[Console]::ReadKey($true).Key
   if($key -eq 'Q'){break}
   if($key -eq 'A'){
    $inputName=(Read-Host 'Enter domain or URL').Trim()
    if($inputName -notmatch '^https?://'){$inputName='https://'+$inputName}
    try{$dnsName=([uri]$inputName).IdnHost.TrimEnd('.')}catch{$dnsName=''}
    if(Test-IranDomain $dnsName){$manual[$dnsName]=1;$next=Get-Date}else{Write-Warning 'Use a domain on your bypass list'}
   }
  }
  $now=Get-Link
  if($now.Index -ne $link.Index -or $now.Gateway -ne $link.Gateway -or $now.VPN -ne $link.VPN){throw 'Network changed. Stopping.'}
  if((Get-Date) -ge $next){
   $answers=@(foreach($domain in $manual.Keys){
    try{foreach($ip in [Net.Dns]::GetHostAddresses($domain)){[pscustomobject]@{Data=$ip.ToString();Entry=$domain}}}catch{Write-Warning "DNS failed: $domain"}
   })
   $next=(Get-Date).AddSeconds(30)
  }
  $targets=Get-Targets (@(Get-DnsClientCache -ErrorAction SilentlyContinue)+$answers)
  foreach($rule in $rules){if(Test-PublicAddress $rule){$targets[$rule]=$rule}}
  $targets.Remove("1.1.1.1")
  $existing=@{}
  foreach($route in Get-NetRoute -AddressFamily IPv4 -PolicyStore ActiveStore){
   if($route.DestinationPrefix.EndsWith('/32')){$existing[$route.DestinationPrefix.Split('/')[0]]=$route}
  }
  $life=[timespan]::FromSeconds(90)
  foreach($address in @($owned.Keys)){
   if(!$targets.ContainsKey($address)){Remove-Owned $address;continue}
   $row=$existing[$address]
   if(!$row -or $row.InstanceID -ne $owned[$address].InstanceID -or $row.RouteMetric -ne 47){$owned.Remove($address);continue}
   if($row.ValidLifetime.TotalSeconds -lt 45){$row | Set-NetRoute -ValidLifetime $life -PreferredLifetime $life -Confirm:$false}
  }
  foreach($address in $targets.Keys){
   if($existing.ContainsKey($address) -or $owned.ContainsKey($address)){continue}
   $owned[$address]=New-NetRoute -DestinationPrefix "$address/32" -InterfaceIndex $link.Index -NextHop $link.Gateway -RouteMetric 47 -PolicyStore ActiveStore -ValidLifetime $life -PreferredLifetime $life
   Write-Host "Direct   $($targets[$address])   $address" -ForegroundColor Green
  }
  Start-Sleep -Milliseconds 1200
 }
}catch{Write-Warning $_.Exception.Message}
finally{
 foreach($address in @($owned.Keys)){try{Remove-Owned $address}catch{Write-Warning "Check route $address"}}
 $mutex.Dispose()
 Write-Host 'Stopped. Temporary routes expire within 90 seconds.'
}
Read-Host 'Press Enter to close'


