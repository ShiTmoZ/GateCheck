$ErrorActionPreference='Stop'
$s=Get-Content GateCheck3.cs -Raw
$s=$s.Substring(0,$s.IndexOf(' static string Cmd'))+"
 static List<string> log=new List<string>();
 static bool blocked;
 static string Cmd(string c){log.Add(c);return String.Empty;}
 static void Ready(){if(blocked)throw new Exception();}
 void Check(){if(cancel)throw new OperationCanceledException();}
 void Draw(){}
 static int Adapter(){return 0;}
" + $s.Substring($s.IndexOf(' public static double Median'))
$s=$s.Remove($s.IndexOf(' void Measure'),$s.IndexOf(' void Cleanup')-$s.IndexOf(' void Measure'))
$s=$s.Substring(0,$s.IndexOf("  for(int i=0;i<24"))+" }"+$s.Substring($s.IndexOf(" bool TryRelay"))
$s=$s.Substring(0,$s.IndexOf('   var clock='))+'   if(fail)throw new IOException();if(cancelNow)throw new OperationCanceledException();'+$s.Substring($s.IndexOf('    Check();s.ok=true;'))
$s=$s.Substring(0,$s.IndexOf('    if(full)Measure'))+'    return true;'+$s.Substring($s.IndexOf('  }catch(OperationCanceledException){s.state='))
$s=$s.Substring(0,$s.IndexOf(" Server Pick"))
$s=$s.Replace('GateCheck : Form','GateCheck').Replace('ListView table=new ListView();','').Replace('Label info=new Label(),source=new Label();','').Replace('CheckBox success=new CheckBox(),deep=new CheckBox();','').Replace('CheckBox auto=new CheckBox();','')
$s+=@"
 static bool fail,cancelNow;
 static void Assert(bool b){if(!b)throw new Exception("check failed");}
 public static void Main(){
  var app=new GateCheck();var l=app.list;
  Assert(l.Count==200&&l.Take(7).All(x=>x.US)&&l.Count(x=>x.ports.Length==0&&x.udp)==47);
  Assert(l.All(x=>x.Targets(false).Any())&&l.Any(x=>x.Targets(true).Count()>4));
  var u=l.First(x=>x.ports.Length==0);var t=l.First(x=>x.ports.Length>0);
  Assert(u.Targets(false).First().Contains("/udp:")&&t.Targets(false).First()==t.ip+":"+t.ports[0]);
  Assert(Median(new List<double>{55,4,10})==10);
  blocked=true;try{app.Test(t,false,false);}catch{}Assert(log.Count==0);blocked=false;
  app.Test(u,false,false);Assert(u.ok&&log.Any(c=>c.StartsWith("AccountDelete ")));
  log.Clear();app.Test(t,true,false);Assert(log.Any(c=>c.StartsWith("AccountConnect "))&&!log.Any(c=>c.StartsWith("AccountDisconnect ")||c.StartsWith("AccountDelete ")));
  log.Clear();fail=true;app.Test(u,false,false);Assert(!u.ok&&log.Any(c=>c.StartsWith("AccountDelete ")));
  log.Clear();fail=false;cancelNow=true;try{app.Test(t,false,false);}catch(OperationCanceledException){}Assert(log.Any(c=>c.StartsWith("AccountDisconnect "))&&log.Any(c=>c.StartsWith("AccountDelete ")));
  Console.WriteLine("PASS: 200 rows, 47 UDP-only, US priority, multiple ports, median, busy guard, keep, cleanup, cancel");
 }
}
"@
if($s -match 'Process.Start|GetResponse\(|NetworkInterface.GetAll') {throw 'not offline'}
Set-Content Offline.cs -Encoding utf8 -Value $s
Build-GateTool exe Offline.exe Offline.cs
if($LASTEXITCODE -eq 0){.\Offline.exe}

else {throw "Offline build failed"}
if($LASTEXITCODE -ne 0){throw "Offline tests failed"}
