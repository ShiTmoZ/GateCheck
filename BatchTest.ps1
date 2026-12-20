$ErrorActionPreference='Stop'
$src=Get-Content "$PSScriptRoot\Options.cs" -Raw
$run=$src.Substring($src.IndexOf(' void RunBatch'),$src.IndexOf(' public static string Normalize')-$src.IndexOf(' void RunBatch'))
$mock=@"
using System;
using System.Linq;
using System.Collections.Generic;
using Server=GateCheck.Server;
class Sim {
 static int calls;
 class Plugin {
  public static void Refresh(Action check){calls++;}
  public static string Stamp(){return "test";}
  public static int ReadStable(Action check){return calls;}
 }
 string lastStamp,phase,category="All";int progress,total,errors,added,interval=3;
 bool renewing=true,skipping=true;
 HashSet<string> excluded=new HashSet<string>{"Japan"};
 Dictionary<string,string> seen=new Dictionary<string,string>();
 List<Server> list=new List<Server>();
 List<string> trace=new List<string>();
 static string Key(Server x){return GateCheck.Key(x);}
 static List<Server> Pending(List<Server> x,HashSet<string> e,string c,bool b,Dictionary<string,string> d,HashSet<string> h){return GateCheck.Pending(x,e,c,b,d,h);}
 void Test(Server x,bool k,bool f){trace.Add(x.ip);}
 void Check(){}
 void Describe(List<Server> x){}
 void Draw(){}
 void Invoke(Action f){f();}
 void Remember(Server x){seen[Key(x)]="done";}
 static Server Row(int i){return new Server{ip="192.0.2."+i,host="t"+i,country=i==9?"Japan":"United States",ports=new[]{443}};}
 static List<Server> Parse(int i){return new List<Server>{Row(1),Row(2),Row(6),Row(6),Row(9)};}
$run
 public static int Main(){
  var s=new Sim();s.list=Enumerable.Range(1,5).Select(Row).ToList();
  s.RunBatch(s.list.ToList());
  if(s.trace.Count!=6||s.trace.Distinct().Count()!=6||calls!=2||s.added!=1)return 1;
  s.RunBatch(new List<Server>());
  if(s.trace.Count!=6||calls!=3)return 1;
  Console.WriteLine("PASS: refresh every 3, new server once, duplicate and excluded country skipped, no loop");return 0;
 }
}
"@
Set-Location $PSScriptRoot
Set-Content Sim.cs $mock -Encoding utf8
try{
 & "$env:windir\Microsoft.NET\Framework64\v4.0.30319\csc.exe" /nologo /out:Sim.exe /r:GateCheck5.exe /r:System.Windows.Forms.dll Sim.cs
 if($LASTEXITCODE){throw "Compile failed"}
 .\Sim.exe
 if($LASTEXITCODE){throw "Queue failed"}
}finally{
 Remove-Item -LiteralPath .\Sim.cs -ErrorAction SilentlyContinue
 Remove-Item -LiteralPath .\Sim.exe -ErrorAction SilentlyContinue
}
