using System;
using System.IO;
using System.Linq;
using System.Collections.Generic;
class Verify{
 static void Test(bool x){if(!x)throw new Exception("Test failed");}
 static void Main(string[] args){
  if(args.Length==0){
   var rows=Plugin.ReadStable(delegate{});
   var data=GateCheck.Parse(rows);
   Console.WriteLine("Live: "+rows.Count+" imported: "+data.Count+" valid: "+data.Count(x=>x.valid)+" stamp: "+Plugin.Stamp());return;
  }
  var list=GateCheck.Parse(args[0]=="--sample"?Enumerable.Range(0,200).Select(i=>new[]{ "test"+i+".opengw.net","192.0.2."+(i+1),i<7?"United States":i<97?"Japan":"Thailand","", "1 session","","","443","UDP OK"}):File.ReadAllLines(args[0]).Select(x=>x.Split('\t')));
  var skip=new HashSet<string>{"Japan"};
  var q=GateCheck.Queue(list,skip);
  Test(list.Count==200&&q.Count==110&&q.Take(7).All(x=>x.US)&&!q.Any(x=>x.country=="Japan"));
  Test(GateCheck.Queue(list,new HashSet<string>(list.Select(x=>x.country))).Count==0);
  Test(GateCheck.Profiles("Jantit_US_1,Offline,usa2.vpnjantit.com:5555,usa2jantit,VPN\nJantit_US_2,Offline,example.org:5555,test,VPN").Count==1);
  Test(GateCheck.Median(new List<double>{3,33,12})==12);
  var done=new Dictionary<string,string>{{GateCheck.Key(q[0]),"OK"},{GateCheck.Key(q[1]),"Fail"}};
  var current=new HashSet<string>{GateCheck.Key(q[2])};
  Test(GateCheck.Pending(list,skip,"All",true,done,current).Count==107);
  Test(GateCheck.Pending(list,skip,"All",false,done,current).Count==109);
  q[3].kind="Education";
  Test(GateCheck.Pending(list,skip,"Education",true,done,current).Count==1);
  Test(GateCheck.Normalize("*.Example.com.")=="example.com");
  Test(GateCheck.Normalize("8.8.8.8")=="8.8.8.8");
  Test(NetworkType.Classify("Springfield University","")=="Education");
  Test(NetworkType.Classify("T-Mobile","")=="Mobile");
  Test(NetworkType.Classify("","cpe-1.com")=="Residential");
  Test(NetworkType.Classify("","")=="Unknown");
  foreach(var v in new[]{"1.1.1.1","128.211.249.131","24.91.193.118","165.245.188.37"}){
   var org=NetworkType.Lookup(v);Console.WriteLine(v+" "+org+" : "+NetworkType.Classify(org,""));
  }
  Test(NetworkType.Lookup("1.1.1.1").StartsWith("AS13335 "));
  Console.WriteLine("PASS 200 imported, Japan excluded, 110 selected, US priority, empty selection, provider validation, median.");
 }
}


