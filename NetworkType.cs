using System;
using System.Net;
using System.IO;
using System.IO.Compression;
using System.Collections.Generic;
using System.Text.RegularExpressions;
static class NetworkType {
 struct Range {public uint start,end; public string label;}
 static List<Range> data=new List<Range>();
 static NetworkType(){
  var names=new Dictionary<string,string>();
  using(var stream=typeof(NetworkType).Assembly.GetManifestResourceStream("asn.gz"))
  using(var r=new StreamReader(new GZipStream(stream,CompressionMode.Decompress))){
   string line;
   while((line=r.ReadLine())!=null){
    var a=line.Split('\t');if(a.Length<5||a[2]=="0")continue;
    string name;
    if(!names.TryGetValue(a[2],out name))names[a[2]]=name="AS"+a[2]+" "+a[4];
    data.Add(new Range{start=uint.Parse(a[0]),end=uint.Parse(a[1]),label=name});
   }
  }
 }
 public static string Lookup(string ip){
  IPAddress addr;if(!IPAddress.TryParse(ip,out addr))return "";
  var b=addr.GetAddressBytes();if(b.Length!=4)return "";
  uint v=0;foreach(var x in b)v=(v<<8)+x;
  int lo=0,hi=data.Count-1;
  while(lo<=hi){int mid=(lo+hi)/2;var item=data[mid];if(v<item.start)hi=mid-1;else if(v>item.end)lo=mid+1;else return item.label;}
  return "";
 }
 public static string Classify(string net,string hint){
  string s=net.ToLowerInvariant();
  if(Regex.IsMatch(s,@"universit|college|academic|education|institute of technology|research network|school district"))return "Education";
  if(Regex.IsMatch(s,@"hosting|datacent(er|re)|data center|data centre|amazon-|amazon technologies|cloudflare|microsoft corporation|digitalocean|hetzner|ovh\b|vultr|linode|leaseweb|akamai|contabo|gthost|google-cloud|serverastra|oracle corporation|cloud services|alibaba cloud"))return "Datacenter";
  if(Regex.IsMatch(s,@"\bmobile\b|cellular|wireless pcs|ntt docomo|t-mobile|vodafone mobile|mobilephone"))return "Mobile";
  if(Regex.IsMatch(s,@"comcast cable|charter communications|ziply fiber|cox communications|cablevision|residential|cable broadband|japan cable|broadband subscriber")||Regex.IsMatch(hint.ToLowerInvariant(),@"\b(ftth|adsl|vdsl|residential|cpe|fios|dynamic|dhcp)\b"))return "Residential";
  return "Unknown";
 }
}
