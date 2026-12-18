using System;
using System.Linq;
using System.IO;
using System.Drawing;
using System.Diagnostics;
using System.Collections.Generic;
using System.Text.RegularExpressions;
using System.Windows.Forms;
using System.Threading;
using System.Net;
using System.Net.NetworkInformation;
using System.Runtime.InteropServices;

public class GateCheck : Form {

 public class Server {
  public string ip,country,host,state="آماده",method="",best="";
  public int[] ports;public int sessions,ping=-1;
  public bool udp,ok;
  public double speed=-1;
  public string Id {get{return host+"|"+ip;} }
  public bool US {get{return country=="United States";}}
  public IEnumerable<string> Targets(bool deep){
   if(best!="")yield return best;
   foreach(int p in ports.Take(deep?ports.Length:1)){
    string t=ip+":"+p;if(t!=best)yield return t;
   }
   if(udp && (ports.Length==0||deep) && best!=ip+"/udp:443")yield return ip+"/udp:443";
  }
 }
 public static List<Server> Parse(IEnumerable<string[]> rows){
  var result=new List<Server>();
  foreach(var r in rows){
   if(r.Length<9||!Regex.IsMatch(r[0],@"(?i)^[a-z0-9-]+\.opengw\.net$"))continue;
   IPAddress a;
   if(!IPAddress.TryParse(Regex.Match(r[1],@"^\d+\.\d+\.\d+\.\d+").Value,out a))continue;
   var b=a.GetAddressBytes();
   if(b.Length!=4||new int[]{0,10,127}.Contains(b[0])||b[0]>=224||(b[0]==192&&b[1]==168)||(b[0]==169&&b[1]==254)||(b[0]==172&&b[1]>=16&&b[1]<=31)||(b[0]==100&&b[1]>=64&&b[1]<=127))continue;
   var ports=Regex.Matches(r[7],@"\d+").Cast<Match>().Select(m=>m.Value).Where(v=>v.Length<=5).Select(int.Parse).Where(p=>p>0&&p<=65535).Distinct().ToArray();
   int n;int.TryParse(Regex.Match(r[4],@"\d+").Value,out n);
   var s=new Server{host=r[0],country=r[2],sessions=n,ip=a.ToString(),ports=ports,udp=r[8].Contains("UDP OK")};
   if(!s.udp&&ports.Length==0)s.state="فاقد مسیر SoftEther";
   result.Add(s);
  }
  return result.OrderByDescending(x=>x.US).ThenByDescending(x=>x.sessions).ToList();
 }
 static List<Server> Snapshot(){
  using(var t=new StreamReader(typeof(GateCheck).Assembly.GetManifestResourceStream("Relays.tsv")))
   return Parse(t.ReadToEnd().Split('\n').Select(x=>x.TrimEnd('\r').Split('\t')));
 }
 static string exe=Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles),"SoftEther VPN Client","vpncmd_x64.exe");
 List<Server> list=Snapshot();
 ListView table=new ListView();
 Label info=new Label(),source=new Label();
 CheckBox success=new CheckBox(),deep=new CheckBox();
 Button stop,connect,scan,selected,refresh;
 volatile bool cancel,busy;
 bool thorough;int progress,total;
 static string Cmd(string command){
  var psi=new ProcessStartInfo(exe,"localhost /CLIENT /CSV /CMD "+command){UseShellExecute=false,CreateNoWindow=true,RedirectStandardOutput=true,RedirectStandardInput=true};
  using(var p=Process.Start(psi)){
   p.StandardInput.Close();var task=p.StandardOutput.ReadToEndAsync();
   if(!p.WaitForExit(9000)){p.Kill();throw new Exception("مهلت پاسخ SoftEther تمام شد");}
   string s=task.Result;
   if(p.ExitCode!=0||s.Contains("Error occurred"))throw new Exception(command.Split(' ')[0]+" "+Regex.Match(s,@"Error code: \d+").Value);
   return s;
  }
 }
 static NetworkInterface Adapter(){
  return NetworkInterface.GetAllNetworkInterfaces().FirstOrDefault(x=>x.Description.Equals("VPN Client Adapter - VPN",StringComparison.OrdinalIgnoreCase));
 }
 static void Ready(){
  var a=Adapter();
  if(a==null||a.OperationalStatus==OperationalStatus.Up)throw new Exception("کارت VPN پیدا نشد یا در حال استفاده است");
  if(NetworkInterface.GetAllNetworkInterfaces().Any(x=>x.OperationalStatus==OperationalStatus.Up&&(x.NetworkInterfaceType==NetworkInterfaceType.Ppp||Regex.IsMatch(x.Description+" "+x.Name,@"(?i)WireGuard|Wintun|TAP-Windows|VPN Client Adapter|OpenVPN|AnyConnect|Cloudflare WARP|NordLynx|sing-box|tun2socks"))))throw new Exception("یک آداپتور VPN فعال است. اتصال فعلی تغییر نکرد");
  string status=Cmd("AccountList");
  if(!status.Contains("VPN Connection Setting Name,Status,")||status.Split('\n').Any(s=>s.Contains(",")&&!s.StartsWith("VPN Connection Setting Name,")&&!s.Contains(",Offline,")))throw new Exception("وضعیت کلاینت نامشخص یا اتصال دیگری فعال است");
 }
 [DllImport("iphlpapi.dll")] static extern int GetBestInterface(uint ip,out uint index);
 static bool Routed(IPAddress ip,int idx){
  uint actual;return ip.GetAddressBytes().Length==4&&GetBestInterface(BitConverter.ToUInt32(ip.GetAddressBytes(),0),out actual)==0&&actual==idx;
 }
 static IPAddress Local(NetworkInterface a){
  return a.GetIPProperties().UnicastAddresses.Select(x=>x.Address).FirstOrDefault(x=>x.GetAddressBytes().Length==4&&!x.ToString().StartsWith("169.254."));
 }

 void Check(){if(cancel)throw new OperationCanceledException();}
 double Download(int size,int idx,IPAddress local){
  Check();
  var q=(HttpWebRequest)WebRequest.Create("https://speed.cloudflare.com/__down?bytes="+size+"&id="+Guid.NewGuid().ToString("N"));
  q.Proxy=null;q.AllowAutoRedirect=false;q.KeepAlive=false;q.Timeout=size<100000?4500:9000;q.ReadWriteTimeout=3500;
  q.ConnectionGroupName=Guid.NewGuid().ToString();
  IPAddress remote=null;
  q.ServicePoint.BindIPEndPointDelegate=delegate(ServicePoint sp,IPEndPoint dest,int retry){
   if(retry>0||!Routed(dest.Address,idx))throw new IOException();
   remote=dest.Address;return new IPEndPoint(local,0);
  };
  var watch=Stopwatch.StartNew();
  using(var r=(HttpWebResponse)q.GetResponse())using(var st=r.GetResponseStream()){
   if(r.StatusCode!=HttpStatusCode.OK||remote==null)throw new IOException();
   byte[] buf=new byte[32768];int count=0,start=0;var transfer=Stopwatch.StartNew();
   while(count<size){
    Check();if(watch.ElapsedMilliseconds>18000||!Routed(remote,idx))throw new IOException();
    int n=st.Read(buf,0,Math.Min(buf.Length,size-count));if(n<=0)throw new IOException();count+=n;
    if(start==0){start=count;transfer.Restart();}
   }
   if(!Routed(remote,idx))throw new IOException();
   return 8.0*(count-start)/1000000/Math.Max(0.001,transfer.Elapsed.TotalSeconds);
  }
 }
 public static double Median(List<double> v){var a=v.OrderBy(x=>x).ToArray();return (a[(a.Length-1)/2]+a[a.Length/2])/2;}
 void Measure(Server s,int idx,IPAddress local){
  var target=IPAddress.Parse("1.1.1.1");var samples=new List<double>();
  using(var p=new Ping())for(int i=0;i<5;i++){
   Check();if(!Routed(target,idx))break;
   try{var r=p.Send(target,900);if(r.Status==IPStatus.Success&&Routed(target,idx))samples.Add(r.RoundtripTime);}catch(PingException){}
   if(i==1&&samples.Count==0)break;
  }
  if(samples.Count>0)s.ping=(int)Median(samples);
  var rates=new List<double>();
  for(int i=1;i<=3;i++){
   Check();s.state="دانلود   "+i+" / 3";Draw();
   try{rates.Add(Download(2000000,idx,local));}catch(OperationCanceledException){throw;}catch{break;}
  }
  if(rates.Count>=2){s.speed=Median(rates);s.state="تأیید شد  •  "+rates.Count+" نمونه";}
  else s.state="اینترنت دارد، تست سرعت ناقص";
 }
 void Cleanup(string name){
  try{Cmd("AccountDisconnect "+name);}catch{}
  try{
   Cmd("AccountDelete "+name);
   if(Cmd("AccountList").Contains(name))throw new Exception();
  }catch{throw new Exception("پروفایل موقت را در SoftEther بررسی کن   "+name);}
  for(int i=0;i<24;i++){var a=Adapter();if(a==null||a.OperationalStatus!=OperationalStatus.Up)break;Thread.Sleep(250);}
 }
 bool TryRelay(Server s,string target,bool keep,bool full){
  Check();Ready();Check();
  string name=(keep?"GateLink_":"GateCheck_")+Guid.NewGuid().ToString("N").Substring(0,12);
  bool created=false,retain=false;
  try{
   s.state="اتصال  "+(target.Contains("/")?"UDP":target.Split(':')[1]+" / Auto");Draw();
   Cmd("AccountCreate "+name+" /SERVER:"+target+" /HUB:VPNGATE /USERNAME:vpn /NICNAME:VPN");created=true;
   Cmd("AccountPasswordSet "+name+" /PASSWORD:vpn /TYPE:standard");Check();
   if(!keep)Cmd("AccountStatusHide "+name);
   Check();Cmd("AccountConnect "+name);
   var clock=Stopwatch.StartNew();int limit=keep||thorough||full?20000:6500;
   while(clock.ElapsedMilliseconds<limit){
    Check();Thread.Sleep(250);var a=Adapter();
    if(a==null||a.OperationalStatus!=OperationalStatus.Up)continue;
    limit=Math.Max(limit,10500);var local=Local(a);if(local==null)continue;
    int idx=a.GetIPProperties().GetIPv4Properties().Index;
    if(!Routed(IPAddress.Parse("1.1.1.1"),idx))continue;
    string status=Cmd("AccountStatusGet "+name);
    if(!Regex.IsMatch(status,@"(?im)Session Established|Connection Completed")){
     if(!Regex.IsMatch(Cmd("AccountList"),"(?im)^"+name+",Connected,"))continue;
    }
    s.method=target.Contains("/")?"NAT-T":"Auto";
    s.state="بررسی اینترنت";Draw();
    try{Download(8192,idx,local);}catch(OperationCanceledException){throw;}catch{s.state="دانلود آزمایشی ناموفق";return false;}
    Check();s.ok=true;s.best=target;s.state="اینترنت تأیید شد";
    if(keep){retain=true;s.state="متصل  •  "+name;return true;}
    if(full)Measure(s,idx,local);
    return true;
   }
   s.state="مهلت اتصال تمام شد";return false;
  }catch(OperationCanceledException){s.state="متوقف شد";throw;}
  catch(Exception e){s.state=e.Message;return false;}
  finally{if(created&&!retain)Cleanup(name);Draw();}
 }
 void Test(Server s,bool keep,bool full){
  if(!keep){s.ping=-1;s.speed=-1;}
  foreach(string target in s.Targets(thorough||keep||full).ToArray()){
   if(TryRelay(s,target,keep,full))return;
  }
  s.ok=false;
 }
 CheckBox auto=new CheckBox();
 string phase="";string origin="Snapshot  2026-12-17";
 public static IEnumerable<Server> Rank(IEnumerable<Server> rows){
  return rows.OrderByDescending(x=>x.ok).ThenByDescending(x=>x.US).ThenByDescending(x=>x.speed).ThenBy(x=>x.ping<0?int.MaxValue:x.ping).ThenByDescending(x=>x.sessions);
 }
 Server Pick(){return table.SelectedItems.Count==0?null:(Server)table.SelectedItems[0].Tag;}
 void Draw(){
  Invoke((Action)delegate{
   var pick=Pick();var first=table.Items.Count==0?null:table.TopItem;int y=first==null?0:first.Index;
   table.BeginUpdate();table.Items.Clear();
   foreach(var x in Rank(list)){
    if(success.Checked&&!x.ok)continue;
    var row=new ListViewItem(new[]{x.country,x.ip,x.ports.Length==0?"—":String.Join(", ",x.ports),x.udp?"Yes":"—",x.sessions.ToString(),x.ping<0?"—":x.ping.ToString(),x.speed<0?"—":x.speed.ToString("0.00"),x.state,x.method,x.host});
    row.Tag=x;row.ToolTipText=x.host+"    "+x.state;
    if(x.ok)row.ForeColor=Color.Teal;
    if(x.US)row.BackColor=Color.FromArgb(230,241,252);
    table.Items.Add(row);if(pick==x)row.Selected=true;
   }
   table.EndUpdate();
   if(y>0&&y<table.Items.Count)table.TopItem=table.Items[y];
   source.Text=origin+"     |     All  "+list.Count+"     US  "+list.Count(x=>x.US)+"     UDP only  "+list.Count(x=>x.udp&&x.ports.Length==0)+"     Verified  "+list.Count(x=>x.ok);
   if(busy&&!cancel)info.Text=phase+"      "+progress+" / "+total;
  });
 }
 void Stage(List<Server> queue,bool full,bool keep){
  total=queue.Count;progress=0;
  phase=keep?"اتصال به سرور انتخابی":full?"سنجش سرعت":"بررسی سریع";
  foreach(var s in queue){Check();progress++;Test(s,keep,full);}
 }
 Server pending;
 void ConnectSelected(){
  if(!busy){Work(3);return;}
  var pick=Pick();if(pick==null||!pick.ok){info.Text="هنگام تست، یک ردیف تأییدشده را انتخاب کن";return;}
  pending=pick;connect.Enabled=false;cancel=true;info.Text="پایان تست و سپس اتصال به   "+pick.ip;
 }
 void Work(int mode,Server requested=null){
  if(busy)return;
  var chosen=requested??Pick();
  if((mode==2||mode==3)&&chosen==null){info.Text="ابتدا یک سرور را انتخاب کن";return;}
  bool measure=auto.Checked;thorough=deep.Checked;
  if(mode==1||mode==2){
   if(MessageBox.Show("قبل از شروع، VPNهای دیگر و برنامه‌های حساس را ببند. ترافیک سیستم هنگام تست از سرورهای عمومی عبور می‌کند. هر تست سرعت تا ۶ مگابایت مصرف دارد. ادامه می‌دهی؟","GateCheck",MessageBoxButtons.YesNo,MessageBoxIcon.Warning,MessageBoxDefaultButton.Button2,MessageBoxOptions.RtlReading)!=DialogResult.Yes)return;
  }
  if(mode==1||mode==0)success.Checked=false;
  busy=true;cancel=false;progress=total=0;
  scan.Enabled=refresh.Enabled=selected.Enabled=connect.Enabled=deep.Enabled=auto.Enabled=success.Enabled=false;stop.Enabled=true;connect.Enabled=mode==1||mode==2;
  info.Text=mode==0?"در حال خواندن پنجرهٔ VPN Gate…":"بررسی وضعیت SoftEther…";
  var thread=new Thread(delegate(){
   string msg="";bool cancelledNormally=false,completed=false;
   try{
    if(mode==0){
     var rows=Plugin.Read();var fresh=Parse(rows);Check();
     if(fresh.Count==0||fresh.Count!=rows.Count)throw new Exception("خواندن کامل جدول ممکن نشد. فهرست قبلی باقی ماند");
     list=fresh;origin="SoftEther  "+DateTime.Now.ToString("HH:mm:ss");msg="فهرست افزونه دریافت شد";
    }else if(mode==3){
     Stage(new List<Server>{chosen},false,true);
     msg=chosen.state+"    "+chosen.ip;
    }else{
     if(mode==1){
      Ready();
      foreach(var s in list){s.ok=false;s.speed=-1;s.ping=-1;s.state="در صف";s.method="";}
      Stage(list,false,false);
      if(measure){var good=Rank(list.Where(x=>x.ok)).ToList();Stage(good,true,false);}
     }else Stage(new List<Server>{chosen},true,false);
     var fastest=list.Where(x=>x.ok&&x.speed>0).OrderByDescending(x=>x.speed).ToList();
     var us=fastest.FirstOrDefault(x=>x.US);
     msg=fastest.Count==0?"بررسی پایان یافت. برای تست دقیق، یک ردیف را انتخاب کن":"Fastest   "+fastest[0].ip+"     "+fastest[0].speed.ToString("0.00")+" Mbps"+(us==null?"":"         US   "+us.ip+"     "+us.speed.ToString("0.00")+" Mbps");
    }
    completed=true;
   }catch(OperationCanceledException){cancelledNormally=true;msg="متوقف شد. نتیجه‌های ثبت‌شده باقی ماندند";}
   catch(Exception e){msg=e.Message;}
   finally{Invoke((Action)delegate{
    busy=false;scan.Enabled=refresh.Enabled=selected.Enabled=connect.Enabled=deep.Enabled=auto.Enabled=success.Enabled=true;stop.Enabled=false;
    Draw();info.Text=msg;
    var next=pending;pending=null;if(next!=null&&(cancelledNormally||completed))BeginInvoke((Action)delegate{Work(3,next);});
   });}
  });
  thread.SetApartmentState(ApartmentState.MTA);thread.Start();
 }
 Button Btn(string title,int x,int width,Color color,Action action){
  var b=new Button{Text=title,Left=x,Top=67,Width=width,Height=40,BackColor=color,ForeColor=Color.White,FlatStyle=FlatStyle.Flat};
  b.FlatAppearance.BorderSize=0;b.Click+=delegate{action();};Controls.Add(b);return b;
 }
 void Option(CheckBox c,int left,int width,string label){
  c.SetBounds(left,114,width,32);c.Text=label;Controls.Add(c);
 }
 public GateCheck(){
  Text="GateCheck 3   /   SoftEther VPN Client";Font=new Font("Tahoma",10);BackColor=Color.FromArgb(245,248,251);
  ClientSize=new Size(1100,624);MinimumSize=new Size(1010,500);StartPosition=FormStartPosition.CenterScreen;
  Controls.Add(new Label{Text="GateCheck    /    03",Font=new Font("Segoe UI",17,FontStyle.Bold),Left=22,Top=15,Width=270,Height=42});
  source.SetBounds(300,19,770,30);source.TextAlign=ContentAlignment.MiddleRight;Controls.Add(source);
  refresh=Btn("خواندن فهرست افزونه",795,185,Color.SlateGray,()=>Work(0));
  scan=Btn("بررسی همه",620,160,Color.FromArgb(34,71,115),()=>Work(1));
  stop=Btn("توقف",490,115,Color.Firebrick,()=>{pending=null;connect.Enabled=false;cancel=true;info.Text="در حال توقف…";});stop.Enabled=false;
  selected=Btn("سرعت ردیف انتخابی",266,204,Color.FromArgb(34,71,115),()=>Work(2));
  connect=Btn("اتصال در SoftEther",22,225,Color.Teal,ConnectSelected);
  Option(success,22,185,"فقط تأییدشده‌ها");success.CheckedChanged+=delegate{Draw();};
  Option(auto,230,345,"سنجش خودکار سرعت پس از بررسی سریع");auto.Checked=true;
  Option(deep,600,384,"حالت کامل  •  زمان بیشتر و مسیرهای جایگزین");
  table.SetBounds(22,155,1056,365);table.View=View.Details;table.FullRowSelect=true;table.MultiSelect=false;table.HideSelection=false;table.ShowItemToolTips=true;
  table.Anchor=AnchorStyles.Left|AnchorStyles.Top|AnchorStyles.Bottom|AnchorStyles.Right;
  string[] cols={"Region","IP","TCP","UDP","Users","ms","Mbps","وضعیت","Mode","Host"};
  int[] widths={130,148,100,54,62,58,76,234,72,240};
  for(int i=0;i<cols.Length;i++)table.Columns.Add(cols[i],widths[i]);
  Controls.Add(table);
  info.SetBounds(22,528,1056,46);info.TextAlign=ContentAlignment.MiddleRight;info.Anchor=AnchorStyles.Bottom|AnchorStyles.Left|AnchorStyles.Right;
  info.Text="فهرست VPN Gate را در SoftEther باز کن، Refresh List را بزن و سپس فهرست افزونه را بخوان";Controls.Add(info);
  Controls.Add(new Label{Left=22,Top=585,Width=946,Height=28,Anchor=AnchorStyles.Bottom|AnchorStyles.Left,Text="US first     /     SoftEther TCP + NAT-T     /     Cloudflare HTTPS     /     3 × 2 MB     /     Ping 1.1.1.1",ForeColor=Color.SlateGray});
  Shown+=delegate{Draw();};FormClosing+=(o,e)=>{if(busy){pending=null;connect.Enabled=false;cancel=true;e.Cancel=true;info.Text="پس از توقف دوباره پنجره را ببند";}};
 }
 [STAThread] public static void Main(){
  ServicePointManager.SecurityProtocol=SecurityProtocolType.Tls12;
  Application.EnableVisualStyles();using(var mutex=new Mutex(false,"Local\\GateCheck_SoftEther_US")){
   if(mutex.WaitOne(0))Application.Run(new GateCheck());
   else MessageBox.Show("نسخهٔ دیگر GateCheck باز است. ابتدا آن را ببند.");
  }
 }
}



