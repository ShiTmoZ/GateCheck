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

public partial class GateCheck : Form {

 public class Server {
  public string net="",kind="Unknown",hint="",last="";
  public string ip,country,host,state="آماده",method="",best="";
  public int[] ports;public int sessions,ping=-1;
  public bool udp,ok; public string profile="";public bool valid=true;
  public double speed=-1;
  public string Id {get{return host+"|"+ip;} }
  public bool US {get{return country=="United States";}}
  public IEnumerable<string> Targets(bool deep){
   if(!valid)yield break;
   if(profile!=""){yield return profile;yield break;}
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
   if(r.Length<9)throw new Exception("ستون‌های جدول افزونه ناقص است");
   var unavailable=new Server{hint=r[1],host=r[0],country=r[2],ip=r[1],ports=new int[0],valid=false,state="نشانی پشتیبانی نمی‌شود"};
   IPAddress a;
   if(!IPAddress.TryParse(Regex.Match(r[1],@"^\d+\.\d+\.\d+\.\d+").Value,out a)){result.Add(unavailable);continue;}
   var b=a.GetAddressBytes();
   if(b.Length!=4||new int[]{0,10,127}.Contains(b[0])||b[0]>=224||(b[0]==192&&b[1]==168)||(b[0]==169&&b[1]==254)||(b[0]==172&&b[1]>=16&&b[1]<=31)||(b[0]==100&&b[1]>=64&&b[1]<=127)){result.Add(unavailable);continue;}
   var ports=Regex.Matches(r[7],@"\d+").Cast<Match>().Select(m=>m.Value).Where(v=>v.Length<=5).Select(int.Parse).Where(p=>p>0&&p<=65535).Distinct().ToArray();
   int n;int.TryParse(Regex.Match(r[4],@"\d+").Value,out n);
   var s=new Server{hint=r[1],host=r[0],country=r[2],sessions=n,ip=a.ToString(),ports=ports,udp=r[8].Contains("UDP OK")};
   if(!s.udp&&ports.Length==0){s.state="فاقد مسیر SoftEther";s.valid=false;}
   result.Add(s);
  }
  return result.OrderByDescending(x=>x.US).ThenByDescending(x=>x.sessions).ToList();
 }
 static string exe=Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles),"SoftEther VPN Client","vpncmd_x64.exe");
 List<Server> list=new List<Server>();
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
 void Cleanup(string name,bool existing){
  if(existing){
   try{Cmd("AccountDisconnect "+name);}catch{if(!Cmd("AccountList").Contains(name+",Offline,"))throw;}
  }else{
  try{Cmd("AccountDisconnect "+name);}catch{}
  try{
   Cmd("AccountDelete "+name);
   if(Cmd("AccountList").Contains(name))throw new Exception();
  }catch{throw new Exception("پروفایل موقت را در SoftEther بررسی کن   "+name);}
  }
  for(int i=0;i<24;i++){var a=Adapter();if(a==null||a.OperationalStatus!=OperationalStatus.Up)break;Thread.Sleep(250);}
 }
 bool TryRelay(Server s,string target,bool keep,bool full){
  Check();Ready();Check();
  string name=(keep?"GateLink_":"GateCheck_")+Guid.NewGuid().ToString("N").Substring(0,12);
  bool created=false,retain=false;
  bool existing=s.profile!="";
  if(existing)name=s.profile;
  try{
   if(existing){
    if(!Profiles(Cmd("AccountList")).Any(x=>x.profile==name&&x.host==s.host))throw new Exception("پروفایل تغییر کرده است");
    s.state="VPN Jantit";Draw();Check();created=true;
   }else{
   s.state="اتصال  "+(target.Contains("/")?"UDP":target.Split(':')[1]+" / Auto");Draw();
   Cmd("AccountCreate "+name+" /SERVER:"+target+" /HUB:VPNGATE /USERNAME:vpn /NICNAME:VPN");created=true;
   Cmd("AccountPasswordSet "+name+" /PASSWORD:vpn /TYPE:standard");Check();
   if(!keep)Cmd("AccountStatusHide "+name);
   }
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
    Measure(s,idx,local);
    return true;
   }
   s.state="مهلت اتصال تمام شد";return false;
  }catch(OperationCanceledException){s.state="متوقف شد";throw;}
  catch(Exception e){s.state=e.Message;return false;}
  finally{if(created&&!retain)Cleanup(name,existing);Draw();}
 }
 void Test(Server s,bool keep,bool full){
  if(!s.valid)return;
  if(!keep){s.ok=false;s.ping=-1;s.speed=-1;}
  foreach(string target in s.Targets(thorough||keep||full).ToArray()){
   if(TryRelay(s,target,keep,full))return;
  }
  s.ok=false;
 }
 CheckBox extras=new CheckBox();
 string lastStamp="";
 System.Windows.Forms.Timer monitor=new System.Windows.Forms.Timer{Interval=5000};
 string phase="";string origin="SoftEther";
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
    if(category!="All"&&category!=x.kind)continue;
    if(excluded.Contains(x.country))continue;
    var row=new ListViewItem(new[]{x.country,x.profile==""?x.ip:x.profile,x.kind,x.ports.Length==0?"—":String.Join(", ",x.ports),x.udp?"Yes":"—",x.sessions.ToString(),x.ping<0?"—":x.ping.ToString(),x.speed<0?"—":x.speed.ToString("0.00"),x.state,x.last,x.net,x.method,x.host});
    row.Tag=x;row.ToolTipText=x.host+"    "+x.state+"    "+x.net+"    "+x.last;
    if(x.ok)row.ForeColor=Color.Teal;
    if(x.US)row.BackColor=Color.FromArgb(230,241,252);
    row.UseItemStyleForSubItems=false;
    row.SubItems[2].ForeColor=x.kind=="Mobile"?Color.RoyalBlue:x.kind=="Residential"?Color.SeaGreen:x.kind=="Datacenter"?Color.Firebrick:x.kind=="Education"?Color.DarkGoldenrod:Color.Gray;
    table.Items.Add(row);if(pick==x)row.Selected=true;
   }
   table.EndUpdate();
   if(y>0&&y<table.Items.Count)table.TopItem=table.Items[y];
   source.Text=origin+"   |   VPN Gate  "+list.Count(x=>x.profile=="")+"   +   Jantit  "+list.Count(x=>x.profile!="")+"   |   Selected  "+Queue(list,excluded).Count(x=>category=="All"||x.kind==category)+"   |   Verified  "+list.Count(x=>x.ok&&!excluded.Contains(x.country));
   if(busy&&!cancel)info.Text=phase+"      "+progress+" / "+total;
  });
 }
 void Stage(List<Server> queue,bool full,bool keep){
  total=queue.Count;progress=0;
  phase=keep?"اتصال به سرور انتخابی":"اتصال و سنجش سرعت";
  foreach(var s in queue){Check();progress++;Test(s,keep,full);}
 }
 Button sync,countries;
 HashSet<string> excluded=new HashSet<string>(StringComparer.OrdinalIgnoreCase);
 static string prefs=Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),"GateCheck4","countries.txt");
 void LoadPrefs(){try{if(File.Exists(prefs))excluded.UnionWith(File.ReadAllLines(prefs));}catch{}}
 public static List<Server> Queue(IEnumerable<Server> source,HashSet<string> skip){
  return source.Where(x=>x.valid&&!skip.Contains(x.country)).OrderByDescending(x=>x.US).ThenByDescending(x=>x.sessions).ToList();
 }
 public static List<Server> Profiles(string text){
  var result=new List<Server>();
  foreach(string line in text.Split('\n')){
   var m=Regex.Match(line.Trim(),@"^(Jantit_([A-Z]{2})_[A-Za-z0-9_-]+),Offline,([A-Za-z0-9.-]+\.vpnjantit\.com)(?:[: ]+\d+| \(Port \d+\))?,[^,]+,VPN$",RegexOptions.IgnoreCase);
   if(!m.Success)continue;
   try{
    string cc=m.Groups[2].Value.ToUpperInvariant();
    string country=cc=="KR"?"Korea Republic of":cc=="RU"?"Russian Federation":cc=="VN"?"Viet Nam":new System.Globalization.RegionInfo(cc).EnglishName;
    result.Add(new Server{host=m.Groups[3].Value,ip="",country=country,profile=m.Groups[1].Value,ports=new int[0],state="VPN Jantit"});
   }catch(ArgumentException){}
  }return result;
 }
 void ChooseCountries(){
  using(var f=new Form()){
   f.Text="GateCheck   /   انتخاب کشورها";f.StartPosition=FormStartPosition.CenterParent;f.ClientSize=new Size(415,485);f.Font=Font;f.FormBorderStyle=FormBorderStyle.FixedDialog;f.MaximizeBox=false;
   var cl=new CheckedListBox{Left=15,Top=15,Width=385,Height=370,CheckOnClick=true,IntegralHeight=false};
   var groups=list.GroupBy(x=>x.country).OrderByDescending(g=>g.Key=="United States").ThenBy(g=>g.Key).ToList();
   foreach(var g in groups)cl.Items.Add(g.Key+"   ("+g.Count()+")",!excluded.Contains(g.Key));
   f.Controls.Add(cl);
   var all=new Button{Text="همه",Left=15,Top=395,Width=90,Height=34};
   var none=new Button{Text="هیچ‌کدام",Left=112,Top=395,Width=90,Height=34};
   var usa=new Button{Text="فقط آمریکا",Left=210,Top=395,Width=95,Height=34};
   var ok=new Button{Text="اعمال",Left=310,Top=395,Width=90,Height=34,DialogResult=DialogResult.OK};
   all.Click+=delegate{for(int i=0;i<groups.Count;i++)cl.SetItemChecked(i,true);};
   none.Click+=delegate{for(int i=0;i<groups.Count;i++)cl.SetItemChecked(i,false);};
   usa.Click+=delegate{for(int i=0;i<groups.Count;i++)cl.SetItemChecked(i,groups[i].Key=="United States");};
   f.Controls.AddRange(new Control[]{all,none,usa,ok,new Label{Left=15,Top=441,Width=386,Height=40,Text="کشورهای بدون تیک از جدول و صف آزمایش حذف می‌شوند."}});
   if(f.ShowDialog(this)!=DialogResult.OK)return;
   for(int i=0;i<groups.Count;i++){if(cl.GetItemChecked(i))excluded.Remove(groups[i].Key);else excluded.Add(groups[i].Key);}
   try{Directory.CreateDirectory(Path.GetDirectoryName(prefs));File.WriteAllLines(prefs,excluded);}catch{info.Text="انتخاب فقط در این اجرا اعمال شد";}
   Draw();
  }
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
  skipping=skipDone.Checked;renewing=renew.Checked;interval=(int)every.Value;
  bool include=extras.Checked;thorough=deep.Checked;
  if(mode==1||mode==2){
   if(MessageBox.Show("قبل از شروع، VPNهای دیگر و برنامه‌های حساس را ببند. ترافیک سیستم هنگام تست از سرورهای عمومی عبور می‌کند. هر تست سرعت تا ۶ مگابایت مصرف دارد. ادامه می‌دهی؟","GateCheck",MessageBoxButtons.YesNo,MessageBoxIcon.Warning,MessageBoxDefaultButton.Button2,MessageBoxOptions.RtlReading)!=DialogResult.Yes)return;
  }
  if(mode==1||mode==4)success.Checked=false;
  busy=true;cancel=false;progress=total=0;
  split.Enabled=clear.Enabled=skipDone.Enabled=renew.Enabled=every.Enabled=filter.Enabled=scan.Enabled=refresh.Enabled=selected.Enabled=connect.Enabled=deep.Enabled=countries.Enabled=sync.Enabled=extras.Enabled=success.Enabled=false;stop.Enabled=true;connect.Enabled=mode==1||mode==2;
  info.Text=(mode==0||mode==4)?"در حال خواندن پنجرهٔ VPN Gate…":"بررسی وضعیت SoftEther…";
  var thread=new Thread(delegate(){
   string msg="";bool cancelledNormally=false,completed=false;
   try{
    if(mode==0||mode==1||mode==4){
     var previous=Plugin.Stamp();
     if(mode==4)Plugin.Refresh(Check);
     var fresh=new List<Server>();
     try{fresh=Parse(Plugin.ReadStable(Check));}
     catch(OperationCanceledException){throw;}
     catch{if(!include||mode==4)throw;}
     Check();
     string notice="";
     if(include){
      try{var extra=Profiles(Cmd("AccountList"));fresh.AddRange(extra);if(extra.Count==0)notice="  •  پروفایل Jantit پیدا نشد";}
      catch{notice="  •  دریافت پروفایل‌های Jantit ناموفق بود";}
     }
     if(fresh.Count==0)throw new Exception("پنجرهٔ VPN Gate را باز کن. هیچ پروفایل قابل استفاده‌ای پیدا نشد");
     Describe(fresh);
     var stamp=Plugin.Stamp();
     if(fresh.All(x=>x.profile!=""))notice="  •  فقط پروفایل‌های Jantit";
     Invoke((Action)delegate{lastStamp=stamp;
      foreach(var row in fresh){
       var prior=list.FirstOrDefault(x=>x.Id==row.Id&&x.profile==row.profile&&x.udp==row.udp&&x.ports.SequenceEqual(row.ports));
       if(prior!=null&&prior.ok){row.ok=true;row.speed=prior.speed;row.best=prior.best;row.ping=prior.ping;row.method=prior.method;row.state="آخرین نتیجهٔ موفق";}
      }
      list=fresh;origin="SoftEther  "+DateTime.Now.ToString("HH:mm:ss");Draw();});
     msg=(mode==4&&(stamp==previous||stamp=="")?"جدول دوباره خوانده شد، تغییر زمان افزونه تأیید نشد":"فهرست افزونه خوانده شد")+notice;
    }
    if(mode==3){
     Stage(new List<Server>{chosen},false,true);
     msg=chosen.state+"    "+chosen.ip;
    }else if(mode==1||mode==2){
     if(mode==1){
      var queue=Pending(list,excluded,category,skipping,seen,new HashSet<string>());
      if(queue.Count==0&&!renewing)throw new Exception("سرور تازه‌ای برای تست نیست. فیلترها یا گزینهٔ رد کردن را بررسی کن");
      Ready();
      foreach(var s in queue){s.ok=false;s.ping=-1;s.speed=-1;s.state="در صف";s.method="";}
      RunBatch(queue);
     }else {Stage(new List<Server>{chosen},true,false);if(chosen.valid)Remember(chosen);}
     var fastest=Queue(mode==2?new List<Server>{chosen}:list,excluded).Where(x=>x.ok&&x.speed>0&&(category=="All"||category==x.kind)).OrderByDescending(x=>x.speed).ToList();
     var us=fastest.FirstOrDefault(x=>x.US);
     msg=fastest.Count==0?"بررسی پایان یافت. برای تست دقیق، یک ردیف را انتخاب کن":"Fastest   "+fastest[0].ip+"     "+fastest[0].speed.ToString("0.00")+" Mbps"+(us==null?"":"         US   "+us.ip+"     "+us.speed.ToString("0.00")+" Mbps");
    }
    if(mode==1)msg="Tests "+progress+"   New "+added+"   Refresh errors "+errors+"     "+(progress==0?"سرور تازه‌ای پیدا نشد":msg);
    completed=true;
   }catch(OperationCanceledException){cancelledNormally=true;msg="متوقف شد. نتیجه‌های ثبت‌شده باقی ماندند";}
   catch(Exception e){msg=e.Message;}
   finally{Invoke((Action)delegate{
    busy=false;split.Enabled=clear.Enabled=skipDone.Enabled=renew.Enabled=every.Enabled=filter.Enabled=scan.Enabled=refresh.Enabled=selected.Enabled=connect.Enabled=deep.Enabled=countries.Enabled=sync.Enabled=extras.Enabled=success.Enabled=true;stop.Enabled=false;
    Draw();info.Text=msg;
    var next=pending;pending=null;if(next!=null&&(cancelledNormally||completed))BeginInvoke((Action)delegate{Work(3,next);});
   });}
  });
  thread.SetApartmentState(ApartmentState.MTA);thread.Start();
 }
 Button Btn(string title,Color color,Action action){
  var b=new Button{Text=title,BackColor=color,ForeColor=Color.White,FlatStyle=FlatStyle.Flat,Cursor=Cursors.Hand};
  b.FlatAppearance.BorderSize=0;b.Click+=delegate{action();};return b;
 }
 TableLayoutPanel Row(int[] widths, params Control[] items){
  var r=new TableLayoutPanel{Margin=Padding.Empty,Dock=DockStyle.Fill,RowCount=1,ColumnCount=items.Length};
  r.RowStyles.Add(new RowStyle(SizeType.Percent,100));
  for(int i=0;i<items.Length;i++){
   r.ColumnStyles.Add(new ColumnStyle(SizeType.Percent,widths[i]));
   var c=items[i];c.Margin=new Padding(5,5,5,5);
   if(c is ComboBox||c is NumericUpDown)c.Anchor=AnchorStyles.Left|AnchorStyles.Right;
   else c.Dock=DockStyle.Fill;
   if(c is CheckBox){c.RightToLeft=RightToLeft.Yes;((CheckBox)c).TextAlign=ContentAlignment.MiddleLeft;}
   r.Controls.Add(c,i,0);
  }
  return r;
 }
 public GateCheck(){
  SuspendLayout();
  Text="GateCheck 5.1   /   SoftEther VPN Client";AutoScaleMode=AutoScaleMode.None;
  Font=new Font("Tahoma",9.5f);BackColor=Color.FromArgb(243,247,250);ForeColor=Color.FromArgb(30,53,76);
  int unit=Math.Max(16,Font.Height);
  AutoScroll=true;AutoScrollMinSize=new Size(49*unit,28*unit);
  var area=Screen.PrimaryScreen.WorkingArea;
  MinimumSize=new Size(Math.Min(800,area.Width),Math.Min(510,area.Height));
  ClientSize=new Size(Math.Min(71*unit,area.Width-44),Math.Min(42*unit,area.Height-90));StartPosition=FormStartPosition.CenterScreen;
  var title=new Label{Text="GateCheck   5.1",Font=new Font("Segoe UI",16,FontStyle.Bold),TextAlign=ContentAlignment.MiddleLeft};
  source.TextAlign=ContentAlignment.MiddleRight;source.AutoEllipsis=true;
  var navy=Color.FromArgb(44,74,104);var teal=Color.FromArgb(0,119,112);var gray=Color.FromArgb(83,106,126);
  refresh=Btn("تازه‌سازی افزونه",gray,()=>Work(4));
  sync=Btn("همگام‌سازی",gray,()=>Work(0));
  scan=Btn("تست کشورها",teal,()=>Work(1));
  stop=Btn("توقف",Color.FromArgb(170,59,66),()=>{pending=null;connect.Enabled=false;cancel=true;info.Text="در حال توقف…";});stop.Enabled=false;
  selected=Btn("سرعت ردیف انتخابی",navy,()=>Work(2));
  connect=Btn("اتصال در SoftEther",teal,ConnectSelected);
  success.Text="فقط تأییدشده‌ها";success.CheckedChanged+=delegate{Draw();};
  countries=Btn("انتخاب کشورها",navy,ChooseCountries);
  extras.Text="پروفایل‌های جانتیت";
  extras.CheckedChanged+=delegate{if(!busy)Work(0);};
  var link=new LinkLabel{Text="VPN Jantit",TextAlign=ContentAlignment.MiddleCenter,LinkColor=teal};
  link.LinkClicked+=delegate{Process.Start("https://www.vpnjantit.com/free-softether-l2tp-united-states");};
  deep.Text="حالت کامل";
  Setup();
  var ipLabel=new Label{Text="نوع IP",TextAlign=ContentAlignment.MiddleRight};
  var countLabel=new Label{Text="تست",TextAlign=ContentAlignment.MiddleRight};
  table.View=View.Details;table.FullRowSelect=true;table.MultiSelect=false;table.HideSelection=false;table.ShowItemToolTips=true;
  table.BorderStyle=BorderStyle.FixedSingle;table.Dock=DockStyle.Fill;table.Margin=new Padding(5,8,5,8);
  string[] cols={"Region","IP","Type ~","TCP","UDP","Users","ms","Mbps","وضعیت","Last test","ASN / Network","Mode","Host"};
  int[] widths={115,142,111,68,51,55,52,70,196,224,340,72,240};
  for(int i=0;i<cols.Length;i++)table.Columns.Add(cols[i],widths[i]*unit/16);
  info.TextAlign=ContentAlignment.MiddleRight;info.AutoEllipsis=true;
  info.Text="فهرست VPN Gate را در SoftEther باز کن و همگام‌سازی را بزن";
  var grid=new TableLayoutPanel{Dock=DockStyle.Fill,ColumnCount=1,RowCount=7,Padding=new Padding(12,6,12,8),MinimumSize=AutoScrollMinSize};
  grid.ColumnStyles.Add(new ColumnStyle(SizeType.Percent,100));
  foreach(int h in new[]{3,3,3,3,0,3,3})grid.RowStyles.Add(new RowStyle(h==0?SizeType.Percent:SizeType.Absolute,h==0?100:h*unit));
  grid.Controls.Add(Row(new[]{26,74},title,source),0,0);
  grid.Controls.Add(Row(new[]{19,19,20,13,11,18},refresh,sync,countries,deep,stop,scan),0,1);
  var options=Row(new[]{11,18,18,21,7,8,17},link,extras,success,skipDone,countLabel,every,renew);
  options.BackColor=Color.White;grid.Controls.Add(options,0,2);
  grid.Controls.Add(Row(new[]{19,27,26,20,8},clear,split,new Label(),filter,ipLabel),0,3);
  grid.Controls.Add(table,0,4);
  grid.Controls.Add(Row(new[]{56,22,22},new Label{Text="Cloudflare HTTPS   /   3 × 2 MB    •    Ping 1.1.1.1",TextAlign=ContentAlignment.MiddleLeft,ForeColor=gray},selected,connect),0,5);
  grid.Controls.Add(info,0,6);info.Dock=DockStyle.Fill;info.BackColor=Color.White;info.Padding=new Padding(8,0,8,0);
  Controls.Add(grid);ResumeLayout(true);
  monitor.Tick+=delegate{
   if(busy||!Enabled)return;
   try{var current=Plugin.Stamp();if(current!=""&&current!=lastStamp)Work(0);}catch{}
  };
  Shown+=delegate{LoadPrefs();Draw();Work(0);monitor.Start();};FormClosing+=(o,e)=>{if(busy){pending=null;connect.Enabled=false;cancel=true;e.Cancel=true;info.Text="پس از توقف دوباره پنجره را ببند";}};
 }
 [STAThread] public static void Main(){
  ServicePointManager.SecurityProtocol=SecurityProtocolType.Tls12;
  Application.EnableVisualStyles();using(var mutex=new Mutex(false,"Local\\GateCheck_SoftEther_US")){
   if(mutex.WaitOne(0))Application.Run(new GateCheck());
   else MessageBox.Show("نسخهٔ دیگر GateCheck باز است. ابتدا آن را ببند.");
  }
 }
}











