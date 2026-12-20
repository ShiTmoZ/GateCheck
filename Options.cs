using System;
using System.Linq;
using System.IO;
using System.Drawing;
using System.Diagnostics;
using System.Collections.Generic;
using System.Windows.Forms;
using System.Text.RegularExpressions;
public partial class GateCheck{
 static string store=Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),"GateCheck5");
 static string history=Path.Combine(store,"history.tsv");
 static string config=Path.Combine(store,"bypass.txt");
 static string options=Path.Combine(store,"options.txt");
 CheckBox skipDone=new CheckBox(),renew=new CheckBox();
 NumericUpDown every=new NumericUpDown();
 Button split,clear;
 ComboBox filter=new ComboBox();
 Dictionary<string,string> seen=new Dictionary<string,string>();
 bool skipping,renewing;int interval;string category="All";int added,errors;
 public static string Key(Server x){return String.Join("|",x.host,x.ip,x.profile,String.Join(",",x.ports.OrderBy(v=>v)),x.udp.ToString()).ToLowerInvariant();}
 public static List<Server> Pending(IEnumerable<Server> all,HashSet<string> excluded,string kind,bool skip,Dictionary<string,string> past,HashSet<string> run){
  return Queue(all,excluded).Where(x=>(kind=="All"||x.kind==kind)&&(!skip||!past.ContainsKey(Key(x)))&&!run.Contains(Key(x))).GroupBy(Key).Select(g=>g.First()).ToList();
 }
 void Remember(Server x){
  var key=Key(x);
  string entry=DateTime.Now.ToString("yyyy-MM-dd HH:mm")+" | "+(x.ok?"OK":"Fail")+" | "+(x.speed<0?"-":x.speed.ToString("0.00")+" Mbps");
  seen[key]=entry;x.last=entry;
  if(seen.Count%100==0)File.WriteAllLines(history,seen.Select(k=>k.Key+"\t"+k.Value));
  else File.AppendAllText(history,key+"\t"+entry+Environment.NewLine);
 }
 void Describe(IEnumerable<Server> rows){
  foreach(var x in rows){
   if(x.valid&&x.profile==""){
    x.net=NetworkType.Lookup(x.ip);x.kind=NetworkType.Classify(x.net,x.hint);
   }
   if(seen.ContainsKey(Key(x))){x.last=seen[Key(x)];if(x.valid)x.state="قبلاً بررسی شده";}
  }
 }
 void RunBatch(List<Server> queue){
  var run=new HashSet<string>();added=errors=0;progress=0;phase="اتصال و تست سرعت";
  int refreshCount=0;
  while(true){
   total=progress+queue.Count;
   if(queue.Count>0){
    var x=queue[0];queue.RemoveAt(0);Check();progress++;run.Add(Key(x));
    Test(x,false,false);Check();Remember(x);Draw();
    if(queue.Count>0&&progress%interval!=0)continue;
   }
   if(!renewing||refreshCount>=20||errors>=2||!list.Any(x=>x.profile=="")){if(queue.Count==0)break;continue;}
   refreshCount++;Check();phase="تازه‌سازی افزونه";Draw();
   try{
    Plugin.Refresh(Check);var rows=Parse(Plugin.ReadStable(Check));Check();
    if(rows.Count==0)throw new Exception();
    var keys=new HashSet<string>(list.Select(Key));var fresh=rows.Where(x=>keys.Add(Key(x))).ToList();
    Describe(fresh);
    var extra=Pending(fresh,excluded,category,skipping,seen,run);
    var stamp=Plugin.Stamp();
    Invoke((Action)delegate{lastStamp=stamp;list.AddRange(fresh);});
    queue.AddRange(extra);added+=extra.Count;
    queue=queue.OrderByDescending(x=>x.US).ToList();
   }catch(OperationCanceledException){throw;}catch{errors++;}
   phase="اتصال و تست سرعت";Draw();if(queue.Count==0)break;
  }
 }
 public static string Normalize(string text){
  string value=text.Trim().TrimEnd('.').ToLowerInvariant();
  if(value.StartsWith("*."))value=value.Substring(2);
  if(Regex.IsMatch(value,@"^[0-9.]+$")){
   System.Net.IPAddress ip;
   if(!System.Net.IPAddress.TryParse(value,out ip)||ip.ToString()!=value||ip.GetAddressBytes().Length!=4)throw new Exception("IPv4 نامعتبر");
   if(value=="1.1.1.1")throw new Exception("این IP برای تست پینگ رزرو شده است");
   return value;
  }
  value=new System.Globalization.IdnMapping().GetAscii(value);
  if(!Regex.IsMatch(value,@"^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]+$"))throw new Exception("دامنه نامعتبر   "+value);
  return value;
 }
 void SplitDialog(){
  using(var f=new Form{Text="GateCheck   /   Split tunneling",ClientSize=new Size(500,420),Font=Font,StartPosition=FormStartPosition.CenterParent,FormBorderStyle=FormBorderStyle.FixedDialog,MaximizeBox=false}){
   var old=File.Exists(config)?File.ReadAllLines(config):new[]{"IR"};
   var ir=new CheckBox{Left=18,Top=12,Width=460,Height=34,Text="اتصال مستقیم برای دامنه‌های .ir",Checked=old.FirstOrDefault()=="IR"};
   var edit=new TextBox{Left=18,Top=84,Width=462,Height=187,Multiline=true,ScrollBars=ScrollBars.Vertical,Lines=old.Skip(1).ToArray()};
   var start=new Button{Text="ذخیره و شروع",Left=275,Top=360,Width=205,Height=40};
   var save=new Button{Text="فقط ذخیره",Left=18,Top=360,Width=190,Height=40};
   f.Controls.AddRange(new Control[]{ir,edit,start,save,new Label{Left=18,Top=49,Width=460,Height=32,Text="هر خط یک دامنه با زیردامنه‌ها یا یک IPv4 عمومی  •  example.com"},new Label{Left=18,Top=283,Width=462,Height=73,Text="پس از اتصال پایدار اجرا کن. مسیر مستقیم برای کل سیستم فعال می‌شود و ممکن است سایت‌های روی IP مشترک را هم شامل شود. برای توقف در پنجرهٔ مسیریابی Q بزن."}});
   Action<bool> apply=launch=>{
    try{
     var rules=edit.Lines.Where(v=>!String.IsNullOrWhiteSpace(v)).Select(Normalize).Distinct().ToArray();
     if(launch&&!ir.Checked&&rules.Length==0)throw new Exception("حداقل یک قانون انتخاب کن");
     File.WriteAllLines(config,new[]{ir.Checked?"IR":"CUSTOM"}.Concat(rules));
     if(launch){
      string file=Path.Combine(store,"Split.ps1");
      using(var stream=typeof(GateCheck).Assembly.GetManifestResourceStream("Split.ps1"))
      using(var output=File.Create(file))stream.CopyTo(output);
      string ps=Path.Combine(Environment.SystemDirectory,@"WindowsPowerShell\v1.0\powershell.exe");
      Process.Start(new ProcessStartInfo(ps,"-NoProfile -File \""+file+"\" -Config \""+config+"\""){UseShellExecute=true,Verb="runas"});
     }
     f.Close();
    }catch(Exception e){MessageBox.Show(e.Message);}
   };
   save.Click+=delegate{apply(false);};start.Click+=delegate{apply(true);};f.ShowDialog(this);
  }
 }
 void Setup(){
  Directory.CreateDirectory(store);
  if(File.Exists(history))foreach(var ln in File.ReadLines(history)){var p=ln.Split('\t');if(p.Length==2)seen[p[0]]=p[1];}
  var defaults=File.Exists(options)?File.ReadAllLines(options):new string[0];
  skipDone.Text="رد کردن بررسی‌شده‌ها";skipDone.Checked=defaults.Length==0||defaults[0]=="1";
  renew.Text="تازه‌سازی هر";renew.Checked=defaults.Length<2||defaults[1]=="1";
  every.Minimum=3;every.Maximum=100;int n;
  every.Value=defaults.Length>2&&int.TryParse(defaults[2],out n)&&n>=3&&n<=100?n:10;
  filter.DropDownStyle=ComboBoxStyle.DropDownList;
  filter.Items.AddRange(new object[]{"All","Residential","Mobile","Education","Datacenter","Unknown"});filter.SelectedIndex=0;
  filter.SelectedIndexChanged+=delegate{category=filter.Text;Draw();};

  clear=Btn("پاک کردن سابقه",Color.SlateGray,delegate{
   if(MessageBox.Show("سابقهٔ تست‌ها پاک شود؟","GateCheck",MessageBoxButtons.YesNo)==DialogResult.Yes){
    if(File.Exists(history))File.Delete(history);seen.Clear();foreach(var x in list){x.last="";if(x.state=="قبلاً بررسی شده")x.state="آماده";}Draw();
   }
  });
  split=Btn("اسپلیت و فهرست بایپس",Color.FromArgb(44,74,104),SplitDialog);

  FormClosed+=delegate{File.WriteAllLines(options,new[]{skipDone.Checked?"1":"0",renew.Checked?"1":"0",every.Value.ToString()});};
 }
}



