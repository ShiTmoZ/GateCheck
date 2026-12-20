using System;
using System.Diagnostics;
using System.Linq;
using System.Collections.Generic;
using System.Windows.Automation;
using System.Runtime.InteropServices;
using System.Text;
class Plugin {
 delegate bool Walker(IntPtr w,IntPtr p);
 [DllImport("user32.dll")]static extern bool EnumWindows(Walker f,IntPtr p);
 [DllImport("user32.dll")]static extern bool EnumChildWindows(IntPtr w,Walker f,IntPtr p);
 [DllImport("user32.dll")]static extern uint GetWindowThreadProcessId(IntPtr w,out int pid);
 [DllImport("user32.dll",CharSet=CharSet.Unicode)]static extern int GetClassName(IntPtr w,StringBuilder b,int n);
 [DllImport("user32.dll",CharSet=CharSet.Unicode)]static extern int GetWindowText(IntPtr w,StringBuilder b,int n);
 static IntPtr Find(){
  IntPtr found=IntPtr.Zero;
  var ids=Process.GetProcessesByName("vpncmgr_x64").Select(p=>p.Id).ToArray();
  EnumWindows(delegate(IntPtr window,IntPtr unused){
   int pid;GetWindowThreadProcessId(window,out pid);if(!ids.Contains(pid))return true;
   var title=new StringBuilder(256);GetWindowText(window,title,256);
   if(!title.ToString().Contains("VPN Gate"))return true;
   EnumChildWindows(window,delegate(IntPtr c,IntPtr x){
    var b=new StringBuilder(90);GetClassName(c,b,90);if(b.ToString()=="SysListView32")found=c;return found==IntPtr.Zero;
   },IntPtr.Zero);return found==IntPtr.Zero;
  },IntPtr.Zero);return found;
 }
 [DllImport("user32.dll")]static extern IntPtr GetParent(IntPtr h);
 public static string Stamp(){
  IntPtr w=Find();if(w==IntPtr.Zero)return "";
  var window=AutomationElement.FromHandle(GetParent(w));
  foreach(AutomationElement label in window.FindAll(TreeScope.Children,new PropertyCondition(AutomationElement.ControlTypeProperty,ControlType.Text))){
   var title=label.Current.Name;
   if(title.Contains("Updated at"))return title;
  }
  return "";
 }
 public static void Refresh(Action check){
  var w=Find();if(w==IntPtr.Zero)throw new Exception("پنجرهٔ VPN Gate را در SoftEther باز کن");
  string old=Stamp();
  var window=AutomationElement.FromHandle(GetParent(w));
  var button=window.FindFirst(TreeScope.Descendants,new AndCondition(new PropertyCondition(AutomationElement.ControlTypeProperty,ControlType.Button),new PropertyCondition(AutomationElement.NameProperty,"Refresh List")));
  if(button==null)throw new Exception("در خود افزونه Refresh List را بزن و همگام‌سازی کن");
  ((InvokePattern)button.GetCurrentPattern(InvokePattern.Pattern)).Invoke();
  for(int i=0;i<60;i++){
   check();System.Threading.Thread.Sleep(300);
   string now=Stamp();
   if(now!=""&&now!=old)return;
   if(i>=8&&old==""&&button.Current.IsEnabled)return;
  }
 }
 public static List<string[]> ReadStable(Action check){
  List<string[]> prev=null;
  for(int i=0;i<4;i++){
   check();var now=Read();check();
   if(now.Count>0&&prev!=null&&now.Count==prev.Count&&now.Zip(prev,(a,b)=>a.SequenceEqual(b)).All(b=>b))return now;
   prev=now;System.Threading.Thread.Sleep(200);
  }
  throw new Exception("جدول در حال تغییر است. دوباره همگام کن");
 }
 public static List<string[]> Read(){
  var w=Find();if(w==IntPtr.Zero)throw new Exception("پنجرهٔ فهرست VPN Gate را در SoftEther باز نگه دار و دوباره بزن");
  var table=AutomationElement.FromHandle(w);
  var rows=new List<string[]>();
  object obj;
  if(table.TryGetCurrentPattern(GridPattern.Pattern,out obj)){
   var grid=(GridPattern)obj;
   int n=grid.Current.RowCount,m=grid.Current.ColumnCount;
   if(m>=9)for(int i=0;i<n;i++){
    var row=new string[9];for(int j=0;j<9;j++)row[j]=grid.GetItem(i,j).Current.Name;rows.Add(row);
   }
  }
  if(rows.Count==0){
   var cond=new PropertyCondition(AutomationElement.ControlTypeProperty,ControlType.ListItem);
   foreach(AutomationElement item in table.FindAll(TreeScope.Children,cond)){
    var cells=item.FindAll(TreeScope.Children,Condition.TrueCondition).Cast<AutomationElement>().Select(x=>x.Current.Name).ToList();
    if(cells.Count==0||cells[0]!=item.Current.Name)cells.Insert(0,item.Current.Name);
    rows.Add(cells.ToArray());
   }
  }
  return rows;
 }
}


