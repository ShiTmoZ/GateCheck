using System;
using System.Drawing;
using System.Windows.Forms;
class LayoutTest {
 static int buttons;
 static void Init(Control c){var h=c.Handle;foreach(Control child in c.Controls)Init(child);}
 static void Check(Control c){
  foreach(Control a in c.Controls){
   if(a is Button||a is CheckBox||a is LinkLabel){
    var text=TextRenderer.MeasureText(a.Text,a.Font);
    if(text.Width+(a is CheckBox?19:0)>a.Width||text.Height>a.Height)throw new Exception("Clipped "+a.Text+" "+a.Bounds+" text "+text);
    buttons++;
   }
   foreach(Control b in c.Controls)if(a!=b&&a.Bounds.IntersectsWith(b.Bounds))throw new Exception("Overlap "+a.Text+" "+b.Text);
   if(a is TableLayoutPanel)Check(a);
  }
 }
 [STAThread] static int Main(){
  try{
   Application.EnableVisualStyles();
   using(var f=new GateCheck()){
    foreach(int w in new[]{800,960,1136,1380}){
     f.ClientSize=new Size(w,Math.Max(500,w/2));Init(f);f.PerformLayout();
     using(var bmp=new Bitmap(f.Width,f.Height)){
      f.DrawToBitmap(bmp,new Rectangle(Point.Empty,bmp.Size));buttons=0;Check(f);
      Console.WriteLine(w+"px checked "+buttons+" controls");if(buttons<13)return 2;
      if(w==1136)bmp.Save("preview.png");
     }
    }
   }return 0;
  }catch(Exception e){Console.WriteLine(e.Message);return 1;}
 }
}

